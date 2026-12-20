//! Phase 4.5 — PatchDiff: match functions, align basic blocks, and detect
//! behavioral/structural changes across two firmware versions.
//!
//! Reuses Phase 1 disassembly (capstone) and goblin-parsed imports/segments
//! already loaded by Harness — no external diffing tool and no LLM. For every
//! recovered function we compute a structural fingerprint (basic-block count,
//! CFG edge count, call-graph out-degree, 8-bucket mnemonic histogram, imports,
//! resolved strings, normalized relocation-invariant code hash, per-block
//! signatures, and LeakHunter allocation/sink density). Functions are matched
//! with a similarity cutoff, changed functions are ranked and tagged, and
//! matched basic blocks are aligned into a `TraceCanonicalizer` so Stage 3 and
//! Stage 4 can compare execution paths even when addresses shift.

use std::collections::{BTreeMap, BTreeSet};

use capstone::arch::arm::{ArmCC, ArmOperandType};
use capstone::arch::{self, BuildsCapstone, DetailsArchInsn};
use capstone::{Capstone, InsnGroupType};

use crate::image::{CpuMode, Image};
use crate::roles::{Function, FunctionModel};

/// Coarse instruction categories; the histogram counts how many instructions
/// of each kind a function contains.
pub const CATEGORY_COUNT: usize = 8;
const CAT_DATAMOVE: usize = 0;
const CAT_ARITH: usize = 1;
const CAT_LOGIC: usize = 2;
const CAT_COMPARE: usize = 3;
const CAT_BRANCH: usize = 4;
const CAT_LOAD: usize = 5;
const CAT_STORE: usize = 6;
const CAT_OTHER: usize = 7;

const ALLOC_IMPORTS: [&str; 5] = ["malloc", "calloc", "realloc", "memalign", "strdup"];
const SINK_IMPORTS: [&str; 10] = [
    "recv", "recvfrom", "strcpy", "strncpy", "memcpy", "memmove", "sprintf", "snprintf", "printf",
    "syslog",
];

pub type CanonSpan = (u64, u64, u64);
pub type AddrSpan = (u64, u64);

/// Compact signature of a single basic block inside a function, used to align
/// blocks across shifted versions and flag modified blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockSig {
    pub start: u64,
    pub end: u64,
    pub insn_count: u32,
    pub histogram: [u32; CATEGORY_COUNT],
    pub calls: Vec<String>,
    pub norm_hash: u64,
}

/// A function's structural fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fingerprint {
    pub bb_count: u32,
    pub edge_count: u32,
    pub out_degree: u32,
    pub histogram: [u32; CATEGORY_COUNT],
    pub imports: BTreeSet<String>,
    pub strings: BTreeSet<String>,
    /// Relocation-invariant hash of normalized instructions across the function.
    pub norm_hash: u64,
    /// Allocation/sink-heavy heuristic score (LeakHunter prioritization).
    pub leak_score: u32,
    /// Basic blocks in ascending address order.
    pub blocks: Vec<BlockSig>,
}

impl Fingerprint {
    /// L1 distance on the numeric structural features (not the import or
    /// string sets, which are used only to break ties).
    pub fn distance(&self, other: &Fingerprint) -> u64 {
        let mut d = abs_diff(self.bb_count, other.bb_count)
            + abs_diff(self.edge_count, other.edge_count)
            + abs_diff(self.out_degree, other.out_degree);
        for i in 0..CATEGORY_COUNT {
            d += abs_diff(self.histogram[i], other.histogram[i]);
        }
        d
    }

    fn total_insns(&self) -> u64 {
        self.histogram.iter().map(|&c| u64::from(c)).sum()
    }

    fn shared_imports(&self, other: &Fingerprint) -> usize {
        self.imports.intersection(&other.imports).count()
    }

    fn shared_strings(&self, other: &Fingerprint) -> usize {
        self.strings.intersection(&other.strings).count()
    }
}

fn abs_diff(a: u32, b: u32) -> u64 {
    (a.max(b) - a.min(b)) as u64
}

/// Compute a fingerprint for every function in the model.
pub fn fingerprint_all(image: &Image, model: &FunctionModel) -> BTreeMap<u64, Fingerprint> {
    let mut out = BTreeMap::new();
    let Ok(cs) = build_capstone(image.entry_mode) else {
        return out;
    };
    for func in &model.functions {
        out.insert(func.entry, fingerprint_function(&cs, image, func));
    }
    out
}

/// Compute one function's fingerprint. Out-degree and imports come from the
/// call data the function model already recovered; the block and edge counts,
/// the histogram, per-block signatures, normalized hash, and string references
/// come from decoding the body.
pub fn fingerprint_function(cs: &Capstone, image: &Image, func: &Function) -> Fingerprint {
    let mut histogram = [0u32; CATEGORY_COUNT];
    let mut leaders: BTreeSet<u64> = BTreeSet::new();
    let mut strings: BTreeSet<String> = BTreeSet::new();
    leaders.insert(func.entry);

    let body = code_bytes(image, func.entry, func.end);
    let insns = match cs.disasm_all(&body, func.entry) {
        Ok(i) => i,
        Err(_) => return empty_fingerprint(func),
    };

    struct DecodedInsn {
        addr: u64,
        end: u64,
        cat: usize,
        norm: String,
        call_label: Option<String>,
    }

    let mut terminators: Vec<Terminator> = Vec::new();
    let mut decoded_insns: Vec<DecodedInsn> = Vec::new();
    let mut cond_branches = 0u32;

    for insn in insns.iter() {
        let mnemonic = insn.mnemonic().unwrap_or("");
        let cat = category(mnemonic);
        histogram[cat] += 1;

        if let Some(s) = pc_relative_string(cs, image, insn) {
            strings.insert(s);
        }

        let info = control_flow(cs, insn);
        let next = insn.address() + insn.bytes().len() as u64;
        if info.is_jump && info.conditional {
            cond_branches += 1;
        }
        if info.is_jump || info.is_return {
            if in_range(next, func.entry, func.end) {
                leaders.insert(next);
            }
            if let Some(target) = info.target {
                if in_range(target, func.entry, func.end) {
                    leaders.insert(target);
                }
            }
            terminators.push(Terminator {
                addr: insn.address(),
                next,
                is_return: info.is_return,
                conditional: info.conditional,
                target: info.target,
            });
        }

        let (norm, call_label) = normalize_instruction(cs, image, insn, &info);
        decoded_insns.push(DecodedInsn {
            addr: insn.address(),
            end: next,
            cat,
            norm,
            call_label,
        });
    }

    let edge_count = count_edges(&leaders, &terminators, func.entry, func.end);

    let mut func_hasher = Fnv1a::new();
    for d in &decoded_insns {
        func_hasher.update_str(&d.norm);
    }

    // Group decoded instructions into basic blocks using the recovered leaders.
    let block_starts: Vec<u64> = leaders.iter().copied().collect();
    let mut blocks = Vec::with_capacity(block_starts.len());
    let mut di = 0usize;
    for (bi, &b_start) in block_starts.iter().enumerate() {
        let b_end = block_starts.get(bi + 1).copied().unwrap_or(func.end);
        let mut b_hist = [0u32; CATEGORY_COUNT];
        let mut b_calls = Vec::new();
        let mut b_hasher = Fnv1a::new();
        let mut b_count = 0u32;
        let mut actual_end = b_start;
        while di < decoded_insns.len() && decoded_insns[di].addr < b_end {
            let d = &decoded_insns[di];
            if d.addr >= b_start {
                b_hist[d.cat] += 1;
                b_count += 1;
                b_hasher.update_str(&d.norm);
                if let Some(lbl) = &d.call_label {
                    b_calls.push(lbl.clone());
                }
                actual_end = actual_end.max(d.end);
            }
            di += 1;
        }
        blocks.push(BlockSig {
            start: b_start,
            end: actual_end.max(b_end.min(func.end)),
            insn_count: b_count,
            histogram: b_hist,
            calls: b_calls,
            norm_hash: b_hasher.finish(),
        });
    }

    let leak_score = compute_leak_score(&func.import_calls, cond_branches);

    Fingerprint {
        bb_count: leaders.len() as u32,
        edge_count,
        out_degree: distinct(&func.internal_calls),
        histogram,
        imports: func.import_calls.iter().cloned().collect(),
        strings,
        norm_hash: func_hasher.finish(),
        leak_score,
        blocks,
    }
}

fn compute_leak_score(imports: &[String], cond_branches: u32) -> u32 {
    let allocs = imports
        .iter()
        .filter(|n| ALLOC_IMPORTS.contains(&n.as_str()))
        .count() as u32;
    let frees = imports.iter().filter(|n| n.as_str() == "free").count() as u32;
    let sinks = imports
        .iter()
        .filter(|n| SINK_IMPORTS.contains(&n.as_str()))
        .count() as u32;
    let unclosed_alloc_bonus = if allocs > frees || (allocs > 0 && cond_branches > 0) {
        4
    } else {
        0
    };
    allocs.saturating_mul(3) + sinks.saturating_mul(2) + unclosed_alloc_bonus
}

struct Fnv1a(u64);

impl Fnv1a {
    fn new() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }

    fn update_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= b as u64;
            self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }

    fn update_str(&mut self, s: &str) {
        self.update_bytes(s.as_bytes());
        self.update_bytes(&[0xff]);
    }

    fn finish(self) -> u64 {
        self.0
    }
}

struct Terminator {
    addr: u64,
    next: u64,
    is_return: bool,
    conditional: bool,
    target: Option<u64>,
}

struct ControlFlow {
    is_call: bool,
    is_jump: bool,
    is_return: bool,
    conditional: bool,
    target: Option<u64>,
}

/// Classify an instruction's control-flow role from capstone's groups,
/// condition code, and immediate operand.
fn control_flow(cs: &Capstone, insn: &capstone::Insn) -> ControlFlow {
    let Ok(detail) = cs.insn_detail(insn) else {
        return ControlFlow {
            is_call: false,
            is_jump: false,
            is_return: false,
            conditional: false,
            target: None,
        };
    };
    let groups: Vec<u32> = detail.groups().iter().map(|g| g.0 as u32).collect();
    let is_call = groups.contains(&InsnGroupType::CS_GRP_CALL);
    let is_jump = groups.contains(&InsnGroupType::CS_GRP_JUMP);
    let is_return = groups.contains(&InsnGroupType::CS_GRP_RET);

    let mut conditional = false;
    let mut target = None;
    if let Some(arm) = detail.arch_detail().arm() {
        conditional = !matches!(arm.cc(), ArmCC::ARM_CC_AL | ArmCC::ARM_CC_INVALID);
        for op in arm.operands() {
            if let ArmOperandType::Imm(value) = op.op_type {
                target = Some(value as u32 as u64);
                break;
            }
        }
    }
    ControlFlow {
        is_call,
        is_jump,
        is_return,
        conditional,
        target,
    }
}

/// Normalize one instruction for relocation-invariant hashing across versions:
/// imports resolve by symbol name, PC-relative loads resolve to string or
/// scalar constant vs generic pointer, internal calls/branches drop raw offsets,
/// and non-PC instructions keep exact mnemonics and operands (catching changed
/// constants, registers, and condition codes).
fn normalize_instruction(
    cs: &Capstone,
    image: &Image,
    insn: &capstone::Insn,
    cf: &ControlFlow,
) -> (String, Option<String>) {
    let mnemonic = insn.mnemonic().unwrap_or("");
    if cf.is_call {
        if let Some(target) = cf.target {
            if let Some(imp) = image.imports.get(&target) {
                return (format!("CALL_IMP:{imp}"), Some(imp.clone()));
            }
            return ("CALL_INT".to_string(), Some("internal".to_string()));
        }
        return (
            format!("CALL_IND:{}", insn.op_str().unwrap_or("")),
            Some("indirect".to_string()),
        );
    }
    if cf.is_jump {
        return (format!("BR:{mnemonic}"), None);
    }
    if let Some(s) = pc_relative_string(cs, image, insn) {
        return (format!("PC_STR:{mnemonic}:{s}"), None);
    }
    if let Some(lit) = pc_relative_word(cs, image, insn) {
        // An immediate outside loadable segments is usually a scalar constant
        // (e.g. a buffer cap); an address inside a segment shifts on recompile.
        if !in_any_segment(image, lit as u64) {
            return (format!("PC_CONST:{mnemonic}:{lit:#x}"), None);
        }
        return (format!("PC_PTR:{mnemonic}"), None);
    }
    let op_str = insn.op_str().unwrap_or("");
    if op_str.contains("pc") {
        return (format!("PC_REL:{mnemonic}"), None);
    }
    (format!("{mnemonic} {op_str}"), None)
}

fn in_any_segment(image: &Image, vaddr: u64) -> bool {
    image
        .load_segments
        .iter()
        .any(|s| vaddr >= s.vaddr && vaddr < s.vaddr + s.memsz)
}

/// Count intra-function control-flow edges: a return has none, an
/// unconditional branch one (to its in-range target), a conditional branch two
/// (target plus fall-through), and a block that falls through to the next
/// leader one.
fn count_edges(leaders: &BTreeSet<u64>, terminators: &[Terminator], start: u64, end: u64) -> u32 {
    let term_by_addr: BTreeMap<u64, &Terminator> =
        terminators.iter().map(|t| (t.addr, t)).collect();
    let block_starts: Vec<u64> = leaders.iter().copied().collect();
    let mut edges = 0u32;

    for (i, &block) in block_starts.iter().enumerate() {
        let block_end = block_starts.get(i + 1).copied().unwrap_or(end);
        let term = term_by_addr
            .range(block..block_end)
            .next_back()
            .map(|(_, t)| *t);
        match term {
            Some(t) if t.is_return => {}
            Some(t) => {
                if let Some(target) = t.target {
                    if in_range(target, start, end) {
                        edges += 1;
                    }
                }
                if t.conditional && in_range(t.next, start, end) {
                    edges += 1;
                }
            }
            None => {
                if block_end < end {
                    edges += 1;
                }
            }
        }
    }
    edges
}

fn in_range(addr: u64, start: u64, end: u64) -> bool {
    addr >= start && addr < end
}

fn distinct(calls: &[u64]) -> u32 {
    calls.iter().collect::<BTreeSet<_>>().len() as u32
}

fn empty_fingerprint(func: &Function) -> Fingerprint {
    Fingerprint {
        bb_count: 1,
        edge_count: 0,
        out_degree: distinct(&func.internal_calls),
        histogram: [0; CATEGORY_COUNT],
        imports: func.import_calls.iter().cloned().collect(),
        strings: BTreeSet::new(),
        norm_hash: 0,
        leak_score: compute_leak_score(&func.import_calls, 0),
        blocks: vec![BlockSig {
            start: func.entry,
            end: func.end,
            insn_count: 0,
            histogram: [0; CATEGORY_COUNT],
            calls: Vec::new(),
            norm_hash: 0,
        }],
    }
}

/// Map a mnemonic to a coarse category. Loads and stores are tested before the
/// general cases so `ldr`/`str` are never mistaken for data moves.
fn category(mnemonic: &str) -> usize {
    let m = mnemonic;
    if m.starts_with("ldr") || m.starts_with("ldm") || m == "pop" || m.starts_with("vldr") {
        CAT_LOAD
    } else if m.starts_with("str") || m.starts_with("stm") || m == "push" || m.starts_with("vstr") {
        CAT_STORE
    } else if m.starts_with("cmp")
        || m.starts_with("cmn")
        || m.starts_with("tst")
        || m.starts_with("teq")
    {
        CAT_COMPARE
    } else if is_branch_mnemonic(m) {
        CAT_BRANCH
    } else if m.starts_with("mov")
        || m.starts_with("mvn")
        || m.starts_with("mrs")
        || m.starts_with("msr")
    {
        CAT_DATAMOVE
    } else if starts_with_any(
        m,
        &[
            "add", "adc", "sub", "sbc", "rsb", "rsc", "mul", "mla", "mls", "umull", "umlal",
            "smull", "smlal",
        ],
    ) {
        CAT_ARITH
    } else if starts_with_any(
        m,
        &[
            "and", "orr", "orn", "eor", "bic", "lsl", "lsr", "asr", "ror", "rrx", "ubfx", "sbfx",
            "clz",
        ],
    ) {
        CAT_LOGIC
    } else {
        CAT_OTHER
    }
}

fn is_branch_mnemonic(m: &str) -> bool {
    m == "b"
        || m.starts_with("bl")
        || m.starts_with("bx")
        || m == "blx"
        || m.starts_with("cbz")
        || m.starts_with("cbnz")
        || m.starts_with("tb")
        || (m.starts_with('b') && m.len() == 3)
}

fn starts_with_any(m: &str, prefixes: &[&str]) -> bool {
    prefixes.iter().any(|p| m.starts_with(p))
}

fn pc_relative_word(cs: &Capstone, image: &Image, insn: &capstone::Insn) -> Option<u32> {
    let detail = cs.insn_detail(insn).ok()?;
    let arch_detail = detail.arch_detail();
    let arm = arch_detail.arm()?;
    let pc_bias = match image.entry_mode {
        CpuMode::Arm => 8u64,
        CpuMode::Thumb => 4u64,
    };
    for op in arm.operands() {
        if let ArmOperandType::Mem(mem) = op.op_type {
            if cs.reg_name(mem.base()).as_deref() == Some("pc") {
                let pc = (insn.address() & !3).wrapping_add(pc_bias);
                let literal_addr = pc.wrapping_add(mem.disp() as i64 as u64);
                return read_u32(image, literal_addr);
            }
        }
    }
    None
}

/// Resolve a PC-relative literal load to the string it points at, when it
/// points at printable ASCII in a loadable segment.
fn pc_relative_string(cs: &Capstone, image: &Image, insn: &capstone::Insn) -> Option<String> {
    let pointer = pc_relative_word(cs, image, insn)?;
    read_cstring(image, pointer as u64)
}

/// Read a little-endian u32 from a loadable segment at a virtual address.
fn read_u32(image: &Image, vaddr: u64) -> Option<u32> {
    for seg in &image.load_segments {
        if vaddr >= seg.vaddr && vaddr + 4 <= seg.vaddr + seg.bytes.len() as u64 {
            let off = (vaddr - seg.vaddr) as usize;
            let b = &seg.bytes[off..off + 4];
            return Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
        }
    }
    None
}

/// Read a printable ASCII C string (at least four characters) from a loadable
/// segment at a virtual address.
fn read_cstring(image: &Image, vaddr: u64) -> Option<String> {
    const CAP: usize = 128;
    for seg in &image.load_segments {
        if vaddr >= seg.vaddr && vaddr < seg.vaddr + seg.bytes.len() as u64 {
            let start = (vaddr - seg.vaddr) as usize;
            let mut s = String::new();
            for &byte in seg.bytes[start..].iter().take(CAP) {
                if byte == 0 {
                    break;
                }
                if !(0x20..0x7f).contains(&byte) {
                    return None;
                }
                s.push(byte as char);
            }
            return if s.len() >= 4 { Some(s) } else { None };
        }
    }
    None
}

fn code_bytes(image: &Image, start: u64, end: u64) -> Vec<u8> {
    let Some(region) = image.region_of(start) else {
        return Vec::new();
    };
    let lo = (start - region.vaddr) as usize;
    let hi = ((end.min(region.end())) - region.vaddr) as usize;
    if lo < hi && hi <= region.bytes.len() {
        region.bytes[lo..hi].to_vec()
    } else {
        Vec::new()
    }
}

fn build_capstone(mode: CpuMode) -> Result<Capstone, capstone::Error> {
    let arch_mode = match mode {
        CpuMode::Arm => arch::arm::ArchMode::Arm,
        CpuMode::Thumb => arch::arm::ArchMode::Thumb,
    };
    Capstone::new().arm().mode(arch_mode).detail(true).build()
}

/// One matched pair of functions across two versions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionMatch {
    pub old: u64,
    pub new: u64,
    pub distance: u64,
}

/// Match old-version functions to new-version functions by nearest-neighbor on
/// the structural fingerprint, greedily and one-to-one. Ties on distance are
/// broken by matching normalized code hash, then more shared imports and
/// strings, then lowest address.
pub fn match_versions(
    old: &BTreeMap<u64, Fingerprint>,
    new: &BTreeMap<u64, Fingerprint>,
) -> Vec<FunctionMatch> {
    let mut pairs: Vec<(u64, u8, usize, u64, u64)> = Vec::new();
    for (&oa, of) in old {
        for (&na, nf) in new {
            let d = of.distance(nf);
            let hash_mismatch = u8::from(of.norm_hash != nf.norm_hash);
            let shared = of.shared_imports(nf) + of.shared_strings(nf);
            pairs.push((d, hash_mismatch, usize::MAX - shared, oa, na));
        }
    }
    pairs.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then(a.1.cmp(&b.1))
            .then(a.2.cmp(&b.2))
            .then(a.3.cmp(&b.3))
            .then(a.4.cmp(&b.4))
    });

    let mut used_old: BTreeSet<u64> = BTreeSet::new();
    let mut used_new: BTreeSet<u64> = BTreeSet::new();
    let mut matches = Vec::new();
    for (d, _, _, oa, na) in pairs {
        if used_old.contains(&oa) || used_new.contains(&na) {
            continue;
        }
        used_old.insert(oa);
        used_new.insert(na);
        matches.push(FunctionMatch {
            old: oa,
            new: na,
            distance: d,
        });
    }
    matches.sort_by_key(|m| m.old);
    matches
}

/// One matched pair of functions with change classification and block alignment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionDiff {
    pub pair_id: usize,
    pub old: u64,
    pub new: u64,
    pub distance: u64,
    pub changed: bool,
    pub change_reasons: Vec<String>,
    pub leak_score: u32,
    /// Aligned `(old_block_index, new_block_index)` pairs inside this function.
    pub block_pairs: Vec<(usize, usize)>,
}

/// Complete cross-version structural diff of two ELF binaries.
#[derive(Debug, Clone)]
pub struct BinaryDiff {
    pub matched: Vec<FunctionDiff>,
    pub old_to_pair: BTreeMap<u64, usize>,
    pub new_to_pair: BTreeMap<u64, usize>,
    pub unmatched_old: Vec<u64>,
    pub unmatched_new: Vec<u64>,
    pub modified_count: usize,
    /// String literals present in modified or unmatched functions, to seed Stage 3.
    pub diff_tokens: Vec<Vec<u8>>,
}

/// Compare all recovered functions between `old_image`/`old_model` and
/// `new_image`/`new_model`, matching counterparts up to a structural similarity
/// cutoff and flagging modified, added, and removed functions.
pub fn diff_versions(
    old_image: &Image,
    old_model: &FunctionModel,
    new_image: &Image,
    new_model: &FunctionModel,
) -> (
    BinaryDiff,
    BTreeMap<u64, Fingerprint>,
    BTreeMap<u64, Fingerprint>,
) {
    let old_fps = fingerprint_all(old_image, old_model);
    let new_fps = fingerprint_all(new_image, new_model);
    let diff = diff_fingerprints(&old_fps, &new_fps);
    (diff, old_fps, new_fps)
}

/// Core matching + change-detection logic separated from disassembly so unit
/// tests can verify thresholds, modified detection, and alignment directly.
pub fn diff_fingerprints(
    old_fps: &BTreeMap<u64, Fingerprint>,
    new_fps: &BTreeMap<u64, Fingerprint>,
) -> BinaryDiff {
    let mut candidates: Vec<(u64, u8, usize, u64, u64)> = Vec::new();
    for (&oa, of) in old_fps {
        for (&na, nf) in new_fps {
            let d = of.distance(nf);
            let shared_imp = of.shared_imports(nf);
            let shared_str = of.shared_strings(nf);
            let max_insns = of.total_insns().max(nf.total_insns()).max(1);
            let limit = (max_insns / 2 + 6).max(6) + ((shared_imp + shared_str) as u64) * 4;
            if d > limit {
                continue;
            }
            let hash_mismatch = u8::from(of.norm_hash != nf.norm_hash);
            let shared = shared_imp + shared_str;
            candidates.push((d, hash_mismatch, usize::MAX - shared, oa, na));
        }
    }
    candidates.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then(a.1.cmp(&b.1))
            .then(a.2.cmp(&b.2))
            .then(a.3.cmp(&b.3))
            .then(a.4.cmp(&b.4))
    });

    let mut used_old: BTreeSet<u64> = BTreeSet::new();
    let mut used_new: BTreeSet<u64> = BTreeSet::new();
    let mut raw_pairs: Vec<(u64, u64, u64)> = Vec::new();
    for (d, _, _, oa, na) in candidates {
        if used_old.contains(&oa) || used_new.contains(&na) {
            continue;
        }
        used_old.insert(oa);
        used_new.insert(na);
        raw_pairs.push((oa, na, d));
    }
    raw_pairs.sort_by_key(|&(oa, _, _)| oa);

    let mut matched = Vec::with_capacity(raw_pairs.len());
    let mut old_to_pair = BTreeMap::new();
    let mut new_to_pair = BTreeMap::new();
    let mut modified_count = 0usize;
    let mut token_set: BTreeSet<String> = BTreeSet::new();

    for (pair_id, (oa, na, d)) in raw_pairs.into_iter().enumerate() {
        let of = &old_fps[&oa];
        let nf = &new_fps[&na];
        let mut reasons = Vec::new();
        if of.bb_count != nf.bb_count || of.edge_count != nf.edge_count {
            reasons.push("cfg".to_string());
        }
        if of.histogram != nf.histogram || of.out_degree != nf.out_degree {
            reasons.push("histogram".to_string());
        }
        if of.imports != nf.imports {
            reasons.push("imports".to_string());
        }
        if of.strings != nf.strings {
            reasons.push("strings".to_string());
        }
        if of.norm_hash != nf.norm_hash {
            reasons.push("instructions".to_string());
        }
        let changed = !reasons.is_empty();
        if changed {
            modified_count += 1;
            token_set.extend(of.strings.iter().cloned());
            token_set.extend(nf.strings.iter().cloned());
        }
        let block_pairs = align_blocks(&of.blocks, &nf.blocks);
        let leak_score = of.leak_score.max(nf.leak_score);

        old_to_pair.insert(oa, pair_id);
        new_to_pair.insert(na, pair_id);
        matched.push(FunctionDiff {
            pair_id,
            old: oa,
            new: na,
            distance: d,
            changed,
            change_reasons: reasons,
            leak_score,
            block_pairs,
        });
    }

    let mut unmatched_old = Vec::new();
    for (&oa, of) in old_fps {
        if !used_old.contains(&oa) {
            unmatched_old.push(oa);
            token_set.extend(of.strings.iter().cloned());
        }
    }
    let mut unmatched_new = Vec::new();
    for (&na, nf) in new_fps {
        if !used_new.contains(&na) {
            unmatched_new.push(na);
            token_set.extend(nf.strings.iter().cloned());
        }
    }

    let diff_tokens = token_set
        .into_iter()
        .filter(|s| !s.is_empty() && s.len() <= 64)
        .map(|s| s.into_bytes())
        .collect();

    BinaryDiff {
        matched,
        old_to_pair,
        new_to_pair,
        unmatched_old,
        unmatched_new,
        modified_count,
        diff_tokens,
    }
}

/// Align basic blocks inside a matched function pair via dynamic programming
/// (Needleman-Wunsch over block normalized hash, call targets, and histograms).
fn align_blocks(old_blocks: &[BlockSig], new_blocks: &[BlockSig]) -> Vec<(usize, usize)> {
    let n = old_blocks.len();
    let m = new_blocks.len();
    if n == 0 || m == 0 {
        return Vec::new();
    }
    if n == m
        && old_blocks
            .iter()
            .zip(new_blocks)
            .all(|(a, b)| a.norm_hash == b.norm_hash)
    {
        return (0..n).map(|i| (i, i)).collect();
    }
    // Bound DP matrix size on unusually large functions.
    if n.saturating_mul(m) > 250_000 {
        return (0..n.min(m)).map(|i| (i, i)).collect();
    }

    const GAP: i32 = -2;
    let w = m + 1;
    let mut dp = vec![0i32; (n + 1) * w];
    for i in 1..=n {
        dp[i * w] = -(i as i32) * 2;
    }
    for (j, slot) in dp.iter_mut().enumerate().take(m + 1).skip(1) {
        *slot = -(j as i32) * 2;
    }
    for i in 1..=n {
        for j in 1..=m {
            let score = block_similarity(&old_blocks[i - 1], &new_blocks[j - 1]);
            let diag = dp[(i - 1) * w + (j - 1)] + score;
            let up = dp[(i - 1) * w + j] + GAP;
            let left = dp[i * w + (j - 1)] + GAP;
            dp[i * w + j] = diag.max(up).max(left);
        }
    }

    let mut aligned = Vec::new();
    let (mut i, mut j) = (n, m);
    while i > 0 && j > 0 {
        let score = block_similarity(&old_blocks[i - 1], &new_blocks[j - 1]);
        let cur = dp[i * w + j];
        if cur == dp[(i - 1) * w + (j - 1)] + score && score > 0 {
            aligned.push((i - 1, j - 1));
            i -= 1;
            j -= 1;
        } else if dp[(i - 1) * w + j] >= dp[i * w + (j - 1)] {
            i -= 1;
        } else {
            j -= 1;
        }
    }
    aligned.reverse();
    aligned
}

fn block_similarity(a: &BlockSig, b: &BlockSig) -> i32 {
    if a.norm_hash == b.norm_hash && a.insn_count > 0 {
        return 10;
    }
    let mut hist_dist = 0i32;
    for k in 0..CATEGORY_COUNT {
        hist_dist += abs_diff(a.histogram[k], b.histogram[k]) as i32;
    }
    if !a.calls.is_empty() && a.calls == b.calls {
        return 6 - hist_dist.min(4);
    }
    if hist_dist <= 2 {
        3 - hist_dist
    } else {
        -4
    }
}

/// Canonical identifier for an executed basic block across two binary versions,
/// stripping pure address relocation differences while preserving genuine branch
/// and block additions/removals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub enum CanonicalBlock {
    Matched { pair_id: usize, block_idx: usize },
    OldOnly { func: u64, block_idx: usize },
    NewOnly { func: u64, block_idx: usize },
    Outside { is_old: bool, addr: u64 },
}

impl CanonicalBlock {
    /// Compact 64-bit encoding used by `FuzzExecutor`'s block hook to hash
    /// canonical paths without allocating per block.
    pub fn as_u64(self) -> u64 {
        match self {
            CanonicalBlock::Matched { pair_id, block_idx } => {
                (1u64 << 60)
                    | (((pair_id as u64) & 0x0fff_ffff) << 32)
                    | ((block_idx as u64) & 0xffff_ffff)
            }
            CanonicalBlock::OldOnly { func, block_idx } => {
                let mut h = Fnv1a::new();
                h.update_bytes(&func.to_le_bytes());
                h.update_bytes(&(block_idx as u64).to_le_bytes());
                (2u64 << 60) | (h.finish() & 0x0fff_ffff_ffff_ffff)
            }
            CanonicalBlock::NewOnly { func, block_idx } => {
                let mut h = Fnv1a::new();
                h.update_bytes(&func.to_le_bytes());
                h.update_bytes(&(block_idx as u64).to_le_bytes());
                (3u64 << 60) | (h.finish() & 0x0fff_ffff_ffff_ffff)
            }
            CanonicalBlock::Outside { is_old, addr } => {
                let tag = if is_old { 4u64 } else { 5u64 };
                (tag << 60) | (addr & 0x0fff_ffff_ffff_ffff)
            }
        }
    }
}

/// Maps concrete block addresses in `old` and `new` executions onto shared
/// `CanonicalBlock` identities so Stage 3 and Stage 4 can compare execution
/// traces across shifted binary layouts.
#[derive(Debug, Clone)]
pub struct TraceCanonicalizer {
    old_spans: Vec<(u64, u64, CanonicalBlock)>,
    new_spans: Vec<(u64, u64, CanonicalBlock)>,
    changed_old_spans: Vec<(u64, u64)>,
    changed_new_spans: Vec<(u64, u64)>,
}

impl TraceCanonicalizer {
    pub fn build(
        old_fps: &BTreeMap<u64, Fingerprint>,
        new_fps: &BTreeMap<u64, Fingerprint>,
        diff: &BinaryDiff,
    ) -> Self {
        let mut old_spans = Vec::new();
        let mut new_spans = Vec::new();
        let mut changed_old_spans = Vec::new();
        let mut changed_new_spans = Vec::new();

        for func_diff in &diff.matched {
            let of = &old_fps[&func_diff.old];
            let nf = &new_fps[&func_diff.new];
            let mut old_to_canon: BTreeMap<usize, usize> = BTreeMap::new();
            let mut new_to_canon: BTreeMap<usize, usize> = BTreeMap::new();
            for (canon_idx, &(oi, ni)) in func_diff.block_pairs.iter().enumerate() {
                old_to_canon.insert(oi, canon_idx);
                new_to_canon.insert(ni, canon_idx);
            }
            for (oi, b) in of.blocks.iter().enumerate() {
                let cb = match old_to_canon.get(&oi) {
                    Some(&canon_idx) => CanonicalBlock::Matched {
                        pair_id: func_diff.pair_id,
                        block_idx: canon_idx,
                    },
                    None => CanonicalBlock::OldOnly {
                        func: func_diff.old,
                        block_idx: oi,
                    },
                };
                old_spans.push((b.start, b.end.max(b.start + 1), cb));
                if func_diff.changed {
                    changed_old_spans.push((b.start, b.end.max(b.start + 1)));
                }
            }
            for (ni, b) in nf.blocks.iter().enumerate() {
                let cb = match new_to_canon.get(&ni) {
                    Some(&canon_idx) => CanonicalBlock::Matched {
                        pair_id: func_diff.pair_id,
                        block_idx: canon_idx,
                    },
                    None => CanonicalBlock::NewOnly {
                        func: func_diff.new,
                        block_idx: ni,
                    },
                };
                new_spans.push((b.start, b.end.max(b.start + 1), cb));
                if func_diff.changed {
                    changed_new_spans.push((b.start, b.end.max(b.start + 1)));
                }
            }
        }

        for &oa in &diff.unmatched_old {
            if let Some(of) = old_fps.get(&oa) {
                for (oi, b) in of.blocks.iter().enumerate() {
                    old_spans.push((
                        b.start,
                        b.end.max(b.start + 1),
                        CanonicalBlock::OldOnly {
                            func: oa,
                            block_idx: oi,
                        },
                    ));
                    changed_old_spans.push((b.start, b.end.max(b.start + 1)));
                }
            }
        }
        for &na in &diff.unmatched_new {
            if let Some(nf) = new_fps.get(&na) {
                for (ni, b) in nf.blocks.iter().enumerate() {
                    new_spans.push((
                        b.start,
                        b.end.max(b.start + 1),
                        CanonicalBlock::NewOnly {
                            func: na,
                            block_idx: ni,
                        },
                    ));
                    changed_new_spans.push((b.start, b.end.max(b.start + 1)));
                }
            }
        }

        old_spans.sort_by_key(|&(s, _, _)| s);
        new_spans.sort_by_key(|&(s, _, _)| s);
        changed_old_spans.sort_by_key(|&(s, _)| s);
        changed_new_spans.sort_by_key(|&(s, _)| s);

        Self {
            old_spans,
            new_spans,
            changed_old_spans,
            changed_new_spans,
        }
    }

    pub fn canonicalize(&self, is_old: bool, addr: u64) -> CanonicalBlock {
        let spans = if is_old {
            &self.old_spans
        } else {
            &self.new_spans
        };
        let idx = spans.partition_point(|&(lo, _, _)| lo <= addr);
        if idx > 0 {
            let (lo, hi, cb) = spans[idx - 1];
            if addr >= lo && addr < hi {
                return cb;
            }
        }
        CanonicalBlock::Outside { is_old, addr }
    }

    pub fn canonicalize_trace(&self, is_old: bool, trace: &[u64]) -> Vec<CanonicalBlock> {
        trace
            .iter()
            .map(|&addr| self.canonicalize(is_old, addr))
            .collect()
    }

    /// Build the compact span table + changed-block ranges passed into
    /// `FuzzExecutor` for Stage 3 fast-path canonical hashing and prioritization.
    pub fn executor_spans(&self, is_old: bool) -> (Vec<CanonSpan>, Vec<AddrSpan>) {
        let spans = if is_old {
            &self.old_spans
        } else {
            &self.new_spans
        };
        let changed = if is_old {
            &self.changed_old_spans
        } else {
            &self.changed_new_spans
        };
        let mapped = spans
            .iter()
            .map(|&(lo, hi, cb)| (lo, hi, cb.as_u64()))
            .collect();
        (mapped, changed.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fp(bb: u32, edges: u32, out: u32, hist: [u32; 8], imports: &[&str]) -> Fingerprint {
        Fingerprint {
            bb_count: bb,
            edge_count: edges,
            out_degree: out,
            histogram: hist,
            imports: imports.iter().map(|s| s.to_string()).collect(),
            strings: BTreeSet::new(),
            norm_hash: 0x1234,
            leak_score: 0,
            blocks: Vec::new(),
        }
    }

    fn blk(start: u64, hash: u64, calls: &[&str]) -> BlockSig {
        BlockSig {
            start,
            end: start + 16,
            insn_count: 4,
            histogram: [1, 1, 0, 1, 1, 0, 0, 0],
            calls: calls.iter().map(|s| s.to_string()).collect(),
            norm_hash: hash,
        }
    }

    #[test]
    fn identical_sets_match_by_identity() {
        let mut m = BTreeMap::new();
        m.insert(0x1000, fp(3, 4, 2, [1, 1, 1, 1, 1, 1, 1, 1], &["recv"]));
        m.insert(0x2000, fp(7, 9, 5, [2, 0, 3, 1, 4, 2, 2, 0], &["malloc"]));
        let matches = match_versions(&m, &m);
        assert_eq!(matches.len(), 2);
        for mm in &matches {
            assert_eq!(mm.old, mm.new);
            assert_eq!(mm.distance, 0);
        }
    }

    #[test]
    fn nearest_neighbor_picks_closest() {
        let mut old = BTreeMap::new();
        old.insert(0x1000, fp(3, 4, 2, [1, 1, 1, 1, 1, 1, 1, 1], &[]));
        let mut new = BTreeMap::new();
        new.insert(0x9000, fp(3, 4, 2, [1, 1, 1, 1, 1, 1, 1, 2], &[]));
        new.insert(0xa000, fp(30, 40, 20, [9; 8], &[]));
        let matches = match_versions(&old, &new);
        assert_eq!(matches[0].new, 0x9000);
        assert_eq!(matches[0].distance, 1);
    }

    #[test]
    fn shared_imports_break_ties() {
        let mut old = BTreeMap::new();
        old.insert(0x1000, fp(3, 4, 2, [1; 8], &["recv", "free"]));
        let mut new = BTreeMap::new();
        new.insert(0x8000, fp(4, 4, 2, [1; 8], &["recv", "free"]));
        new.insert(0x9000, fp(2, 4, 2, [1; 8], &["printf"]));
        let matches = match_versions(&old, &new);
        assert_eq!(matches[0].new, 0x8000);
    }

    #[test]
    fn category_maps_loads_and_stores_first() {
        assert_eq!(category("ldr"), CAT_LOAD);
        assert_eq!(category("str"), CAT_STORE);
        assert_eq!(category("push"), CAT_STORE);
        assert_eq!(category("pop"), CAT_LOAD);
        assert_eq!(category("bl"), CAT_BRANCH);
        assert_eq!(category("beq"), CAT_BRANCH);
        assert_eq!(category("add"), CAT_ARITH);
        assert_eq!(category("mov"), CAT_DATAMOVE);
        assert_eq!(category("cmp"), CAT_COMPARE);
        assert_eq!(category("orr"), CAT_LOGIC);
        assert_eq!(category("svc"), CAT_OTHER);
    }

    #[test]
    fn diff_detects_instruction_and_import_patch_even_when_distance_is_zero() {
        let mut old = BTreeMap::new();
        old.insert(0x1000, fp(2, 2, 1, [2, 1, 0, 1, 1, 0, 0, 0], &["strcpy"]));

        let mut new = BTreeMap::new();
        let mut nf = fp(2, 2, 1, [2, 1, 0, 1, 1, 0, 0, 0], &["strncpy"]);
        nf.norm_hash = 0x5678;
        new.insert(0x1040, nf);

        let diff = diff_fingerprints(&old, &new);
        assert_eq!(diff.matched.len(), 1);
        assert_eq!(diff.modified_count, 1);
        assert!(diff.matched[0].changed);
        assert!(diff.matched[0]
            .change_reasons
            .contains(&"imports".to_string()));
        assert!(diff.matched[0]
            .change_reasons
            .contains(&"instructions".to_string()));
    }

    #[test]
    fn diff_threshold_keeps_added_function_unmatched() {
        let mut old = BTreeMap::new();
        old.insert(0x1000, fp(2, 1, 0, [1, 1, 0, 0, 1, 0, 0, 0], &[]));

        let mut new = BTreeMap::new();
        new.insert(0x1000, fp(2, 1, 0, [1, 1, 0, 0, 1, 0, 0, 0], &[]));
        new.insert(0x9000, fp(40, 60, 12, [20; 8], &["malloc", "recv"]));

        let diff = diff_fingerprints(&old, &new);
        assert_eq!(diff.matched.len(), 1);
        assert_eq!(diff.unmatched_new, vec![0x9000]);
        assert!(diff.unmatched_old.is_empty());
    }

    #[test]
    fn canonicalizer_aligns_shifted_blocks_and_flags_inserted_block() {
        let mut old = BTreeMap::new();
        let mut of = fp(2, 1, 0, [2, 2, 0, 2, 2, 0, 0, 0], &["recv"]);
        of.norm_hash = 10;
        of.blocks = vec![blk(0x1000, 0xaa, &["recv"]), blk(0x1010, 0xbb, &[])];
        old.insert(0x1000, of);

        let mut new = BTreeMap::new();
        let mut nf = fp(3, 3, 0, [3, 3, 0, 3, 3, 0, 0, 0], &["recv"]);
        nf.norm_hash = 20;
        nf.blocks = vec![
            blk(0x2000, 0xaa, &["recv"]),
            blk(0x2010, 0xcc, &[]), // inserted bounds check block
            blk(0x2020, 0xbb, &[]),
        ];
        new.insert(0x2000, nf);

        let diff = diff_fingerprints(&old, &new);
        let canon = TraceCanonicalizer::build(&old, &new, &diff);
        // Matched first and last blocks map identically despite address shift.
        assert_eq!(
            canon.canonicalize(true, 0x1000),
            canon.canonicalize(true, 0x1004)
        );
        assert_eq!(
            canon.canonicalize(true, 0x1000),
            canon.canonicalize(false, 0x2000)
        );
        assert_eq!(
            canon.canonicalize(true, 0x1010),
            canon.canonicalize(false, 0x2020)
        );
        // Inserted middle block in new has a distinct NewOnly canonical identity.
        assert!(matches!(
            canon.canonicalize(false, 0x2010),
            CanonicalBlock::NewOnly {
                func: 0x2000,
                block_idx: 1
            }
        ));
    }
}
