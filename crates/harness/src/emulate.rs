//! Phase 4.1 — the Unicorn execution context and import hooks.
//!
//! A candidate is a dynamically-linked binary whose library calls (recv,
//! malloc, memcpy, ...) resolve into a libc that Unicorn does not load. We map
//! the whole process image plus a stack and a heap, then hook every PLT stub
//! address: a call into the library is intercepted and a small faithful model
//! of that function runs instead, after which control returns to the caller.
//! `recv`/`recvfrom` deliver the fuzz input into the receive buffer, which is
//! how input is injected; `malloc` hands out heap chunks so real pointers flow
//! and later stages can watch them; `memcpy`/`strcpy`/... move bytes for real
//! so overflows actually happen. Any unmodelled import returns zero so the run
//! does not fault on an unmapped library address.

use std::collections::{BTreeMap, HashSet};

use unicorn_engine::unicorn_const::{Arch, HookType, Mode, Prot};
use unicorn_engine::{RegisterARM, Unicorn};

use crate::image::{CpuMode, Image};
use crate::snapshot::{MemoryRegion, RegisterFile, Snapshot};

const PAGE: u64 = 0x1000;
const STACK_BASE: u64 = 0x7000_0000;
const STACK_SIZE: u64 = 0x0010_0000;
const HEAP_BASE: u64 = 0x6000_0000;
const HEAP_SIZE: u64 = 0x0040_0000;
/// Dedicated region holding the injected input (the Model B constructed
/// buffer); its address is the injection point Stage 3 overwrites each run.
const INPUT_REGION: u64 = 0x4000_0000;
const INPUT_REGION_SIZE: u64 = 0x0001_0000;
/// Address the initial return register points at; reaching it ends the run.
const STOP_ADDR: u64 = 0x5555_0000;
/// Safety ceiling on executed instructions for a single run.
const RUN_INSN_LIMIT: usize = 2_000_000;
/// Cap on bytes scanned/copied by string imports, to bound runaway loops.
const STRING_SCAN_CAP: u64 = 0x10000;
/// Ceiling on pages mapped on demand, so a wild pointer walk terminates.
const LAZY_MAP_CAP: usize = 2048;
/// Instruction ceiling on the DDESS discovery run from the ISF entry to recv.
/// If recv is not reached within this many instructions the run is abandoned
/// and the Model B fallback is used.
const DDESS_INSN_LIMIT: usize = 500_000;
/// A plausible non-zero socket descriptor seeded into r0 at the ISF entry, so a
/// `if (fd < 0)` style guard does not early-exit before recv.
const PLAUSIBLE_FD: u64 = 4;
/// Half-width of the stack window, around the entry stack pointer, used only to
/// label a demand-discovered dependency as stack-resident for the weak-spot
/// report. Classification is advisory; it does not change execution.
const STACK_CLASS_WINDOW: u64 = 0x0002_0000;
/// Bound on how many guard-directed repair attempts DDESS makes (across all
/// weak spots and candidate values combined) before giving up and shipping
/// Model B, same as today. A disclosed first guess, same spirit as
/// EXPLOIT_STACK_DEPTH.
const GUARD_REPAIR_BUDGET: usize = 8;
/// How many instructions forward of a weak-spot load guard repair scans for
/// the compare that consumes it.
const GUARD_SCAN_WINDOW: usize = 8;

/// A load the DDESS discovery run saw from an address never written in this run
/// and not part of the loaded image — a genuine entry-state dependency the
/// static construction could not supply. Recorded, not silently zero-filled.
#[derive(Clone)]
pub struct WeakSpot {
    /// Instruction that performed the uninitialised load.
    pub pc: u64,
    /// Coarse region the loaded address fell in: stack, heap, or global.
    pub class: String,
    /// The address actually read — needed to pin a concrete value there if
    /// guard-directed repair (below) later decides this dependency must be
    /// something other than zero.
    pub address: u64,
}

/// One entry-state dependency DDESS pinned to a concrete, non-zero value
/// instead of the default zero-fill, because the discovery run's own
/// disassembly showed exactly which value a nearby comparison needed to keep
/// walking toward recv rather than returning early. Recorded explicitly, same
/// honesty principle as `WeakSpot` — a pinned value is never invented
/// silently, and this list says precisely which ones were and why.
#[derive(Clone)]
pub struct SynthesizedGuard {
    /// The weak-spot load this value was pinned for.
    pub dependency_pc: u64,
    pub address: u64,
    pub pinned_value: u32,
    /// The compare instruction whose outcome motivated this value.
    pub compare_pc: u64,
    pub compare_mnemonic: String,
}

/// What demand-driven entry-state synthesis produced for one Call Chain Unit:
/// whether it reached recv from the ISF entry with a genuine frame, how many
/// objects it had to materialise, and the dependencies it left controlled.
#[derive(Clone)]
pub struct DdessReport {
    /// "ddess" when the entry run reached recv; "model_b_fallback" otherwise.
    pub model: String,
    pub reached_recv: bool,
    pub materialized_objects: usize,
    pub uninit_dependency_sites: usize,
    pub weak_spots: Vec<WeakSpot>,
    pub fell_back: bool,
    pub fallback_reason: Option<String>,
    /// Diagnostics from the discovery run, kept even when it fell back: how many
    /// recv calls it reached, and the PC where the entry run stopped.
    pub discovery_recv_calls: usize,
    pub discovery_final_pc: u64,
    /// The length (r2) actually observed at the real recv call during the
    /// discovery run, when one was reached -- ARCHITECTURE.md's own §96-97
    /// dynamic confirmation: trust what the binary itself asked for over the
    /// static pass's guess. None when recv was never reached (model_b
    /// fallback), in which case nothing here changes from before.
    pub dynamic_recv_len: Option<u64>,
    /// Entry-state dependencies guard-directed repair pinned to a concrete
    /// value to reach recv at all. Empty when recv was reached without needing
    /// any (today's ordinary case), or when it was never reached.
    pub synthesized_guards: Vec<SynthesizedGuard>,
}

/// Mutable state shared with the import hooks.
pub struct EmuContext {
    imports_by_addr: BTreeMap<u64, String>,
    heap_next: u64,
    heap_end: u64,
    fuzz_input: Vec<u8>,
    recv_calls: usize,
    last_recv_buffer: Option<u64>,
    last_recv_len: Option<u64>,
    last_recv_delivered: Option<u64>,
    import_hits: BTreeMap<String, usize>,
    lazy_pages: HashSet<u64>,
    /// When set, the run halts the moment input is delivered at recv; used to
    /// prove injection in isolation rather than drive the downstream path.
    stop_after_recv: bool,
    /// Demand-driven entry-state synthesis (DDESS) mode. When set, the run
    /// tracks which pages it has written so a load from a never-written,
    /// non-image address is recognised as a genuine entry-state dependency.
    ddess: bool,
    /// Pages written during this run, seeded with the loaded image pages. A
    /// read whose page is absent is an uninitialised (dependency) load.
    written_pages: HashSet<u64>,
    /// Entry stack pointer, for classifying a dependency as stack-resident.
    entry_sp: u64,
    /// Distinct instructions that performed an uninitialised load, with the
    /// region their address fell in.
    uninit_sites: BTreeMap<u64, WeakSpot>,
    /// `uninit_sites`' keys in the order they were first seen -- the BTreeMap
    /// itself sorts by address, not by when the dependency was encountered,
    /// and guard-directed repair needs the latter (the earliest dependency is
    /// the one most likely gating the branch that returned before recv).
    uninit_order: Vec<u64>,
    /// Addresses guard-directed repair wants pinned to a concrete value, not
    /// the default zero, the next time the unmapped-page hook maps them.
    pinned_overrides: BTreeMap<u64, u32>,
}

/// The product of snapshot construction: the injection-point snapshot plus a
/// report of a forward validation run from it.
pub struct SnapshotBuild {
    pub snapshot: Snapshot,
    /// How the forward run ended: cleanly at the exit sentinel, at the
    /// instruction ceiling (loop), or on an unresolved fault.
    pub forward_status: ForwardStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardStatus {
    ReachedExit,
    HitCeiling,
    Faulted(String),
}

impl ForwardStatus {
    /// A harness survives an input when its run reaches a controlled terminal
    /// — a clean exit or the instruction-ceiling loop terminal — rather than
    /// an unresolved emulator or construction fault.
    pub fn survived(&self) -> bool {
        matches!(self, ForwardStatus::ReachedExit | ForwardStatus::HitCeiling)
    }
}

/// Build the Model B injection-point snapshot: stage the constructed input
/// buffer, set the registers as they stand just after recv returns (buffer in
/// r1, received length in r0), place PC at the instruction after the recv
/// call, and capture CPU and memory state there. Then run forward from that
/// state to confirm it terminates without an unresolved fault.
pub fn build_snapshot(
    image: &Image,
    recv_site: u64,
    length: u64,
    input: &[u8],
) -> Result<SnapshotBuild, String> {
    let inner = || -> Result<SnapshotBuild, unicorn_engine::uc_error> {
        let mut uc = build_uc(image, input.to_vec(), false, false, BTreeMap::new())?;
        let resume = stage_injection_state(&mut uc, image, recv_site, length, input)?;

        let snapshot = Snapshot {
            registers: read_registers(&uc, resume)?,
            regions: capture_regions(&uc)?,
            injection_buffer: INPUT_REGION,
            injection_max_length: length,
            exit_condition: STOP_ADDR,
        };

        // Forward validation run from the captured state.
        let forward_status = forward_run(&mut uc, resume)?;
        Ok(SnapshotBuild {
            snapshot,
            forward_status,
        })
    };
    inner().map_err(|e| format!("{e:?}"))
}

/// Run one synthetic input through the Model B injection state and report how
/// the forward run terminated, without capturing a full snapshot. Used by the
/// four-input validation (Phase 4.3).
pub fn run_injection_forward(
    image: &Image,
    recv_site: u64,
    length: u64,
    input: &[u8],
) -> ForwardStatus {
    let inner = || -> Result<ForwardStatus, unicorn_engine::uc_error> {
        let mut uc = build_uc(image, input.to_vec(), false, false, BTreeMap::new())?;
        let resume = stage_injection_state(&mut uc, image, recv_site, length, input)?;
        forward_run(&mut uc, resume)
    };
    inner().unwrap_or_else(|e| ForwardStatus::Faulted(format!("setup: {e:?}")))
}

/// Demand-driven entry-state synthesis (DDESS). Rather than fabricating the
/// post-recv frame (Model B), run the Call Chain Unit from its ISF entry so the
/// prologue establishes a genuine frame, demand-materialising the memory the
/// code reads from unset pointers as it goes, until execution reaches recv
/// naturally. A snapshot captured at the post-recv return then carries a real
/// saved return address, so a later overflow corrupts the real frame instead of
/// a seeded one. If recv is not reached within the instruction ceiling (for
/// example an unset pointer gates an early return), this falls back to the
/// Model B snapshot and records why.
pub fn build_entry_snapshot(
    image: &Image,
    isf: u64,
    recv_site: u64,
    length: u64,
    input: &[u8],
) -> (SnapshotBuild, DdessReport) {
    let (maybe_build, report) = synthesize_entry_snapshot(image, isf, length, input);
    match maybe_build {
        Some(build) if report.reached_recv => (build, report),
        // recv not reached (or setup error): keep the discovery diagnostics in
        // the report, but ship the fabricated Model B frame, honestly flagged.
        _ => {
            let build = build_snapshot(image, recv_site, length, input)
                .unwrap_or_else(|e| panic!("model B fallback snapshot failed: {e}"));
            (build, report)
        }
    }
}

/// One discovery run's outcome: the live Unicorn context (kept so the caller
/// can continue into `forward_run`/`capture_regions` on success) plus the
/// diagnostics `DdessReport` needs either way.
struct DiscoveryRun {
    uc: Unicorn<'static, EmuContext>,
    recv_calls: usize,
    final_pc: u64,
    weak_spots: Vec<WeakSpot>,
    weak_spot_order: Vec<u64>,
    materialized: usize,
}

/// Run the ISF entry to recv (or until it gives up), with `pinned` addresses
/// forced to a concrete value instead of the default zero-fill the first time
/// the unmapped-page hook maps their page. An empty `pinned` map is today's
/// ordinary, unmodified discovery run.
fn run_discovery(
    image: &Image,
    isf: u64,
    input: &[u8],
    pinned: BTreeMap<u64, u32>,
) -> Result<DiscoveryRun, unicorn_engine::uc_error> {
    let mut uc = build_uc(image, input.to_vec(), true, true, pinned)?;
    let fp = STACK_BASE + STACK_SIZE / 2;
    uc.reg_write(RegisterARM::R0, PLAUSIBLE_FD)?;
    uc.reg_write(RegisterARM::R1, 0)?;
    uc.reg_write(RegisterARM::R2, 0)?;
    uc.reg_write(RegisterARM::R3, 0)?;
    uc.reg_write(RegisterARM::SP, fp)?;
    uc.reg_write(RegisterARM::LR, STOP_ADDR)?;
    let entry = thumb_adjust(image, isf);
    // Discovery run: the recv hook (stop_after_recv) halts us the moment
    // input is delivered, having set PC to the return address.
    let _ = uc.emu_start(entry, STOP_ADDR, 0, DDESS_INSN_LIMIT);

    let recv_calls = uc.get_data().recv_calls;
    let final_pc = uc.reg_read(RegisterARM::PC)?;
    let weak_spots: Vec<WeakSpot> = uc.get_data().uninit_sites.values().cloned().collect();
    let weak_spot_order = uc.get_data().uninit_order.clone();
    let materialized = uc.get_data().lazy_pages.len();
    Ok(DiscoveryRun {
        uc,
        recv_calls,
        final_pc,
        weak_spots,
        weak_spot_order,
        materialized,
    })
}

/// Guard-directed entry-state repair: when the ordinary demand-driven
/// synthesis above returns having never reached recv, this is almost always
/// because one dependency it zero-filled fed a comparison that gates an early
/// return (the documented `if (conn->state != READY) return;` case) -- not a
/// case needing joint, simultaneous constraint solving, just the wrong single
/// value. For each weak spot, in the order the failed run actually hit them
/// (the earliest is the likeliest to be the one gating the whole run), this
/// disassembles the few instructions after the dependency's own load to find
/// the first comparison against an immediate that consumes it, and retries the
/// whole discovery run once per candidate value drawn from that immediate --
/// never a blind guess, always a value the binary's own code was actually
/// compared against. Bounded by `GUARD_REPAIR_BUDGET` attempts total; returns
/// `None` (unchanged behaviour: Model B fallback) if none of them reach recv.
fn attempt_guard_repair(
    image: &Image,
    isf: u64,
    input: &[u8],
    failed: &DiscoveryRun,
) -> Option<(DiscoveryRun, Vec<SynthesizedGuard>)> {
    let cs = build_capstone_for_repair(image.entry_mode).ok()?;
    let addr_of: BTreeMap<u64, u64> = failed
        .weak_spots
        .iter()
        .map(|w| (w.pc, w.address))
        .collect();

    let mut attempts = 0usize;
    for &dep_pc in &failed.weak_spot_order {
        let Some(&dep_addr) = addr_of.get(&dep_pc) else {
            continue;
        };
        let Some(compare) = scan_for_immediate_compare(&cs, image, dep_pc) else {
            continue;
        };
        for candidate in candidate_values(compare.immediate) {
            if attempts >= GUARD_REPAIR_BUDGET {
                return None;
            }
            attempts += 1;
            let mut pinned = BTreeMap::new();
            pinned.insert(dep_addr, candidate);
            let Ok(retry) = run_discovery(image, isf, input, pinned) else {
                continue;
            };
            if retry.recv_calls > 0 {
                let guard = SynthesizedGuard {
                    dependency_pc: dep_pc,
                    address: dep_addr,
                    pinned_value: candidate,
                    compare_pc: compare.pc,
                    compare_mnemonic: compare.mnemonic.clone(),
                };
                return Some((retry, vec![guard]));
            }
        }
    }
    None
}

/// Candidate concrete values to try for a dependency feeding a comparison
/// against `immediate`: the immediate itself (satisfies an equality gate
/// directly -- the dominant case, e.g. `state == READY`), then its
/// neighbours (satisfies an inequality/range gate the other way). Zero is
/// deliberately not included: that is the default DDESS already tried before
/// giving up, and is exactly what led here.
fn candidate_values(immediate: i64) -> Vec<u32> {
    let mut out = Vec::new();
    if immediate != 0 {
        // Zero is what the default DDESS zero-fill already tried and failed
        // with; never waste a retry repeating it.
        out.push(immediate as u32);
        out.push((immediate - 1) as u32);
    }
    out.push((immediate + 1) as u32);
    out
}

struct ImmediateCompare {
    pc: u64,
    mnemonic: String,
    immediate: i64,
}

/// Decode forward from `start` (the weak-spot load's own address) for up to
/// `GUARD_SCAN_WINDOW` instructions, looking for the first compare-class
/// instruction (`cmp`/`cmn`/`tst`/`teq`) whose first operand is the register
/// the load wrote into and whose second operand is an immediate. This is the
/// local, load-then-compare shape an "is this struct ready" gate actually
/// compiles to; it does not attempt to resolve a register-vs-register compare
/// or a multi-instruction expression, which is this repair's known limit.
fn scan_for_immediate_compare(
    cs: &capstone::Capstone,
    image: &Image,
    start: u64,
) -> Option<ImmediateCompare> {
    let load = decode_insn_at(cs, image, start)?;
    let dest = reg_operand(&load, 0)?.to_string();
    let step = match image.entry_mode {
        CpuMode::Arm => 4u64,
        CpuMode::Thumb => 2u64,
    };
    let mut addr = start + step;
    for _ in 0..GUARD_SCAN_WINDOW {
        let Some(insn) = decode_insn_at(cs, image, addr) else {
            break;
        };
        let is_compare = ["cmp", "cmn", "tst", "teq"]
            .iter()
            .any(|m| insn.mnemonic.starts_with(m));
        if is_compare && reg_operand(&insn, 0) == Some(dest.as_str()) {
            if let Some(imm) = imm_operand(&insn, 1) {
                return Some(ImmediateCompare {
                    pc: insn.addr,
                    mnemonic: insn.mnemonic.clone(),
                    immediate: imm,
                });
            }
        }
        addr += step;
    }
    None
}

struct RepairInsn {
    addr: u64,
    mnemonic: String,
    operands: Vec<RepairOperand>,
}

enum RepairOperand {
    Reg(String),
    Imm(i64),
    Other,
}

fn reg_operand(insn: &RepairInsn, index: usize) -> Option<&str> {
    match insn.operands.get(index) {
        Some(RepairOperand::Reg(r)) => Some(r.as_str()),
        _ => None,
    }
}

fn imm_operand(insn: &RepairInsn, index: usize) -> Option<i64> {
    match insn.operands.get(index) {
        Some(RepairOperand::Imm(v)) => Some(*v),
        _ => None,
    }
}

fn build_capstone_for_repair(mode: CpuMode) -> Result<capstone::Capstone, capstone::Error> {
    use capstone::prelude::*;
    let arch_mode = match mode {
        CpuMode::Arm => capstone::arch::arm::ArchMode::Arm,
        CpuMode::Thumb => capstone::arch::arm::ArchMode::Thumb,
    };
    Capstone::new().arm().mode(arch_mode).detail(true).build()
}

fn decode_insn_at(cs: &capstone::Capstone, image: &Image, addr: u64) -> Option<RepairInsn> {
    use capstone::arch::arm::ArmOperandType;
    use capstone::prelude::*;
    let region = image.region_of(addr)?;
    let file_off = (addr - region.vaddr) as usize;
    if file_off >= region.bytes.len() {
        return None;
    }
    let slice = &region.bytes[file_off..];
    let insns = cs.disasm_count(slice, addr, 1).ok()?;
    let insn = insns.iter().next()?;
    let mut operands = Vec::new();
    if let Ok(detail) = cs.insn_detail(insn) {
        if let Some(arm) = detail.arch_detail().arm() {
            for op in arm.operands() {
                operands.push(match op.op_type {
                    ArmOperandType::Reg(id) => {
                        RepairOperand::Reg(cs.reg_name(id).unwrap_or_default())
                    }
                    ArmOperandType::Imm(v) => RepairOperand::Imm(v as i64),
                    _ => RepairOperand::Other,
                });
            }
        }
    }
    Some(RepairInsn {
        addr: insn.address(),
        mnemonic: insn.mnemonic().unwrap_or("").to_string(),
        operands,
    })
}

/// Run from the ISF entry to recv with demand materialisation, then capture the
/// snapshot at the genuine post-recv return. Returns `Some(build)` when recv
/// was reached; the report always carries the discovery diagnostics (recv count
/// reached, where it stopped, dependencies seen), even on the fallback path, so
/// the reason is never lost.
fn synthesize_entry_snapshot(
    image: &Image,
    isf: u64,
    length: u64,
    input: &[u8],
) -> (Option<SnapshotBuild>, DdessReport) {
    let inner = || -> Result<(Option<SnapshotBuild>, DdessReport), unicorn_engine::uc_error> {
        let pinned: BTreeMap<u64, u32> = BTreeMap::new();
        let mut discovery = run_discovery(image, isf, input, pinned)?;
        let mut synthesized_guards: Vec<SynthesizedGuard> = Vec::new();

        if discovery.recv_calls == 0 {
            if let Some((repaired, guards)) = attempt_guard_repair(image, isf, input, &discovery) {
                discovery = repaired;
                synthesized_guards = guards;
            }
        }

        let DiscoveryRun {
            mut uc,
            recv_calls,
            final_pc,
            weak_spots,
            materialized,
            ..
        } = discovery;

        if recv_calls == 0 {
            // recv was never reached, even after guard-directed repair;
            // caller ships Model B.
            let report = DdessReport {
                model: "model_b_fallback".to_string(),
                reached_recv: false,
                materialized_objects: materialized,
                uninit_dependency_sites: weak_spots.len(),
                weak_spots,
                fell_back: true,
                fallback_reason: Some("recv not reached from ISF entry".to_string()),
                discovery_recv_calls: 0,
                discovery_final_pc: final_pc,
                dynamic_recv_len: None,
                synthesized_guards,
            };
            return Ok((None, report));
        }

        // The real r2 at the actual recv call, observed by the import hook --
        // ARCHITECTURE.md's dynamic confirmation: prefer this over the
        // caller-supplied, static-guess-derived `length` whenever it was
        // actually observed, same as the static-vs-dynamic canary pass
        // described for propagation-point confirmation elsewhere in Stage 2.
        // Reported as-is even when zero (an honest diagnostic: it means this
        // CCU's length itself depends on an entry-state dependency DDESS
        // zero-filled, the same family of gap as the documented httpd case),
        // but a zero length is never actually used to override the guess --
        // it would leave nothing injectable, strictly worse than the guess
        // it would replace.
        let dynamic_recv_len = uc.get_data().last_recv_len;
        let usable_recv_len = dynamic_recv_len.filter(|&l| l > 0);
        let resume = final_pc;
        let snapshot = Snapshot {
            registers: read_registers(&uc, resume)?,
            regions: capture_regions(&uc)?,
            injection_buffer: INPUT_REGION,
            injection_max_length: usable_recv_len.unwrap_or(length),
            exit_condition: STOP_ADDR,
        };
        let forward_status = forward_run(&mut uc, resume)?;

        let report = DdessReport {
            model: "ddess".to_string(),
            reached_recv: true,
            materialized_objects: materialized,
            uninit_dependency_sites: weak_spots.len(),
            weak_spots,
            fell_back: false,
            fallback_reason: None,
            discovery_recv_calls: recv_calls,
            discovery_final_pc: final_pc,
            dynamic_recv_len,
            synthesized_guards,
        };
        Ok((
            Some(SnapshotBuild {
                snapshot,
                forward_status,
            }),
            report,
        ))
    };
    inner().unwrap_or_else(|e| {
        (
            None,
            DdessReport {
                model: "model_b_fallback".to_string(),
                reached_recv: false,
                materialized_objects: 0,
                uninit_dependency_sites: 0,
                weak_spots: Vec::new(),
                fell_back: true,
                fallback_reason: Some(format!("ddess setup: {e:?}")),
                discovery_recv_calls: 0,
                discovery_final_pc: 0,
                dynamic_recv_len: None,
                synthesized_guards: Vec::new(),
            },
        )
    })
}

/// One synthetic input through the DDESS entry run, reporting how the forward
/// run from the genuine post-recv state terminated. Used to validate a DDESS
/// harness the same way `run_injection_forward` validates a Model B one.
pub fn entry_forward(image: &Image, isf: u64, length: u64, input: &[u8]) -> ForwardStatus {
    match synthesize_entry_snapshot(image, isf, length, input) {
        (Some(build), _) => build.forward_status,
        (None, report) => ForwardStatus::Faulted(format!(
            "ddess: {}",
            report.fallback_reason.unwrap_or_default()
        )),
    }
}

/// Construct the register and memory state as it stands just after recv
/// returns (Model B): input staged in the injection buffer, buffer in r1,
/// received length in r0, the frame pointer (r11, and r7 for Thumb frames)
/// seeded to the stack since starting mid-function skips the prologue that
/// would set it. Returns the resume address (the instruction after the recv
/// call), with the Thumb bit applied when needed.
fn stage_injection_state(
    uc: &mut Unicorn<EmuContext>,
    image: &Image,
    recv_site: u64,
    length: u64,
    input: &[u8],
) -> Result<u64, unicorn_engine::uc_error> {
    let delivered = (length as usize).min(input.len()) as u64;
    if delivered > 0 {
        uc.mem_write(INPUT_REGION, &input[..delivered as usize])?;
    }
    let fp = STACK_BASE + STACK_SIZE / 2;
    let resume = thumb_adjust(image, recv_site + 4);
    uc.reg_write(RegisterARM::R0, delivered)?;
    uc.reg_write(RegisterARM::R1, INPUT_REGION)?;
    uc.reg_write(RegisterARM::R2, length)?;
    uc.reg_write(RegisterARM::R3, 0)?;
    uc.reg_write(RegisterARM::SP, fp)?;
    uc.reg_write(RegisterARM::R7, fp)?;
    uc.reg_write(RegisterARM::R11, fp)?;
    uc.reg_write(RegisterARM::LR, STOP_ADDR)?;
    uc.reg_write(RegisterARM::PC, resume)?;
    Ok(resume)
}

fn forward_run(
    uc: &mut Unicorn<EmuContext>,
    resume: u64,
) -> Result<ForwardStatus, unicorn_engine::uc_error> {
    match uc.emu_start(resume, STOP_ADDR, 0, RUN_INSN_LIMIT) {
        Err(e) => Ok(ForwardStatus::Faulted(format!("{e:?}"))),
        Ok(()) => {
            let pc = uc.reg_read(RegisterARM::PC)?;
            if pc == STOP_ADDR {
                Ok(ForwardStatus::ReachedExit)
            } else {
                Ok(ForwardStatus::HitCeiling)
            }
        }
    }
}

fn read_registers(
    uc: &Unicorn<EmuContext>,
    pc: u64,
) -> Result<RegisterFile, unicorn_engine::uc_error> {
    let core_ids = [
        RegisterARM::R0,
        RegisterARM::R1,
        RegisterARM::R2,
        RegisterARM::R3,
        RegisterARM::R4,
        RegisterARM::R5,
        RegisterARM::R6,
        RegisterARM::R7,
        RegisterARM::R8,
        RegisterARM::R9,
        RegisterARM::R10,
        RegisterARM::R11,
        RegisterARM::R12,
    ];
    let mut core = [0u64; 13];
    for (slot, id) in core.iter_mut().zip(core_ids) {
        *slot = uc.reg_read(id)?;
    }
    Ok(RegisterFile {
        core,
        sp: uc.reg_read(RegisterARM::SP)?,
        lr: uc.reg_read(RegisterARM::LR)?,
        pc,
        cpsr: uc.reg_read(RegisterARM::CPSR)?,
    })
}

/// Read every mapped region's contents, in ascending address order, for the
/// snapshot handed to Stage 3.
fn capture_regions(
    uc: &Unicorn<EmuContext>,
) -> Result<Vec<MemoryRegion>, unicorn_engine::uc_error> {
    let mut regions = uc.mem_regions()?;
    regions.sort_by_key(|r| r.begin);
    let mut out = Vec::with_capacity(regions.len());
    for region in regions {
        // Unicorn reports `end` as the last valid address, inclusive.
        let size = (region.end - region.begin + 1) as usize;
        let mut bytes = vec![0u8; size];
        uc.mem_read(region.begin, &mut bytes)?;
        out.push(MemoryRegion {
            address: region.begin,
            bytes,
        });
    }
    Ok(out)
}

fn thumb_adjust(image: &Image, addr: u64) -> u64 {
    match image.entry_mode {
        CpuMode::Thumb => addr | 1,
        CpuMode::Arm => addr,
    }
}

/// Build the emulator: map the process image, stack and heap, and install the
/// PLT import hook and the on-demand page-mapping hook.
fn build_uc(
    image: &Image,
    fuzz_input: Vec<u8>,
    stop_after_recv: bool,
    ddess: bool,
    pinned_overrides: BTreeMap<u64, u32>,
) -> Result<Unicorn<'static, EmuContext>, unicorn_engine::uc_error> {
    let mode = match image.entry_mode {
        CpuMode::Arm => Mode::ARM,
        CpuMode::Thumb => Mode::THUMB,
    };
    // In DDESS mode the loaded image pages count as already initialised, so a
    // read from any other, never-written page is a genuine entry dependency.
    let written_pages = if ddess {
        image_pages(image)
    } else {
        HashSet::new()
    };
    let ctx = EmuContext {
        imports_by_addr: image.imports.clone(),
        heap_next: HEAP_BASE,
        heap_end: HEAP_BASE + HEAP_SIZE,
        fuzz_input,
        recv_calls: 0,
        last_recv_buffer: None,
        last_recv_len: None,
        last_recv_delivered: None,
        import_hits: BTreeMap::new(),
        lazy_pages: HashSet::new(),
        stop_after_recv,
        ddess,
        written_pages,
        entry_sp: STACK_BASE + STACK_SIZE / 2,
        uninit_sites: BTreeMap::new(),
        uninit_order: Vec::new(),
        pinned_overrides,
    };
    let mut uc = Unicorn::new_with_data(Arch::ARM, mode, ctx)?;

    map_process_image(&mut uc, image)?;
    uc.mem_map(STACK_BASE, STACK_SIZE, Prot::ALL)?;
    uc.mem_map(HEAP_BASE, HEAP_SIZE, Prot::ALL)?;
    uc.mem_map(INPUT_REGION, INPUT_REGION_SIZE, Prot::ALL)?;
    uc.mem_map(STOP_ADDR & !(PAGE - 1), PAGE, Prot::ALL)?;

    // Hook the PLT so library calls are modelled instead of jumping into an
    // unmapped libc.
    if let (Some(&lo), Some(&hi)) = (
        image.imports.keys().next(),
        image.imports.keys().next_back(),
    ) {
        uc.add_code_hook(lo, hi + 4, |uc, addr, _size| {
            if uc.get_data().imports_by_addr.contains_key(&addr) {
                if let Err(e) = handle_import(uc, addr) {
                    eprintln!("DBG import {addr:#x} err={e:?}");
                }
            }
        })?;
    }

    // Map any unmapped page the run touches, up to a cap, so execution is not
    // derailed by our own under-specified entry state (unset pointer args and
    // globals). The authoritative receive buffer is still whatever r1 holds at
    // recv.
    uc.add_mem_hook(
        HookType::MEM_UNMAPPED,
        1,
        0,
        |uc, _type, address, size, _val| {
            // Map the genuinely-unmapped pages spanning the access so an unset
            // pointer or stack slot does not derail the run. The access may
            // start in a mapped page and cross into an unmapped one, so each
            // page is probed first and only unmapped ones are mapped (mem_map
            // never overlaps). Pages are bounded to the 32-bit space and to a
            // cap, so a wild or wraparound pointer terminates the run instead
            // of mapping endlessly.
            let first = address & !(PAGE - 1);
            let end = match address.checked_add(size as u64) {
                Some(e) if e <= 0x1_0000_0000 => e,
                _ => return false,
            };
            let last = (end - 1) & !(PAGE - 1);
            let mut page = first;
            while page <= last {
                let mut probe = [0u8; 1];
                if uc.mem_read(page, &mut probe).is_err() {
                    let over_cap = {
                        let data = uc.get_data_mut();
                        data.lazy_pages.insert(page);
                        data.lazy_pages.len() > LAZY_MAP_CAP
                    };
                    if over_cap || uc.mem_map(page, PAGE, Prot::ALL).is_err() {
                        return false;
                    }
                    // Guard-directed repair: if this freshly-mapped page holds
                    // an address repair wants pinned to a concrete value
                    // rather than the default zero, write it now -- the only
                    // point this page is ever this fresh.
                    let overrides: Vec<(u64, u32)> = uc
                        .get_data()
                        .pinned_overrides
                        .range(page..page + PAGE)
                        .map(|(&a, &v)| (a, v))
                        .collect();
                    for (addr, value) in overrides {
                        let _ = uc.mem_write(addr, &value.to_le_bytes());
                    }
                }
                page += PAGE;
            }
            true
        },
    )?;

    // DDESS instrumentation: track writes, and flag reads from never-written,
    // non-image pages as entry-state dependencies. Added only in DDESS mode so
    // the ordinary fuzzing/validation paths pay nothing.
    if uc.get_data().ddess {
        uc.add_mem_hook(HookType::MEM_WRITE, 1, 0, |uc, _t, address, _size, _v| {
            uc.get_data_mut()
                .written_pages
                .insert(address & !(PAGE - 1));
            true
        })?;
        uc.add_mem_hook(HookType::MEM_READ, 1, 0, |uc, _t, address, _size, _v| {
            let page = address & !(PAGE - 1);
            let pc = uc.reg_read(RegisterARM::PC).unwrap_or(0);
            let entry_sp = uc.get_data().entry_sp;
            let data = uc.get_data_mut();
            if !data.written_pages.contains(&page) {
                if !data.uninit_sites.contains_key(&pc) {
                    data.uninit_order.push(pc);
                }
                data.uninit_sites.entry(pc).or_insert_with(|| WeakSpot {
                    pc,
                    class: classify_region(address, entry_sp).to_string(),
                    address,
                });
            }
            true
        })?;
    }

    Ok(uc)
}

/// The pages the loaded image occupies, so a DDESS run treats them as
/// initialised rather than as dependencies.
fn image_pages(image: &Image) -> HashSet<u64> {
    let mut pages = HashSet::new();
    for seg in &image.load_segments {
        let lo = seg.vaddr & !(PAGE - 1);
        let hi = (seg.vaddr + seg.memsz + PAGE - 1) & !(PAGE - 1);
        let mut page = lo;
        while page < hi {
            pages.insert(page);
            page += PAGE;
        }
    }
    pages
}

/// Coarse region label for a demand-discovered dependency address.
fn classify_region(address: u64, entry_sp: u64) -> &'static str {
    if address.abs_diff(entry_sp) <= STACK_CLASS_WINDOW {
        "stack"
    } else if (HEAP_BASE..HEAP_BASE + HEAP_SIZE).contains(&address) {
        "heap"
    } else {
        "global"
    }
}

/// Map every loadable segment page by page, so overlapping page rounding
/// between segments never double-maps an address.
fn map_process_image(
    uc: &mut Unicorn<EmuContext>,
    image: &Image,
) -> Result<(), unicorn_engine::uc_error> {
    let mut mapped: HashSet<u64> = HashSet::new();
    for seg in &image.load_segments {
        let prot = segment_prot(seg.writable, seg.executable);
        let lo = seg.vaddr & !(PAGE - 1);
        let hi = (seg.vaddr + seg.memsz + PAGE - 1) & !(PAGE - 1);
        let mut page = lo;
        while page < hi {
            if mapped.insert(page) {
                uc.mem_map(page, PAGE, prot)?;
            }
            page += PAGE;
        }
        if !seg.bytes.is_empty() {
            uc.mem_write(seg.vaddr, &seg.bytes)?;
        }
    }
    Ok(())
}

fn segment_prot(writable: bool, executable: bool) -> Prot {
    let mut prot = Prot::READ;
    if writable {
        prot |= Prot::WRITE;
    }
    if executable {
        prot |= Prot::EXEC;
    }
    prot
}

/// Model one library call, then return control to the caller (LR).
fn handle_import(uc: &mut Unicorn<EmuContext>, stub: u64) -> Result<(), unicorn_engine::uc_error> {
    let name = match uc.get_data().imports_by_addr.get(&stub) {
        Some(n) => n.clone(),
        None => return Ok(()),
    };
    *uc.get_data_mut()
        .import_hits
        .entry(name.clone())
        .or_insert(0) += 1;

    let r0 = uc.reg_read(RegisterARM::R0)?;
    let r1 = uc.reg_read(RegisterARM::R1)?;
    let r2 = uc.reg_read(RegisterARM::R2)?;

    match name.as_str() {
        "malloc" => {
            let p = heap_alloc(uc, r0);
            uc.reg_write(RegisterARM::R0, p)?;
        }
        "calloc" => {
            let p = heap_alloc(uc, r0.saturating_mul(r1));
            uc.reg_write(RegisterARM::R0, p)?;
        }
        "realloc" => {
            let p = heap_alloc(uc, r1);
            uc.reg_write(RegisterARM::R0, p)?;
        }
        "memalign" => {
            let p = heap_alloc(uc, r1);
            uc.reg_write(RegisterARM::R0, p)?;
        }
        "free" => {
            uc.reg_write(RegisterARM::R0, 0)?;
        }
        "recv" | "recvfrom" => {
            let n = deliver_input(uc, r1, r2);
            uc.reg_write(RegisterARM::R0, n)?;
            if uc.get_data().stop_after_recv {
                // Return into the caller before halting, so a snapshot taken
                // here resumes at the genuine post-recv return address with the
                // real frame the prologue established.
                let lr = uc.reg_read(RegisterARM::LR)?;
                uc.reg_write(RegisterARM::PC, lr)?;
                uc.emu_stop()?;
                return Ok(());
            }
        }
        "read" => {
            // A file read, not a socket; signal EOF rather than inject.
            uc.reg_write(RegisterARM::R0, 0)?;
        }
        "memcpy" | "memmove" => {
            copy_mem(uc, r0, r1, r2);
            uc.reg_write(RegisterARM::R0, r0)?;
        }
        "memset" => {
            fill_mem(uc, r0, r1 as u8, r2);
            uc.reg_write(RegisterARM::R0, r0)?;
        }
        "strlen" => {
            let len = scan_strlen(uc, r0);
            uc.reg_write(RegisterARM::R0, len)?;
        }
        "strcpy" => {
            let len = scan_strlen(uc, r1);
            copy_mem(uc, r0, r1, len + 1);
            uc.reg_write(RegisterARM::R0, r0)?;
        }
        "strncpy" => {
            let len = scan_strlen(uc, r1).min(r2);
            copy_mem(uc, r0, r1, len);
            uc.reg_write(RegisterARM::R0, r0)?;
        }
        _ => {
            // Unmodelled import: return zero and carry on.
            uc.reg_write(RegisterARM::R0, 0)?;
        }
    }

    let lr = uc.reg_read(RegisterARM::LR)?;
    uc.reg_write(RegisterARM::PC, lr)?;
    Ok(())
}

/// Bump-allocate `size` bytes from the fake heap; zero on exhaustion.
fn heap_alloc(uc: &mut Unicorn<EmuContext>, size: u64) -> u64 {
    let data = uc.get_data_mut();
    let aligned = (size + 7) & !7;
    if data.heap_next + aligned > data.heap_end {
        return 0;
    }
    let ptr = data.heap_next;
    data.heap_next += aligned;
    ptr
}

// The memory operations below are best-effort: a model called with a wild or
// unmapped pointer must not abort the handler, because the handler still has to
// return control to the caller (LR). A failed access is simply skipped; the
// run continues and, if the pointer really was bad, the target code faults on
// its own terms rather than on a half-finished library stub.

/// Write the fuzz input into the receive buffer, capped at the receive length.
fn deliver_input(uc: &mut Unicorn<EmuContext>, buffer: u64, len: u64) -> u64 {
    let input = uc.get_data().fuzz_input.clone();
    let n = (len as usize).min(input.len());
    if n > 0 {
        let _ = uc.mem_write(buffer, &input[..n]);
    }
    let data = uc.get_data_mut();
    data.recv_calls += 1;
    if data.last_recv_buffer.is_none() {
        data.last_recv_buffer = Some(buffer);
        data.last_recv_len = Some(len);
        data.last_recv_delivered = Some(n as u64);
    }
    n as u64
}

fn copy_mem(uc: &mut Unicorn<EmuContext>, dst: u64, src: u64, n: u64) {
    let n = n.min(STRING_SCAN_CAP) as usize;
    if n == 0 {
        return;
    }
    let mut buf = vec![0u8; n];
    if uc.mem_read(src, &mut buf).is_ok() {
        let _ = uc.mem_write(dst, &buf);
    }
}

fn fill_mem(uc: &mut Unicorn<EmuContext>, dst: u64, value: u8, n: u64) {
    let n = n.min(STRING_SCAN_CAP) as usize;
    if n == 0 {
        return;
    }
    let buf = vec![value; n];
    let _ = uc.mem_write(dst, &buf);
}

/// Length of the NUL-terminated string at `addr`, capped; stops at the cap or
/// at the first unreadable byte.
fn scan_strlen(uc: &Unicorn<EmuContext>, addr: u64) -> u64 {
    let mut len = 0u64;
    let mut byte = [0u8; 1];
    while len < STRING_SCAN_CAP {
        if uc.mem_read(addr + len, &mut byte).is_err() || byte[0] == 0 {
            break;
        }
        len += 1;
    }
    len
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::{CpuMode, Image, LoadSegment};
    use std::path::PathBuf;

    // A minimal ARM ISF: a real prologue (push {r4, lr}), a call to the recv
    // PLT stub, then an epilogue (pop {r4, pc}). It lets us prove DDESS runs
    // from the entry, reaches recv with a genuine frame, and the forward run
    // returns cleanly through that frame — the behaviour the fallback stands in
    // for when a real target's entry path cannot reach recv unaided.
    fn synthetic_isf() -> Image {
        let mut bytes = vec![0u8; 0x1004];
        bytes[0x000..0x004].copy_from_slice(&0xe92d4010u32.to_le_bytes()); // push {r4,lr}
        bytes[0x004..0x008].copy_from_slice(&0xeb0003fdu32.to_le_bytes()); // bl 0x2000 (recv)
        bytes[0x008..0x00c].copy_from_slice(&0xe8bd8010u32.to_le_bytes()); // pop {r4,pc}
        bytes[0x1000..0x1004].copy_from_slice(&0xe12fff1eu32.to_le_bytes()); // bx lr (unused)
        let mut imports = BTreeMap::new();
        imports.insert(0x2000u64, "recv".to_string());
        Image {
            path: PathBuf::from("synthetic"),
            entry: 0x1000,
            entry_mode: CpuMode::Arm,
            exec_regions: Vec::new(),
            load_segments: vec![LoadSegment {
                vaddr: 0x1000,
                memsz: 0x2000,
                bytes,
                writable: false,
                executable: true,
            }],
            imports,
        }
    }

    #[test]
    fn ddess_reaches_recv_from_entry() {
        let image = synthetic_isf();
        let (build, report) = synthesize_entry_snapshot(&image, 0x1000, 64, &[0x41; 64]);
        assert!(
            report.reached_recv,
            "DDESS should reach recv from the entry"
        );
        assert_eq!(report.model, "ddess");
        assert!(!report.fell_back);
        let build = build.expect("snapshot when recv reached");
        // The epilogue returns through the genuine frame to the STOP sentinel.
        assert_eq!(build.forward_status, ForwardStatus::ReachedExit);
    }

    #[test]
    fn ddess_resume_is_post_recv_return() {
        let image = synthetic_isf();
        let (build, _) = synthesize_entry_snapshot(&image, 0x1000, 64, &[0u8; 64]);
        let snap = build.expect("snapshot").snapshot;
        // recv was called from 0x1004, so the return address is 0x1008.
        assert_eq!(snap.registers.pc, 0x1008);
        assert_eq!(snap.injection_buffer, INPUT_REGION);
    }

    // Same ISF as synthetic_isf, but the prologue sets r2 to a concrete
    // length (128) before the push/call, proving the discovery run observes
    // the real recv-time length regardless of what the caller guessed.
    fn synthetic_isf_with_explicit_len() -> Image {
        let mut bytes = vec![0u8; 0x1004];
        bytes[0x000..0x004].copy_from_slice(&0xe3a02080u32.to_le_bytes()); // mov r2, #0x80
        bytes[0x004..0x008].copy_from_slice(&0xe92d4010u32.to_le_bytes()); // push {r4,lr}
        bytes[0x008..0x00c].copy_from_slice(&0xeb0003fcu32.to_le_bytes()); // bl 0x2000 (recv)
        bytes[0x00c..0x010].copy_from_slice(&0xe8bd8010u32.to_le_bytes()); // pop {r4,pc}
        bytes[0x1000..0x1004].copy_from_slice(&0xe12fff1eu32.to_le_bytes()); // bx lr (unused)
        let mut imports = BTreeMap::new();
        imports.insert(0x2000u64, "recv".to_string());
        Image {
            path: PathBuf::from("synthetic"),
            entry: 0x1000,
            entry_mode: CpuMode::Arm,
            exec_regions: Vec::new(),
            load_segments: vec![LoadSegment {
                vaddr: 0x1000,
                memsz: 0x2000,
                bytes,
                writable: false,
                executable: true,
            }],
            imports,
        }
    }

    #[test]
    fn dynamic_recv_len_observes_the_real_length_not_the_caller_guess() {
        let image = synthetic_isf_with_explicit_len();
        // Caller guesses 64; the ISF actually sets r2 = 128 before calling
        // recv. The discovery run must report the real, observed 128.
        let (build, report) = synthesize_entry_snapshot(&image, 0x1000, 64, &[0u8; 64]);
        assert_eq!(report.dynamic_recv_len, Some(128));
        let snap = build.expect("snapshot when recv reached").snapshot;
        // The snapshot's own injection_max_length prefers the observed value
        // over the caller's guess.
        assert_eq!(snap.injection_max_length, 128);
    }

    #[test]
    fn a_degenerate_zero_observation_is_reported_but_never_overrides_the_snapshot() {
        // synthetic_isf's entry state leaves r2 = 0 (never set before the
        // call), the same degenerate case found on the real smbd candidate:
        // reported honestly, but the snapshot keeps the caller's guess
        // rather than shipping zero injectable bytes.
        let image = synthetic_isf();
        let (build, report) = synthesize_entry_snapshot(&image, 0x1000, 64, &[0u8; 64]);
        assert_eq!(report.dynamic_recv_len, Some(0));
        let snap = build.expect("snapshot when recv reached").snapshot;
        assert_eq!(snap.injection_max_length, 64);
    }

    #[test]
    fn dynamic_recv_len_is_none_when_recv_is_never_reached() {
        // An ISF whose entry never calls recv at all (just returns) --
        // today's model_b_fallback path, untouched by this change.
        let mut bytes = vec![0u8; 0x4];
        bytes[0x000..0x004].copy_from_slice(&0xe12fff1eu32.to_le_bytes()); // bx lr
        let image = Image {
            path: PathBuf::from("synthetic"),
            entry: 0x1000,
            entry_mode: CpuMode::Arm,
            exec_regions: Vec::new(),
            load_segments: vec![LoadSegment {
                vaddr: 0x1000,
                memsz: 0x1000,
                bytes,
                writable: false,
                executable: true,
            }],
            imports: BTreeMap::new(),
        };
        let (build, report) = synthesize_entry_snapshot(&image, 0x1000, 64, &[0u8; 64]);
        assert!(build.is_none());
        assert!(!report.reached_recv);
        assert_eq!(report.dynamic_recv_len, None);
    }

    #[test]
    fn candidate_values_tries_the_observed_immediate_first() {
        // `if (conn->state != READY) return;` compiles to `cmp r0, #READY`:
        // the immediate itself is the value an equality gate needs, so it
        // must be the first (cheapest) candidate tried.
        let candidates = candidate_values(3);
        assert_eq!(candidates[0], 3);
        assert!(candidates.contains(&2));
        assert!(candidates.contains(&4));
        assert!(!candidates.contains(&0), "zero is what DDESS already tried");
    }

    #[test]
    fn candidate_values_skips_zero_when_the_compare_immediate_is_zero() {
        // `cmp r0, #0` — zero is exactly the default DDESS already tried and
        // failed with, so the only useful candidate left is its neighbour.
        let candidates = candidate_values(0);
        assert_eq!(candidates, vec![1]);
    }
}
