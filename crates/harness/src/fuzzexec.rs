//! The snapshot-restoring Unicorn execution engine used by Stage 3 (Generate).
//!
//! It wraps the same Unicorn emulator Stage 2 used: it maps the snapshot once,
//! saves the CPU context and the clean page contents, then for each fuzzing
//! iteration restores only the pages the previous run dirtied (copy-on-write),
//! restores the registers from the saved context, writes the mutated bytes
//! into the injection buffer, and runs to the exit condition or the
//! instruction ceiling. Basic-block hooks scoped to the Call Chain Unit's
//! address range feed an AFL-style edge-coverage map; a guard band just past
//! the injection buffer and an invalid-instruction hook turn out-of-bounds and
//! control-flow corruption into recorded faults.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::time::Instant;

use capstone::arch::arm::ArmOperandType;
use capstone::arch::{self, BuildsCapstone, DetailsArchInsn};
use capstone::Capstone;
use unicorn_engine::unicorn_const::{uc_error, Arch, HookType, MemType, Mode, Prot};
use unicorn_engine::{Context, RegisterARM, Unicorn};

use crate::image::{CpuMode, Image};
use crate::snapshot::Snapshot;

pub const MAP_SIZE: usize = 1 << 16;
/// Registers captured at each Call Chain Unit checkpoint: r0-r12, sp, lr.
pub const CHECKPOINT_REGS: usize = 15;
/// Registers captured at execution exit for PatchDiff comparison: r0-r12, sp, lr, pc, cpsr.
pub const EXIT_REGS: usize = 17;
/// Cap on dispatch-target records collected per run, same bound discipline
/// as the trace/checkpoint caps elsewhere in this file.
const CHECKPOINT_CAP: usize = 4096;
const PAGE: u64 = 0x1000;
const TRACE_CAP: usize = 8192;
const CANARY_LEN: u64 = 8;
const CANARY_BYTE: u8 = 0xCA;
/// Cap on bytes read per compare operand (the modeled strcmp/memcmp family),
/// same cap used for the existing cstr_len/best_effort_copy helpers.
const CSTR_CAP: u64 = 0x10000;
/// Cap on bytes captured per cmplog dictionary token; shorter than CSTR_CAP
/// because a dictionary token only needs enough bytes to steer a comparison,
/// not the whole operand.
const CMP_TOKEN_CAP: u64 = 64;
const HEAP_BASE: u64 = 0x6000_0000;
const HEAP_END: u64 = 0x6040_0000;
const LAZY_MAP_CAP: usize = 2048;
const DEFAULT_CEILING: usize = 1_000_000;
/// The emulator stack region, so a layout shift can relocate it.
const STACK_LO: u64 = 0x7000_0000;
const STACK_HI: u64 = 0x7010_0000;

/// A nuisance relocation of the emulator's stack and/or heap, used by Observe's
/// cross-layout check. Everything else (code, the injection buffer, the stop
/// sentinel) stays put, so only stack- or heap-relative addresses move. The
/// stack frame here is one the harness constructed, so a fault whose address
/// moves with the stack delta is a construction artifact; a fault that moves
/// with the heap delta tracks a program-allocated object, and one that does not
/// move at all is layout-invariant — both corroborate a real defect.
#[derive(Clone, Copy)]
pub struct LayoutShift {
    pub stack_delta: i64,
    pub heap_delta: i64,
}

impl LayoutShift {
    /// No relocation: the ordinary snapshot layout Stages 3 and 5 run under.
    pub const NONE: LayoutShift = LayoutShift {
        stack_delta: 0,
        heap_delta: 0,
    };

    fn for_address(&self, addr: u64) -> i64 {
        if (STACK_LO..STACK_HI).contains(&addr) {
            self.stack_delta
        } else if (HEAP_BASE..HEAP_END).contains(&addr) {
            self.heap_delta
        } else {
            0
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultKind {
    WriteOob,
    ReadOob,
    FetchInvalid,
}

impl FaultKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            FaultKind::WriteOob => "write_oob",
            FaultKind::ReadOob => "read_oob",
            FaultKind::FetchInvalid => "fetch_invalid",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct FaultInfo {
    pub pc: u64,
    pub addr: u64,
    pub kind: FaultKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecResult {
    Normal,
    Crash,
    Timeout,
}

pub struct ExecOutcome {
    pub result: ExecResult,
    pub fault: Option<FaultInfo>,
    pub exec_time_us: u128,
    /// Distinct coverage-map indices touched this run.
    pub blocks: usize,
    /// The curated cheap structural oracle set, now checked unconditionally
    /// on every run (no separate quick/full mode): canary corruption,
    /// use-after-free, and double-free.
    pub canary_corrupted: bool,
    pub uaf_detected: bool,
    pub double_free_detected: bool,
    /// CWE-134: a printf-family call's format-string argument pointed inside
    /// a range `recv()` wrote attacker bytes into this run.
    pub format_string_detected: bool,
    /// CWE-125: see `FuzzData::oob_read_detected`.
    pub oob_read_detected: bool,
    /// CWE-78/22: see `FuzzData::sink_detected`.
    pub sink_detected: bool,
    /// See `FuzzData::dispatch_targets`.
    pub dispatch_targets: Vec<(u64, u64)>,
    /// See `FuzzData::canon_trace_hash`.
    pub canon_trace_hash: u64,
    /// See `FuzzData::changed_hits`.
    pub changed_hits: u32,
}

/// The richer per-execution record Stage 4 (Observe) needs: the block trace,
/// touched-page count, canary state, allocation ledger, and register
/// checkpoints at Call Chain Unit function entries.
pub struct ObserveOutcome {
    pub result: ExecResult,
    pub fault: Option<FaultInfo>,
    pub touched_pages: usize,
    pub trace: Vec<u64>,
    pub distinct_blocks: usize,
    pub canary_corrupted: bool,
    pub alloc_bytes: u64,
    pub freed_bytes: u64,
    /// True if, after a tracked chunk was freed, the program itself (not our
    /// own instrumentation) went on to read or write any byte inside that
    /// chunk's original range through a stale pointer.
    pub uaf_detected: bool,
    /// True if `free()` was called a second time on a pointer this run already
    /// freed -- CWE-415. Detected from the same `alloc_sizes`/freed-tracking
    /// state the canary/UAF checks already maintain, no new instrumentation.
    pub double_free_detected: bool,
    /// CWE-134: see `ExecOutcome::format_string_detected`.
    pub format_string_detected: bool,
    /// CWE-125: see `FuzzData::oob_read_detected`.
    pub oob_read_detected: bool,
    /// CWE-78/22: see `FuzzData::sink_detected`.
    pub sink_detected: bool,
    /// Which modeled import triggered `sink_detected` ("system", "open", ...).
    pub sink_name: Option<String>,
    pub checkpoints: Vec<(u64, [u64; CHECKPOINT_REGS])>,
    /// See `ExecOutcome::dispatch_targets`.
    pub dispatch_targets: Vec<(u64, u64)>,
    /// PatchDiff: registers at execution exit, for cross-version comparison.
    pub exit_regs: [u64; EXIT_REGS],
}

struct FuzzData {
    imports: BTreeMap<u64, String>,
    heap_next: u64,
    heap_base: u64,
    heap_end: u64,
    input: Vec<u8>,
    injection_buffer: u64,
    guard_lo: u64,
    guard_hi: u64,
    map: Vec<u8>,
    prev_loc: usize,
    // A receive loop must terminate: the first recv the running code makes
    // delivers the input to its real buffer, every later one returns EOF.
    recv_seen: bool,
    dirty_pages: HashSet<u64>,
    run_mapped: HashSet<u64>,
    fault: Option<FaultInfo>,
    // Observe-mode instrumentation, all inert unless record_observe is set.
    record_observe: bool,
    trace: Vec<u64>,
    checkpoints: HashSet<u64>,
    checkpoint_seen: HashSet<u64>,
    checkpoint_regs: Vec<(u64, [u64; CHECKPOINT_REGS])>,
    canaries: Vec<(u64, u64)>,
    alloc_sizes: BTreeMap<u64, u64>,
    canary_corrupt: bool,
    alloc_bytes: u64,
    freed_bytes: u64,
    /// Original [ptr, ptr+size) ranges of every chunk freed so far this run.
    /// Never reclaimed by `heap_alloc` (a bump allocator that never reuses
    /// an address), so a range here stays poisoned for the rest of the run,
    /// the same quarantine-on-free idea ASan/QASan use.
    freed_ranges: Vec<(u64, u64)>,
    uaf_detected: bool,
    /// Pointers freed so far this run, to catch a second `free()` on the same
    /// pointer (CWE-415). Never cleared mid-run; reset alongside `freed_ranges`.
    freed_ptrs: BTreeSet<u64>,
    double_free_detected: bool,
    /// Byte ranges `recv()` has written attacker-controlled input into this
    /// run -- CWE-134's taint source. Same cost class and lifetime as
    /// `freed_ranges`: a rare-event range list, reset every run.
    tainted_ranges: Vec<(u64, u64)>,
    format_string_detected: bool,
    /// CWE-125: a read into a live chunk's trailing redzone -- same shadow
    /// range the write hook's canary-corruption check already maintains,
    /// just checked on `MEM_READ` too instead of only `MEM_WRITE`.
    oob_read_detected: bool,
    /// CWE-78/22: a modeled dangerous-sink import (`system`, `open`, ...)
    /// was called with an argument pointer inside a `recv()`-tainted range.
    sink_detected: bool,
    /// Which modeled import's name set `sink_detected`, so Observe can tell
    /// command injection apart from path traversal.
    sink_name: Option<String>,
    /// `(site, target)` pairs recorded by `install_dispatch_hooks` every time
    /// a register-indirect `bx`/`blx` dispatch site fires this run -- the
    /// state-machine-desync oracle's raw data.
    dispatch_targets: Vec<(u64, u64)>,
    /// PatchDiff: canonicalized basic-block spans (old-addr-lo, old-addr-hi,
    /// canon-id) set via `set_diff_tracking`, used to fold the executed trace
    /// into a version-independent hash comparable across old/new builds.
    canon_spans: Vec<(u64, u64, u64)>,
    /// PatchDiff: address spans of functions PatchDiff flagged as changed.
    changed_spans: Vec<(u64, u64)>,
    /// Running FNV-1a hash of the canonicalized block trace this run.
    canon_trace_hash: u64,
    /// Count of basic blocks executed this run inside a `changed_spans` span.
    changed_hits: u32,
    /// Every distinct operand (capped, NUL/fixed-length as appropriate) the
    /// modeled strcmp/memcmp family has seen, across the WHOLE campaign --
    /// deliberately not reset per-run, so Generate can feed newly-seen
    /// tokens into its dictionary as the campaign progresses.
    cmp_tokens: BTreeSet<Vec<u8>>,
}

pub struct FuzzExecutor<'a> {
    uc: Unicorn<'a, FuzzData>,
    context: Context,
    clean: BTreeMap<u64, Vec<u8>>,
    pc: u64,
    exit: u64,
    ceiling: usize,
    max_length: u64,
}

impl<'a> FuzzExecutor<'a> {
    /// Build the executor from the candidate image and its Stage 2 snapshot.
    /// `cov_range` is the Call Chain Unit's address span, so coverage hooks
    /// fire only inside it.
    /// `resume_pc`, when set, overrides where execution starts: pass the recv
    /// site itself so the recv executes and delivers the input to the buffer
    /// the code actually passes, rather than resuming just past it.
    pub fn new(
        image: &Image,
        snapshot: &Snapshot,
        cov_range: (u64, u64),
        resume_pc: Option<u64>,
    ) -> Result<FuzzExecutor<'a>, String> {
        Self::new_with_layout(image, snapshot, cov_range, resume_pc, LayoutShift::NONE)
    }

    /// As `new`, but maps the stack and/or heap at a relocated base (and rebases
    /// the registers and heap allocator to match), so Observe can re-run an
    /// input under a varied layout and see whether a fault moves with it.
    pub fn new_with_layout(
        image: &Image,
        snapshot: &Snapshot,
        cov_range: (u64, u64),
        resume_pc: Option<u64>,
        layout: LayoutShift,
    ) -> Result<FuzzExecutor<'a>, String> {
        let mode = match image.entry_mode {
            CpuMode::Arm => Mode::ARM,
            CpuMode::Thumb => Mode::THUMB,
        };
        // The injection buffer keeps one mapped page; the rest of its region is
        // an unmapped guard so an overflow past a page is caught. It is never in
        // the stack/heap range, so a layout shift leaves it put.
        let guard_lo = snapshot.injection_buffer + PAGE;
        let guard_hi = snapshot.injection_buffer + 0x0001_0000;
        let heap_base = (HEAP_BASE as i64 + layout.heap_delta) as u64;
        let heap_end = (HEAP_END as i64 + layout.heap_delta) as u64;

        let data = FuzzData {
            imports: image.imports.clone(),
            heap_next: heap_base,
            heap_base,
            heap_end,
            input: Vec::new(),
            injection_buffer: snapshot.injection_buffer,
            guard_lo,
            guard_hi,
            map: vec![0u8; MAP_SIZE],
            prev_loc: 0,
            recv_seen: false,
            dirty_pages: HashSet::new(),
            run_mapped: HashSet::new(),
            fault: None,
            record_observe: false,
            trace: Vec::new(),
            checkpoints: HashSet::new(),
            checkpoint_seen: HashSet::new(),
            checkpoint_regs: Vec::new(),
            canaries: Vec::new(),
            alloc_sizes: BTreeMap::new(),
            canary_corrupt: false,
            alloc_bytes: 0,
            freed_bytes: 0,
            freed_ranges: Vec::new(),
            uaf_detected: false,
            freed_ptrs: BTreeSet::new(),
            double_free_detected: false,
            tainted_ranges: Vec::new(),
            format_string_detected: false,
            oob_read_detected: false,
            sink_detected: false,
            sink_name: None,
            dispatch_targets: Vec::new(),
            canon_spans: Vec::new(),
            changed_spans: Vec::new(),
            canon_trace_hash: 0xcbf2_9ce4_8422_2325,
            changed_hits: 0,
            cmp_tokens: BTreeSet::new(),
        };
        let mut uc = Unicorn::new_with_data(Arch::ARM, mode, data)
            .map_err(|e| format!("unicorn new: {e:?}"))?;

        // Map every snapshot region at its (possibly relocated) address, except
        // pages inside the guard band.
        let mut clean = BTreeMap::new();
        for region in &snapshot.regions {
            let delta = layout.for_address(region.address);
            let base = (region.address as i64 + delta) as u64;
            let mut page = base & !(PAGE - 1);
            let end = base + region.bytes.len() as u64;
            while page < end {
                if !(guard_lo..guard_hi).contains(&page) {
                    let _ = uc.mem_map(page, PAGE, Prot::ALL);
                }
                page += PAGE;
            }
            // Write the region bytes that fall outside the guard band.
            if base + (region.bytes.len() as u64) <= guard_lo || base >= guard_hi {
                let _ = uc.mem_write(base, &region.bytes);
                clean.insert(base, region.bytes.clone());
            }
        }

        install_hooks(&mut uc, cov_range)?;
        install_dispatch_hooks(&mut uc, snapshot, cov_range, image.entry_mode)?;

        // Restore the snapshot registers, rebased for the layout, then save a
        // context to restore from each iteration.
        restore_registers(&mut uc, snapshot, layout)?;
        let mut context = uc
            .context_alloc()
            .map_err(|e| format!("ctx alloc: {e:?}"))?;
        uc.context_save(&mut context)
            .map_err(|e| format!("ctx save: {e:?}"))?;

        Ok(FuzzExecutor {
            uc,
            context,
            clean,
            pc: resume_pc.unwrap_or(snapshot.registers.pc),
            exit: snapshot.exit_condition,
            ceiling: DEFAULT_CEILING,
            max_length: snapshot.injection_max_length,
        })
    }

    /// Run one input: restore state, inject the bytes, execute to the exit or
    /// the ceiling, and report the outcome and coverage.
    pub fn run(&mut self, input: &[u8]) -> ExecOutcome {
        self.restore();
        let max_length = self.max_length;
        let n = (max_length as usize).min(input.len());
        if n > 0 {
            let _ = self
                .uc
                .mem_write(self.uc.get_data().injection_buffer, &input[..n]);
        }
        {
            let data = self.uc.get_data_mut();
            data.input = input.to_vec();
            data.heap_next = data.heap_base;
            data.prev_loc = 0;
            data.recv_seen = false;
            data.fault = None;
            // Canary/UAF/double-free state is per-run (unlike cmp_tokens,
            // which accumulates across the whole campaign). The curated
            // cheap oracle set runs unconditionally now, so every one of
            // these must be reset here, or it would silently accumulate
            // across the whole campaign's worth of `run()` calls -- the same
            // mistake caught and fixed once already this session when
            // overflow-tracking state wasn't reset on this fast path.
            data.canaries.clear();
            data.alloc_sizes.clear();
            data.canary_corrupt = false;
            data.freed_ranges.clear();
            data.uaf_detected = false;
            data.freed_ptrs.clear();
            data.double_free_detected = false;
            data.tainted_ranges.clear();
            data.format_string_detected = false;
            data.oob_read_detected = false;
            data.sink_detected = false;
            data.sink_name = None;
            data.dispatch_targets.clear();
            data.checkpoint_seen.clear();
            data.checkpoint_regs.clear();
            data.canon_trace_hash = 0xcbf2_9ce4_8422_2325;
            data.changed_hits = 0;
            for b in data.map.iter_mut() {
                *b = 0;
            }
        }
        let start = Instant::now();
        let run = self.uc.emu_start(self.pc, self.exit, 0, self.ceiling);
        let exec_time_us = start.elapsed().as_micros();

        let fault = self.uc.get_data().fault;
        let blocks = self.uc.get_data().map.iter().filter(|&&b| b != 0).count();
        let result = self.classify(&run, fault);
        let data = self.uc.get_data_mut();
        ExecOutcome {
            result,
            fault,
            exec_time_us,
            blocks,
            canary_corrupted: data.canary_corrupt,
            uaf_detected: data.uaf_detected,
            double_free_detected: data.double_free_detected,
            format_string_detected: data.format_string_detected,
            oob_read_detected: data.oob_read_detected,
            sink_detected: data.sink_detected,
            dispatch_targets: std::mem::take(&mut data.dispatch_targets),
            canon_trace_hash: data.canon_trace_hash,
            changed_hits: data.changed_hits,
        }
    }

    /// Set the Call Chain Unit function entries at which register checkpoints
    /// are captured during an observed run.
    pub fn set_checkpoints(&mut self, addrs: &[u64]) {
        let data = self.uc.get_data_mut();
        data.checkpoints = addrs.iter().copied().collect();
    }

    /// PatchDiff: register the canonicalized block-id spans and the changed-
    /// function address spans used to compute `canon_trace_hash`/`changed_hits`.
    pub fn set_diff_tracking(
        &mut self,
        mut canon_spans: Vec<(u64, u64, u64)>,
        mut changed_spans: Vec<(u64, u64)>,
    ) {
        canon_spans.sort_by_key(|&(lo, _, _)| lo);
        changed_spans.sort_by_key(|&(lo, _)| lo);
        let data = self.uc.get_data_mut();
        data.canon_spans = canon_spans;
        data.changed_spans = changed_spans;
    }

    /// PatchDiff: registers at the current (post-run) execution point.
    pub fn exit_regs(&self) -> [u64; EXIT_REGS] {
        read_exit_regs(&self.uc)
    }

    /// Run one input with the full Observe-stage instrumentation: block trace,
    /// touched-page count, allocation canaries, allocation ledger, and register
    /// checkpoints.
    pub fn run_observed(&mut self, input: &[u8]) -> ObserveOutcome {
        self.restore();
        let max_length = self.max_length;
        let n = (max_length as usize).min(input.len());
        if n > 0 {
            let _ = self
                .uc
                .mem_write(self.uc.get_data().injection_buffer, &input[..n]);
        }
        {
            let data = self.uc.get_data_mut();
            data.input = input.to_vec();
            data.heap_next = data.heap_base;
            data.prev_loc = 0;
            data.recv_seen = false;
            data.fault = None;
            data.record_observe = true;
            data.trace.clear();
            data.checkpoint_seen.clear();
            data.checkpoint_regs.clear();
            data.canaries.clear();
            data.alloc_sizes.clear();
            data.canary_corrupt = false;
            data.alloc_bytes = 0;
            data.freed_bytes = 0;
            data.freed_ranges.clear();
            data.uaf_detected = false;
            data.freed_ptrs.clear();
            data.double_free_detected = false;
            data.tainted_ranges.clear();
            data.format_string_detected = false;
            data.oob_read_detected = false;
            data.sink_detected = false;
            data.sink_name = None;
            data.dispatch_targets.clear();
            data.canon_trace_hash = 0xcbf2_9ce4_8422_2325;
            data.changed_hits = 0;
            for b in data.map.iter_mut() {
                *b = 0;
            }
        }
        let run = self.uc.emu_start(self.pc, self.exit, 0, self.ceiling);

        let fault = self.uc.get_data().fault;
        let result = self.classify(&run, fault);
        let exit_regs = read_exit_regs(&self.uc);
        let data = self.uc.get_data_mut();
        data.record_observe = false;
        let distinct_blocks = data.map.iter().filter(|&&b| b != 0).count();
        ObserveOutcome {
            result,
            fault,
            touched_pages: data.dirty_pages.len(),
            trace: std::mem::take(&mut data.trace),
            distinct_blocks,
            canary_corrupted: data.canary_corrupt,
            alloc_bytes: data.alloc_bytes,
            freed_bytes: data.freed_bytes,
            uaf_detected: data.uaf_detected,
            double_free_detected: data.double_free_detected,
            format_string_detected: data.format_string_detected,
            oob_read_detected: data.oob_read_detected,
            sink_detected: data.sink_detected,
            sink_name: data.sink_name.take(),
            dispatch_targets: std::mem::take(&mut data.dispatch_targets),
            checkpoints: std::mem::take(&mut data.checkpoint_regs),
            exit_regs,
        }
    }

    fn classify(&self, run: &Result<(), uc_error>, fault: Option<FaultInfo>) -> ExecResult {
        if fault.is_some() {
            ExecResult::Crash
        } else if run.is_ok() && self.uc.reg_read(RegisterARM::PC).unwrap_or(0) == self.exit {
            ExecResult::Normal
        } else {
            ExecResult::Timeout
        }
    }

    /// A copy of the coverage map from the most recent run.
    pub fn coverage(&self) -> &[u8] {
        &self.uc.get_data().map
    }

    pub fn set_ceiling(&mut self, ceiling: usize) {
        self.ceiling = ceiling;
    }

    /// Every distinct compare operand seen so far this campaign (sorted,
    /// deduplicated by BTreeSet). Accumulates across runs; see FuzzData's
    /// doc comment on `cmp_tokens`.
    pub fn cmp_tokens(&self) -> Vec<Vec<u8>> {
        self.uc.get_data().cmp_tokens.iter().cloned().collect()
    }

    /// Distinct pages dirtied by the most recent run -- the cheap footprint
    /// signal, already tracked unconditionally for the copy-on-write restore,
    /// so reading it costs nothing extra.
    pub fn touched_pages(&self) -> usize {
        self.uc.get_data().dirty_pages.len()
    }

    /// Restore the pages dirtied last run to their clean contents, unmap any
    /// pages lazily mapped last run, and restore the registers.
    fn restore(&mut self) {
        let dirty: Vec<u64> = self.uc.get_data().dirty_pages.iter().copied().collect();
        let run_mapped: Vec<u64> = self.uc.get_data().run_mapped.iter().copied().collect();
        for page in dirty {
            if let Some(bytes) = clean_page(&self.clean, page) {
                let _ = self.uc.mem_write(page, &bytes);
            }
        }
        for page in run_mapped {
            let _ = self.uc.mem_unmap(page, PAGE);
        }
        {
            let data = self.uc.get_data_mut();
            data.dirty_pages.clear();
            data.run_mapped.clear();
        }
        let _ = self.uc.context_restore(&self.context);
    }
}

/// The clean contents of one page, assembled from the snapshot regions, or
/// zeros if the page was scratch (not backed by a region).
fn clean_page(clean: &BTreeMap<u64, Vec<u8>>, page: u64) -> Option<Vec<u8>> {
    let mut out = vec![0u8; PAGE as usize];
    let mut covered = false;
    for (&addr, bytes) in clean {
        let end = addr + bytes.len() as u64;
        if addr < page + PAGE && end > page {
            let lo = page.max(addr);
            let hi = (page + PAGE).min(end);
            for a in lo..hi {
                out[(a - page) as usize] = bytes[(a - addr) as usize];
            }
            covered = true;
        }
    }
    if covered {
        Some(out)
    } else {
        // Scratch page: clean state is all zeros.
        Some(out)
    }
}

fn restore_registers(
    uc: &mut Unicorn<FuzzData>,
    snapshot: &Snapshot,
    layout: LayoutShift,
) -> Result<(), String> {
    let r = &snapshot.registers;
    // A register that holds a stack or heap address is rebased by the same
    // delta as the region it points into, so a relocated frame stays coherent.
    let rebase = |v: u64| -> u64 { (v as i64 + layout.for_address(v)) as u64 };
    let ids = [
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
    for (id, &v) in ids.into_iter().zip(r.core.iter()) {
        uc.reg_write(id, rebase(v))
            .map_err(|e| format!("reg: {e:?}"))?;
    }
    uc.reg_write(RegisterARM::SP, rebase(r.sp))
        .map_err(|e| format!("{e:?}"))?;
    uc.reg_write(RegisterARM::LR, rebase(r.lr))
        .map_err(|e| format!("{e:?}"))?;
    uc.reg_write(RegisterARM::PC, r.pc)
        .map_err(|e| format!("{e:?}"))?;
    uc.reg_write(RegisterARM::CPSR, r.cpsr)
        .map_err(|e| format!("{e:?}"))?;
    Ok(())
}

fn install_hooks(uc: &mut Unicorn<FuzzData>, cov_range: (u64, u64)) -> Result<(), String> {
    // Import hooks over the PLT span.
    if let (Some(&lo), Some(&hi)) = {
        let d = uc.get_data();
        (d.imports.keys().next(), d.imports.keys().next_back())
    } {
        uc.add_code_hook(lo, hi + 4, |uc, addr, _size| {
            if uc.get_data().imports.contains_key(&addr) {
                fuzz_import(uc, addr);
            }
        })
        .map_err(|e| format!("code hook: {e:?}"))?;
    }

    // Block coverage over the Call Chain Unit's span. In observe mode this
    // also records the block trace and captures register checkpoints the first
    // time each Call Chain Unit function entry is reached.
    uc.add_block_hook(cov_range.0, cov_range.1, |uc, addr, _size| {
        // Checkpoint register capture is unconditional (Stage 3 of the fused
        // live-oracle port): a HashSet::contains + HashSet::insert, same cost
        // class as the coverage hash two lines above that already runs on
        // every block regardless of mode. The block trace itself (needed
        // only for Observe's cross-layout/loop checks) stays Observe-only --
        // that one really is per-block extra work, bounded by TRACE_CAP.
        let checkpoint = {
            let data = uc.get_data_mut();
            let cur = (addr >> 4) as usize & (MAP_SIZE - 1);
            let idx = (data.prev_loc ^ cur) & (MAP_SIZE - 1);
            data.map[idx] = data.map[idx].saturating_add(1);
            data.prev_loc = cur >> 1;
            if data.record_observe && data.trace.len() < TRACE_CAP {
                data.trace.push(addr);
            }
            data.checkpoints.contains(&addr) && data.checkpoint_seen.insert(addr)
        };
        if checkpoint {
            let regs = read_checkpoint_regs(uc);
            uc.get_data_mut().checkpoint_regs.push((addr, regs));
        }
        let data = uc.get_data_mut();
        if !data.canon_spans.is_empty() {
            let cid = lookup_canon(&data.canon_spans, addr);
            for b in cid.to_le_bytes() {
                data.canon_trace_hash ^= b as u64;
                data.canon_trace_hash = data.canon_trace_hash.wrapping_mul(0x0000_0100_0000_01b3);
            }
            if in_any_span(&data.changed_spans, addr) {
                data.changed_hits = data.changed_hits.saturating_add(1);
            }
        }
    })
    .map_err(|e| format!("block hook: {e:?}"))?;

    // Dirty-page tracking, plus canary-corruption and use-after-free
    // detection -- both unconditional now (mem-hook overlap scans tied to an
    // actual memory access, the same cheap cost class as the canary check
    // that always ran here; not the per-instruction cost that made the
    // integer-overflow oracle attempt too expensive to run on every
    // iteration). There is no separate quick/full mode any more: every run,
    // Fixed or Learned, Generate or Observe, sees the same curated cheap
    // oracle set.
    uc.add_mem_hook(HookType::MEM_WRITE, 1, 0, |uc, _t, address, size, _v| {
        let data = uc.get_data_mut();
        data.dirty_pages.insert(address & !(PAGE - 1));
        let hi = address + size as u64;
        if overlaps_canary(&data.canaries, address, hi) {
            data.canary_corrupt = true;
        }
        if overlaps_freed(&data.freed_ranges, address, hi) {
            data.uaf_detected = true;
        }
        true
    })
    .map_err(|e| format!("write hook: {e:?}"))?;

    // Use-after-free on a read through a stale pointer, plus CWE-125 heap
    // OOB read: a read into a live chunk's trailing redzone, the same
    // shadow range the write hook's canary check uses, just on MEM_READ
    // too -- previously write-only, so a read-only overread never fired it.
    uc.add_mem_hook(HookType::MEM_READ, 1, 0, |uc, _t, address, size, _v| {
        let data = uc.get_data_mut();
        let hi = address + size as u64;
        if overlaps_freed(&data.freed_ranges, address, hi) {
            data.uaf_detected = true;
        }
        if overlaps_canary(&data.canaries, address, hi) {
            data.oob_read_detected = true;
        }
        true
    })
    .map_err(|e| format!("read hook: {e:?}"))?;

    // Unmapped-access handling: a guard-band or over-cap access is a fault;
    // anything else is benign scratch that is mapped on demand.
    uc.add_mem_hook(
        HookType::MEM_UNMAPPED,
        1,
        0,
        |uc, mtype, address, _size, _val| {
            let pc = uc.reg_read(RegisterARM::PC).unwrap_or(0);
            let page = address & !(PAGE - 1);
            let map_it = {
                let data = uc.get_data_mut();
                let in_guard = (data.guard_lo..data.guard_hi).contains(&address);
                if in_guard || data.run_mapped.len() >= LAZY_MAP_CAP {
                    data.fault = Some(FaultInfo {
                        pc,
                        addr: address,
                        kind: fault_kind(mtype),
                    });
                    false
                } else {
                    data.run_mapped.insert(page);
                    true
                }
            };
            map_it && uc.mem_map(page, PAGE, Prot::ALL).is_ok()
        },
    )
    .map_err(|e| format!("unmapped hook: {e:?}"))?;

    // Invalid instruction = control-flow corruption.
    uc.add_insn_invalid_hook(|uc| {
        let pc = uc.reg_read(RegisterARM::PC).unwrap_or(0);
        uc.get_data_mut().fault = Some(FaultInfo {
            pc,
            addr: pc,
            kind: FaultKind::FetchInvalid,
        });
        false
    })
    .map_err(|e| format!("invalid-insn hook: {e:?}"))?;

    Ok(())
}

/// Read r0-r12, sp, lr into a fixed array for an invariant checkpoint.
fn read_checkpoint_regs(uc: &Unicorn<FuzzData>) -> [u64; CHECKPOINT_REGS] {
    let ids = [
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
        RegisterARM::SP,
        RegisterARM::LR,
    ];
    let mut out = [0u64; CHECKPOINT_REGS];
    for (slot, id) in out.iter_mut().zip(ids) {
        *slot = uc.reg_read(id).unwrap_or(0);
    }
    out
}

/// Read r0-r12, sp, lr, pc, cpsr -- PatchDiff's full exit-register snapshot.
fn read_exit_regs(uc: &Unicorn<FuzzData>) -> [u64; EXIT_REGS] {
    let mut out = [0u64; EXIT_REGS];
    let prefix = read_checkpoint_regs(uc);
    out[..CHECKPOINT_REGS].copy_from_slice(&prefix);
    out[CHECKPOINT_REGS] = uc.reg_read(RegisterARM::PC).unwrap_or(0);
    out[CHECKPOINT_REGS + 1] = uc.reg_read(RegisterARM::CPSR).unwrap_or(0);
    out
}

/// Map a raw address to its canonicalized block id, via the last span
/// starting at or before `addr`. Falls back to the raw address when it
/// falls outside every known span (e.g. inside an added/removed function).
fn lookup_canon(spans: &[(u64, u64, u64)], addr: u64) -> u64 {
    let idx = spans.partition_point(|&(lo, _, _)| lo <= addr);
    if idx > 0 {
        let (lo, hi, cid) = spans[idx - 1];
        if addr >= lo && addr < hi {
            return cid;
        }
    }
    addr
}

fn in_any_span(spans: &[(u64, u64)], addr: u64) -> bool {
    let idx = spans.partition_point(|&(lo, _)| lo <= addr);
    if idx > 0 {
        let (lo, hi) = spans[idx - 1];
        return addr >= lo && addr < hi;
    }
    false
}

/// True if the access [address, hi) overlaps any already-freed chunk range.
fn overlaps_freed(freed_ranges: &[(u64, u64)], address: u64, hi: u64) -> bool {
    freed_ranges
        .iter()
        .any(|&(lo, fhi)| address < fhi && hi > lo)
}

/// True if the access [address, hi) overlaps any live chunk's trailing
/// redzone -- shared by the write hook's canary-corruption check (CWE-787)
/// and the read hook's heap-OOB-read check (CWE-125); same shadow range,
/// checked on both access kinds.
fn overlaps_canary(canaries: &[(u64, u64)], address: u64, hi: u64) -> bool {
    canaries.iter().any(|&(lo, chi)| address < chi && hi > lo)
}

/// CWE-134: flags the run if `fmt_ptr` falls inside a range `recv()` wrote
/// attacker bytes into. Same range-overlap idea as `overlaps_freed`, just
/// against the taint list instead of the freed list.
fn check_format_taint(uc: &mut Unicorn<FuzzData>, fmt_ptr: u64) {
    let data = uc.get_data_mut();
    if data
        .tainted_ranges
        .iter()
        .any(|&(lo, hi)| fmt_ptr >= lo && fmt_ptr < hi)
    {
        data.format_string_detected = true;
    }
}

/// CWE-78/CWE-22 sink oracle: flags the run if `arg_ptr` (the command or
/// path argument to a modeled dangerous import) falls inside a range
/// `recv()` wrote attacker bytes into this run. Same taint-overlap idea as
/// `check_format_taint`, generalized to any sink import rather than only
/// the printf family -- a reached sink with an input-derived argument is
/// direct, non-crash evidence of a pre-auth command-injection or
/// path-traversal primitive: no fault or corruption required at all.
fn check_sink_taint(uc: &mut Unicorn<FuzzData>, arg_ptr: u64, name: &str) {
    let data = uc.get_data_mut();
    if data
        .tainted_ranges
        .iter()
        .any(|&(lo, hi)| arg_ptr >= lo && arg_ptr < hi)
    {
        data.sink_detected = true;
        data.sink_name = Some(name.to_string());
    }
}

/// Maps a capstone ARM register name ("r0".."r12", "lr") to the matching
/// Unicorn `RegisterARM`, or `None` for anything else -- `sp`/`pc` excluded
/// on purpose (neither is a plausible `bx`/`blx` dispatch register in
/// practice, and getting either wrong would be a real correctness risk, not
/// just a missed site).
fn reg_by_name(name: &str) -> Option<RegisterARM> {
    match name {
        "r0" => Some(RegisterARM::R0),
        "r1" => Some(RegisterARM::R1),
        "r2" => Some(RegisterARM::R2),
        "r3" => Some(RegisterARM::R3),
        "r4" => Some(RegisterARM::R4),
        "r5" => Some(RegisterARM::R5),
        "r6" => Some(RegisterARM::R6),
        "r7" => Some(RegisterARM::R7),
        "r8" => Some(RegisterARM::R8),
        "r9" => Some(RegisterARM::R9),
        "r10" => Some(RegisterARM::R10),
        "r11" => Some(RegisterARM::R11),
        "r12" => Some(RegisterARM::R12),
        "lr" => Some(RegisterARM::LR),
        _ => None,
    }
}

/// Statically find every register-indirect `bx Rn`/`blx Rn` site inside the
/// Call Chain Unit's code range (state-machine-desync / auth-bypass:
/// indirect-branch target logging). `bx lr` is deliberately excluded -- an
/// ordinary function return is not this oracle's concern. Best-effort: a
/// form this doesn't recognize (a jump-table tail call compiled to
/// `ldr pc, [...]`, for example) is left uninstrumented, never guessed at.
fn scan_dispatch_sites(
    snapshot: &Snapshot,
    cov_range: (u64, u64),
    mode: CpuMode,
) -> Vec<(u64, RegisterARM)> {
    let region = snapshot
        .regions
        .iter()
        .find(|r| r.address <= cov_range.0 && cov_range.1 <= r.address + r.bytes.len() as u64);
    let Some(region) = region else {
        return Vec::new();
    };
    let start = (cov_range.0 - region.address) as usize;
    let end = (cov_range.1 - region.address) as usize;
    if end > region.bytes.len() || start >= end {
        return Vec::new();
    }
    let code = &region.bytes[start..end];
    let arch_mode = match mode {
        CpuMode::Arm => arch::arm::ArchMode::Arm,
        CpuMode::Thumb => arch::arm::ArchMode::Thumb,
    };
    let Ok(cs) = Capstone::new().arm().mode(arch_mode).detail(true).build() else {
        return Vec::new();
    };
    let Ok(insns) = cs.disasm_all(code, cov_range.0) else {
        return Vec::new();
    };

    let mut sites = Vec::new();
    for insn in insns.iter() {
        let mnemonic = insn.mnemonic().unwrap_or("").to_ascii_lowercase();
        if mnemonic != "bx" && mnemonic != "blx" {
            continue;
        }
        let Ok(detail) = cs.insn_detail(insn) else {
            continue;
        };
        let arch_detail = detail.arch_detail();
        let Some(arm) = arch_detail.arm() else {
            continue;
        };
        let Some(op) = arm.operands().next() else {
            continue;
        };
        let ArmOperandType::Reg(reg_id) = op.op_type else {
            continue;
        };
        let Some(name) = cs.reg_name(reg_id) else {
            continue;
        };
        if let Some(reg) = reg_by_name(&name) {
            if reg != RegisterARM::LR {
                sites.push((insn.address(), reg));
            }
        }
    }
    sites
}

/// Install one exact-address hook per register-indirect dispatch site found
/// by `scan_dispatch_sites`: on each firing, record `(site, target)` with
/// `target` read from the operand register -- the state-machine-desync
/// oracle's raw data, mined/checked live by `generate::invariant` and
/// offline by `observe`'s own miner.
fn install_dispatch_hooks(
    uc: &mut Unicorn<FuzzData>,
    snapshot: &Snapshot,
    cov_range: (u64, u64),
    mode: CpuMode,
) -> Result<(), String> {
    for (site, reg) in scan_dispatch_sites(snapshot, cov_range, mode) {
        uc.add_code_hook(site, site, move |uc, _addr, _size| {
            let target = uc.reg_read(reg).unwrap_or(0);
            let data = uc.get_data_mut();
            if data.dispatch_targets.len() < CHECKPOINT_CAP {
                data.dispatch_targets.push((site, target));
            }
        })
        .map_err(|e| format!("dispatch hook: {e:?}"))?;
    }
    Ok(())
}

fn fault_kind(mtype: MemType) -> FaultKind {
    match mtype {
        MemType::WRITE_UNMAPPED | MemType::WRITE_PROT | MemType::WRITE => FaultKind::WriteOob,
        MemType::FETCH_UNMAPPED | MemType::FETCH_PROT | MemType::FETCH => FaultKind::FetchInvalid,
        _ => FaultKind::ReadOob,
    }
}

/// Minimal fake libc for the fuzzing run: deliver input at recv, hand out heap
/// chunks, move bytes best-effort, and always return to the caller.
fn fuzz_import(uc: &mut Unicorn<FuzzData>, stub: u64) {
    let name = match uc.get_data().imports.get(&stub) {
        Some(n) => n.clone(),
        None => return,
    };
    let r0 = uc.reg_read(RegisterARM::R0).unwrap_or(0);
    let r1 = uc.reg_read(RegisterARM::R1).unwrap_or(0);
    let r2 = uc.reg_read(RegisterARM::R2).unwrap_or(0);
    let observe = uc.get_data().record_observe;

    match name.as_str() {
        "malloc" | "realloc" | "calloc" | "memalign" => {
            let size = if name == "calloc" {
                r0.saturating_mul(r1)
            } else if name == "malloc" {
                r0
            } else {
                r1
            };
            // Reserve and stamp a canary just past the chunk -- the curated
            // cheap oracle set runs unconditionally now, Generate's hot loop
            // included, no separate quick/full mode.
            let total = size + CANARY_LEN;
            let ptr = heap_alloc(uc, total);
            if ptr != 0 {
                let canary_lo = ptr + size;
                let _ = uc.mem_write(canary_lo, &[CANARY_BYTE; CANARY_LEN as usize]);
                let data = uc.get_data_mut();
                data.canaries.push((canary_lo, canary_lo + CANARY_LEN));
                data.alloc_sizes.insert(ptr, size);
                // The cumulative long-horizon ledger (Signal 4) stays
                // Observe-only: it is genuinely stateful across many runs in
                // a session, not a per-run check, so it is out of this
                // stage's curated "cheap, per-run" set.
                if observe {
                    data.alloc_bytes += size;
                }
            }
            let _ = uc.reg_write(RegisterARM::R0, ptr);
        }
        "free" => {
            if r0 != 0 {
                if uc.get_data().freed_ptrs.contains(&r0) {
                    uc.get_data_mut().double_free_detected = true;
                } else {
                    let size = uc.get_data().alloc_sizes.get(&r0).copied();
                    if let Some(size) = size {
                        let mut buf = [0u8; CANARY_LEN as usize];
                        let intact = uc.mem_read(r0 + size, &mut buf).is_ok()
                            && buf.iter().all(|&b| b == CANARY_BYTE);
                        let data = uc.get_data_mut();
                        if !intact {
                            data.canary_corrupt = true;
                        }
                        data.freed_ptrs.insert(r0);
                        // Poison the chunk's original range unconditionally,
                        // so any later genuine access through a stale pointer
                        // is caught (the bump allocator never reclaims it, so
                        // this range stays poisoned, not reused, for the rest
                        // of the run) -- same reasoning as canary/double-free
                        // above, UAF is no longer Observe-only.
                        data.freed_ranges.push((r0, r0 + size));
                        if observe {
                            data.freed_bytes += size;
                        }
                    }
                }
            }
            let _ = uc.reg_write(RegisterARM::R0, 0);
        }
        "recv" | "recvfrom" => {
            // Deliver the input once, to the buffer the code actually passed;
            // then signal end-of-stream so receive loops terminate.
            if uc.get_data().recv_seen {
                let _ = uc.reg_write(RegisterARM::R0, 0);
            } else {
                let input = uc.get_data().input.clone();
                let n = (r2 as usize).min(input.len());
                if n > 0 {
                    let _ = uc.mem_write(r1, &input[..n]);
                }
                let data = uc.get_data_mut();
                data.recv_seen = true;
                if n > 0 {
                    data.tainted_ranges.push((r1, r1 + n as u64));
                }
                let _ = uc.reg_write(RegisterARM::R0, n as u64);
            }
        }
        "memcpy" | "memmove" => {
            best_effort_copy(uc, r0, r1, r2);
            let _ = uc.reg_write(RegisterARM::R0, r0);
        }
        "strcpy" => {
            let len = cstr_len(uc, r1);
            best_effort_copy(uc, r0, r1, len + 1);
            let _ = uc.reg_write(RegisterARM::R0, r0);
        }
        "strlen" => {
            let len = cstr_len(uc, r0);
            let _ = uc.reg_write(RegisterARM::R0, len);
        }
        "strcmp" => {
            let result = compare_bytes(uc, r0, r1, CSTR_CAP, true, false);
            capture_cmp_tokens(uc, r0, r1, CMP_TOKEN_CAP, true);
            let _ = uc.reg_write(RegisterARM::R0, result as u32 as u64);
        }
        "strncmp" => {
            let n = r2.min(CSTR_CAP);
            let result = compare_bytes(uc, r0, r1, n, true, false);
            capture_cmp_tokens(uc, r0, r1, n.min(CMP_TOKEN_CAP), true);
            let _ = uc.reg_write(RegisterARM::R0, result as u32 as u64);
        }
        "strcasecmp" => {
            let result = compare_bytes(uc, r0, r1, CSTR_CAP, true, true);
            capture_cmp_tokens(uc, r0, r1, CMP_TOKEN_CAP, true);
            let _ = uc.reg_write(RegisterARM::R0, result as u32 as u64);
        }
        "strncasecmp" => {
            let n = r2.min(CSTR_CAP);
            let result = compare_bytes(uc, r0, r1, n, true, true);
            capture_cmp_tokens(uc, r0, r1, n.min(CMP_TOKEN_CAP), true);
            let _ = uc.reg_write(RegisterARM::R0, result as u32 as u64);
        }
        "memcmp" | "bcmp" => {
            let n = r2.min(CSTR_CAP);
            let result = compare_bytes(uc, r0, r1, n, false, false);
            capture_cmp_tokens(uc, r0, r1, n.min(CMP_TOKEN_CAP), false);
            let _ = uc.reg_write(RegisterARM::R0, result as u32 as u64);
        }
        // CWE-134: the format-string argument itself, not just an argument
        // to it, came from a buffer `recv()` wrote attacker bytes into this
        // run -- e.g. `syslog(prio, attacker_buf)` instead of
        // `syslog(prio, "%s", attacker_buf)`. Argument position is each
        // function's own calling convention (AAPCS r0..r2); none of these
        // were previously modeled, so they fell into the catch-all below --
        // same r0=0 return here, this only adds the taint check.
        "printf" => {
            check_format_taint(uc, r0);
            let _ = uc.reg_write(RegisterARM::R0, 0);
        }
        "fprintf" | "sprintf" | "syslog" => {
            check_format_taint(uc, r1);
            let _ = uc.reg_write(RegisterARM::R0, 0);
        }
        "snprintf" => {
            check_format_taint(uc, r2);
            let _ = uc.reg_write(RegisterARM::R0, 0);
        }
        // CWE-78: a shell/command sink reached with an input-derived
        // command string. Never actually runs anything -- same stubbed,
        // no-op model every import in this function uses -- only observes
        // whether the argument is attacker-controlled. The exec* family
        // only has its path argument (r0) checked, not the full argv/envp
        // it also takes; a best-effort scope, same spirit as
        // `best_effort_copy`'s capped reads elsewhere in this file.
        "system" | "popen" | "execve" | "execl" | "execlp" | "execle" | "execv" | "execvp" => {
            check_sink_taint(uc, r0, name.as_str());
            let _ = uc.reg_write(RegisterARM::R0, 0);
        }
        // CWE-22: a filesystem sink reached with an input-derived path.
        "open" | "fopen" => {
            check_sink_taint(uc, r0, name.as_str());
            let _ = uc.reg_write(RegisterARM::R0, 0);
        }
        _ => {
            let _ = uc.reg_write(RegisterARM::R0, 0);
        }
    }
    let lr = uc.reg_read(RegisterARM::LR).unwrap_or(0);
    let _ = uc.reg_write(RegisterARM::PC, lr);
}

fn heap_alloc(uc: &mut Unicorn<FuzzData>, size: u64) -> u64 {
    let data = uc.get_data_mut();
    let aligned = (size + 7) & !7;
    if data.heap_next + aligned > data.heap_end {
        return 0;
    }
    let ptr = data.heap_next;
    data.heap_next += aligned;
    ptr
}

fn best_effort_copy(uc: &mut Unicorn<FuzzData>, dst: u64, src: u64, n: u64) {
    let n = n.min(0x10000) as usize;
    if n == 0 {
        return;
    }
    let mut buf = vec![0u8; n];
    if uc.mem_read(src, &mut buf).is_ok() {
        let _ = uc.mem_write(dst, &buf);
    }
}

fn cstr_len(uc: &Unicorn<FuzzData>, addr: u64) -> u64 {
    let mut len = 0u64;
    let mut byte = [0u8; 1];
    while len < 0x10000 {
        if uc.mem_read(addr + len, &mut byte).is_err() || byte[0] == 0 {
            break;
        }
        len += 1;
    }
    len
}

/// libc-semantics byte compare: a signed difference of the first differing
/// byte (0 if every compared byte is equal). `stop_at_nul` makes this the
/// str*-family form (NUL-terminated, up to `max_len`); otherwise it is the
/// mem*-family form (exactly `max_len` bytes, embedded NULs included).
/// `case_fold` lowercases both sides before comparing (the *casecmp family).
/// A failed guest-memory read is best-effort like every other helper in this
/// file: the byte reads as 0 and the comparison continues.
fn compare_bytes(
    uc: &Unicorn<FuzzData>,
    a_addr: u64,
    b_addr: u64,
    max_len: u64,
    stop_at_nul: bool,
    case_fold: bool,
) -> i32 {
    let mut byte_a = [0u8; 1];
    let mut byte_b = [0u8; 1];
    for off in 0..max_len {
        let a_ok = uc.mem_read(a_addr + off, &mut byte_a).is_ok();
        let b_ok = uc.mem_read(b_addr + off, &mut byte_b).is_ok();
        let mut a = if a_ok { byte_a[0] } else { 0 };
        let mut b = if b_ok { byte_b[0] } else { 0 };
        if stop_at_nul && a == 0 && b == 0 {
            return 0;
        }
        if case_fold {
            a = a.to_ascii_lowercase();
            b = b.to_ascii_lowercase();
        }
        if a != b {
            return a as i32 - b as i32;
        }
        if stop_at_nul && a == 0 {
            return 0;
        }
    }
    0
}

/// Reads both compare operands (capped, same NUL/fixed-length rule as
/// `compare_bytes`) and inserts the non-empty ones into the campaign-wide
/// `cmp_tokens` set -- the cmplog-style input-to-state dictionary. Operands
/// are captured verbatim (not case-folded), since a dictionary token should
/// match the exact bytes a later mutation needs to produce.
fn capture_cmp_tokens(
    uc: &mut Unicorn<FuzzData>,
    a_addr: u64,
    b_addr: u64,
    max_len: u64,
    stop_at_nul: bool,
) {
    let read_operand = |uc: &Unicorn<FuzzData>, addr: u64| -> Vec<u8> {
        let mut out = Vec::new();
        let mut byte = [0u8; 1];
        for off in 0..max_len {
            if uc.mem_read(addr + off, &mut byte).is_err() {
                break;
            }
            if stop_at_nul && byte[0] == 0 {
                break;
            }
            out.push(byte[0]);
        }
        out
    };
    let token_a = read_operand(uc, a_addr);
    let token_b = read_operand(uc, b_addr);
    let data = uc.get_data_mut();
    if !token_a.is_empty() {
        data.cmp_tokens.insert(token_a);
    }
    if !token_b.is_empty() {
        data.cmp_tokens.insert(token_b);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlaps_freed_detects_any_intersection() {
        let freed = vec![(0x6000_0010u64, 0x6000_0020u64)];
        // Fully inside the freed range.
        assert!(overlaps_freed(&freed, 0x6000_0012, 0x6000_0014));
        // Straddles the low edge.
        assert!(overlaps_freed(&freed, 0x6000_0008, 0x6000_0012));
        // Straddles the high edge.
        assert!(overlaps_freed(&freed, 0x6000_001c, 0x6000_0024));
        // Adjacent but not overlapping (half-open ranges never touch).
        assert!(!overlaps_freed(&freed, 0x6000_0020, 0x6000_0024));
        assert!(!overlaps_freed(&freed, 0x6000_0004, 0x6000_0010));
        // Unrelated address.
        assert!(!overlaps_freed(&freed, 0x6000_0100, 0x6000_0108));
    }

    #[test]
    fn overlaps_freed_empty_never_matches() {
        assert!(!overlaps_freed(&[], 0x6000_0000, 0x6000_1000));
    }

    /// A bare Unicorn+FuzzData instance with one mapped page, for testing
    /// compare_bytes/capture_cmp_tokens directly without a full snapshot.
    fn minimal_uc() -> Unicorn<'static, FuzzData> {
        let data = FuzzData {
            imports: BTreeMap::new(),
            heap_next: 0,
            heap_base: 0,
            heap_end: 0,
            input: Vec::new(),
            injection_buffer: 0,
            guard_lo: 0,
            guard_hi: 0,
            map: vec![0u8; MAP_SIZE],
            prev_loc: 0,
            recv_seen: false,
            dirty_pages: HashSet::new(),
            run_mapped: HashSet::new(),
            fault: None,
            record_observe: false,
            trace: Vec::new(),
            checkpoints: HashSet::new(),
            checkpoint_seen: HashSet::new(),
            checkpoint_regs: Vec::new(),
            canaries: Vec::new(),
            alloc_sizes: BTreeMap::new(),
            canary_corrupt: false,
            alloc_bytes: 0,
            freed_bytes: 0,
            freed_ranges: Vec::new(),
            uaf_detected: false,
            freed_ptrs: BTreeSet::new(),
            double_free_detected: false,
            tainted_ranges: Vec::new(),
            format_string_detected: false,
            oob_read_detected: false,
            sink_detected: false,
            sink_name: None,
            dispatch_targets: Vec::new(),
            canon_spans: Vec::new(),
            changed_spans: Vec::new(),
            canon_trace_hash: 0xcbf2_9ce4_8422_2325,
            changed_hits: 0,
            cmp_tokens: BTreeSet::new(),
        };
        let mut uc = Unicorn::new_with_data(Arch::ARM, Mode::ARM, data).unwrap();
        uc.mem_map(0x1000, PAGE, Prot::ALL).unwrap();
        uc
    }

    #[test]
    fn compare_bytes_matches_libc_semantics() {
        let mut uc = minimal_uc();
        uc.mem_write(0x1000, b"abc\0").unwrap();
        uc.mem_write(0x1010, b"abc\0").unwrap();
        uc.mem_write(0x1020, b"ABC\0").unwrap();
        uc.mem_write(0x1030, b"abd\0").unwrap();

        // Equal strings.
        assert_eq!(compare_bytes(&uc, 0x1000, 0x1010, CSTR_CAP, true, false), 0);
        // Case-sensitive mismatch (lowercase > uppercase in ASCII).
        assert!(compare_bytes(&uc, 0x1000, 0x1020, CSTR_CAP, true, false) > 0);
        // Case-folded: now equal.
        assert_eq!(compare_bytes(&uc, 0x1000, 0x1020, CSTR_CAP, true, true), 0);
        // Real byte difference ('c' < 'd'), correct sign.
        assert!(compare_bytes(&uc, 0x1000, 0x1030, CSTR_CAP, true, false) < 0);
    }

    #[test]
    fn strncmp_result_steers_dispatch_both_ways() {
        // memcmp-style fixed-length compare: embedded NUL does not stop it.
        let mut uc = minimal_uc();
        uc.mem_write(0x1000, b"ab\0d").unwrap();
        uc.mem_write(0x1010, b"ab\0d").unwrap();
        uc.mem_write(0x1020, b"ab\0e").unwrap();
        assert_eq!(compare_bytes(&uc, 0x1000, 0x1010, 4, false, false), 0);
        assert!(compare_bytes(&uc, 0x1000, 0x1020, 4, false, false) < 0);
    }

    #[test]
    fn compare_bytes_tolerates_unreadable_memory() {
        // A failed guest-memory read is best-effort: it reads as 0, no panic.
        // 0x1000 is mapped but never written, so it reads as zero too --
        // both sides read 0, so this only proves no panic, not a real diff.
        let uc = minimal_uc();
        let result = compare_bytes(&uc, 0x9999_0000, 0x1000, 4, false, false);
        assert_eq!(result, 0);
    }

    #[test]
    fn second_free_of_the_same_pointer_is_flagged_double_free() {
        let mut uc = minimal_uc();
        uc.get_data_mut().record_observe = true;
        uc.get_data_mut().alloc_sizes.insert(0x1000, 8);
        uc.get_data_mut().imports.insert(0x9000, "free".to_string());
        uc.reg_write(RegisterARM::R0, 0x1000).unwrap();

        fuzz_import(&mut uc, 0x9000);
        assert!(!uc.get_data().double_free_detected);
        assert!(uc.get_data().freed_ptrs.contains(&0x1000));

        uc.reg_write(RegisterARM::R0, 0x1000).unwrap();
        fuzz_import(&mut uc, 0x9000);
        assert!(uc.get_data().double_free_detected);
    }

    #[test]
    fn freeing_two_distinct_pointers_is_not_a_double_free() {
        let mut uc = minimal_uc();
        uc.get_data_mut().record_observe = true;
        uc.get_data_mut().alloc_sizes.insert(0x1000, 8);
        uc.get_data_mut().alloc_sizes.insert(0x1100, 8);
        uc.get_data_mut().imports.insert(0x9000, "free".to_string());

        uc.reg_write(RegisterARM::R0, 0x1000).unwrap();
        fuzz_import(&mut uc, 0x9000);
        uc.reg_write(RegisterARM::R0, 0x1100).unwrap();
        fuzz_import(&mut uc, 0x9000);
        assert!(!uc.get_data().double_free_detected);
    }

    #[test]
    fn syslog_on_a_recv_tainted_buffer_is_flagged_format_string() {
        let mut uc = minimal_uc();
        uc.get_data_mut().input = b"hello".to_vec();
        uc.get_data_mut().imports.insert(0x9000, "recv".to_string());
        uc.reg_write(RegisterARM::R1, 0x1000).unwrap();
        uc.reg_write(RegisterARM::R2, 5).unwrap();
        fuzz_import(&mut uc, 0x9000);
        assert_eq!(uc.get_data().tainted_ranges, vec![(0x1000, 0x1005)]);

        uc.get_data_mut()
            .imports
            .insert(0x9010, "syslog".to_string());
        uc.reg_write(RegisterARM::R1, 0x1000).unwrap(); // fmt arg, tainted
        fuzz_import(&mut uc, 0x9010);
        assert!(uc.get_data().format_string_detected);
    }

    #[test]
    fn syslog_on_an_untainted_fixed_format_is_not_flagged() {
        let mut uc = minimal_uc();
        uc.get_data_mut().input = b"hello".to_vec();
        uc.get_data_mut().imports.insert(0x9000, "recv".to_string());
        uc.reg_write(RegisterARM::R1, 0x1000).unwrap();
        uc.reg_write(RegisterARM::R2, 5).unwrap();
        fuzz_import(&mut uc, 0x9000);

        uc.get_data_mut()
            .imports
            .insert(0x9010, "syslog".to_string());
        uc.reg_write(RegisterARM::R1, 0x1100).unwrap(); // outside the tainted range
        fuzz_import(&mut uc, 0x9010);
        assert!(!uc.get_data().format_string_detected);
    }

    #[test]
    fn printf_and_snprintf_check_the_right_register_for_their_own_calling_convention() {
        let mut uc = minimal_uc();
        uc.get_data_mut().tainted_ranges.push((0x1000, 0x1010));

        uc.get_data_mut()
            .imports
            .insert(0x9000, "printf".to_string());
        uc.reg_write(RegisterARM::R0, 0x1000).unwrap(); // printf's fmt is r0
        fuzz_import(&mut uc, 0x9000);
        assert!(uc.get_data().format_string_detected);

        let mut uc = minimal_uc();
        uc.get_data_mut().tainted_ranges.push((0x1000, 0x1010));
        uc.get_data_mut()
            .imports
            .insert(0x9000, "snprintf".to_string());
        uc.reg_write(RegisterARM::R0, 0x1100).unwrap(); // dest buf, untainted
        uc.reg_write(RegisterARM::R2, 0x1000).unwrap(); // snprintf's fmt is r2
        fuzz_import(&mut uc, 0x9000);
        assert!(uc.get_data().format_string_detected);
    }

    #[test]
    fn strncmp_captures_both_operands_as_dictionary_tokens() {
        let mut uc = minimal_uc();
        uc.mem_write(0x1000, b"GET \0").unwrap();
        uc.mem_write(0x1010, b"POST\0").unwrap();
        capture_cmp_tokens(&mut uc, 0x1000, 0x1010, CMP_TOKEN_CAP, true);
        let tokens = &uc.get_data().cmp_tokens;
        assert!(tokens.contains(&b"GET ".to_vec()));
        assert!(tokens.contains(&b"POST".to_vec()));
        // A second, overlapping call accumulates and dedups rather than
        // resetting -- cmp_tokens is campaign-wide, not per-run.
        capture_cmp_tokens(&mut uc, 0x1000, 0x1000, CMP_TOKEN_CAP, true);
        assert_eq!(uc.get_data().cmp_tokens.len(), 2);
    }
}
