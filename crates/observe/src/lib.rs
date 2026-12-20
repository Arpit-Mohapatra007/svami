//! Stage 4 — Observe.
//!
//! Re-executes every flagged execution from Stage 3 with the harness executor's
//! observe-mode instrumentation and decides, with supporting evidence, whether
//! it is a real defect and of what kind. Source-level sanitizers are
//! unavailable (no source to compile), so five independent in-emulator signals
//! stand in for them: loop detection from the block trace, a single-execution
//! footprint outlier check against the Call Chain Unit's clean-seed baseline,
//! allocation canaries, a resource-leak check, and a dispatch-target check.
//! The signals are fused by their total surprisal — each weighted by how rare
//! it is on the clean-seed baseline (-ln of its clean base rate). A finding is
//! high-confidence when its surprisal reaches two maximally-rare signals' worth,
//! the medium band gets two confirmatory checks, and signals too common on clean
//! input fall below the bar and are dropped. A genuine confirmation disagreement
//! is still classified three ways (harness artifact / boundary / real but
//! unconfirmed) rather than silently dropped.
//!
//! Each of the five signals below is a baseline-driven upgrade of an earlier
//! flat-threshold version: a per-loop iteration ceiling instead of relying only
//! on the wall-clock timeout, a robust median/MAD outlier check on two
//! independent footprint facets instead of one flat multiplier, a
//! checkpoint-depth localized canary report, an immediate plus a cumulative
//! allocation check, and a dispatch-target-set check against the clean-seed
//! baseline. Nothing here calls anything new on the harness: every input
//! comes from `ObserveOutcome` fields and `FuzzExecutor` methods already in use.

mod diff;
mod output;

use std::collections::{BTreeMap, BTreeSet, HashSet};

use harness::{
    ExecResult, FaultInfo, FaultKind, FuzzExecutor, Image, LayoutShift, ObserveOutcome, Snapshot,
};

pub use diff::{run_diff_observe, DiffObserveConfig, DiffObserveVersion};
pub use output::{Evidence, Finding, ObserveOutput, Severity};

/// The emulator's stack scratch region; a fault whose PC lands here and does
/// not vary with the input is a likely harness-construction artifact.
const STACK_LO: u64 = 0x7000_0000;
const STACK_HI: u64 = 0x7010_0000;
/// Flat fallback multiplier for an outlier check, used only when the
/// clean-seed baseline has near-zero spread (MAD <= 1) — otherwise a
/// single-valued baseline would make any nonzero deviation "infinitely"
/// many MADs away.
pub(crate) const FOOTPRINT_FACTOR: f64 = 1.5;
/// Same flat fallback, applied to the per-input immediate allocation check.
pub(crate) const ALLOC_OUTLIER_FACTOR: f64 = 2.0;
/// Modified z-score threshold (Iglewicz & Hoaglin's standard recommendation)
/// for the MAD-based branch of the outlier checks.
const MAD_THRESHOLD: f64 = 3.5;
/// Multiplier applied to the highest per-loop iteration count observed
/// across the clean seed corpus, giving each loop its own anomaly ceiling.
/// A loop id absent from the baseline (never hit by a clean seed) falls
/// back to the timeout + is_tight_loop() check.
const LOOP_SAFETY_MARGIN: u64 = 5;
/// Absolute cumulative-ledger drift, in bytes, above the linear clean-seed
/// expectation, before the long-horizon leak signal fires.
pub(crate) const CUMULATIVE_LEAK_THRESHOLD: i64 = 65536;

/// Nuisance relocations for the cross-layout check: one moves the stack, one
/// moves the heap. A fault address that shifts by the stack delta tracks the
/// harness-built frame (a construction artifact); one that shifts by the heap
/// delta tracks a program-allocated object, and one that does not move at all
/// is layout-invariant — the latter two corroborate a real defect.
pub(crate) const LAYOUT_STACK: LayoutShift = LayoutShift {
    stack_delta: 0x0800_0000,
    heap_delta: 0,
};
pub(crate) const LAYOUT_HEAP: LayoutShift = LayoutShift {
    stack_delta: 0,
    heap_delta: 0x0100_0000,
};

/// The outcome of re-running a flagged fault under the two varied layouts.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum CrossLayout {
    /// Fault address tracks the stack delta: the harness-built frame moved it.
    StackArtifact,
    /// Fault address tracks the heap delta at a constant object offset.
    HeapObject,
    /// Fault address is identical under both layouts.
    Invariant,
    /// Faults differ in a way that matches no clean pattern.
    Inconsistent,
}

pub struct FlaggedInput {
    pub input_id: String,
    pub bytes: Vec<u8>,
    pub mutated_bytes_ref: String,
}

pub struct ObserveConfig {
    pub input_file_name: String,
    pub architecture: String,
    pub available_cores: u32,
    pub candidate_binary: String,
    pub cov_range: (u64, u64),
    pub resume_at_recv: Option<u64>,
    /// Call Chain Unit function entries (with depth) for checkpoints + severity.
    pub checkpoints: Vec<(u64, u32)>,
    /// Boundary recv length, for input-complexity classification.
    pub boundary_length: u64,
    /// Clean seeds, for the footprint median baseline and dispatch mining.
    pub clean_seeds: Vec<Vec<u8>>,
    pub flagged: Vec<FlaggedInput>,
}

pub struct ObserveResult {
    pub output: ObserveOutput,
    pub high_count: u32,
    pub medium_count: u32,
    pub discarded: u32,
}

/// A robust (median + MAD) baseline for one scalar execution metric, mined
/// once from the clean seed corpus.
#[derive(Clone, Copy)]
pub(crate) struct RobustBaseline {
    median: usize,
    mad: usize,
}

impl RobustBaseline {
    fn from_samples(samples: &[usize]) -> Self {
        let med = median(samples);
        RobustBaseline {
            median: med,
            mad: mad(samples, med),
        }
    }

    /// True when `value` is a robust outlier against this baseline: either
    /// it clears the MAD-based modified z-score threshold (adapts to how
    /// noisy the clean corpus actually is), or, when the baseline has
    /// near-zero spread, falls back to a flat ratio over the median.
    fn is_outlier(&self, value: usize, flat_factor: f64) -> bool {
        if self.mad <= 1 {
            self.median > 0 && (value as f64) > self.median as f64 * flat_factor
        } else {
            // 1.4826 is the standard normal-consistency scaling constant.
            let scaled_mad = self.mad as f64 * 1.4826;
            (value as f64 - self.median as f64) > MAD_THRESHOLD * scaled_mad
        }
    }
}

/// Part B §1/§3's dispatch-target-set invariant, Observe's offline
/// counterpart to `generate::invariant::LiveDispatchSet`: the set of
/// distinct register-indirect branch targets (`bx Rn`/`blx Rn`, `Rn != lr`)
/// reached at one dispatch site, mined once from the clean seed corpus. A
/// flagged run landing on a target outside the mined set for that site is
/// the state-machine-desync / auth-bypass-once-reachable signal (design note
/// Part B §1).
#[derive(Default)]
pub(crate) struct DispatchTargetMiner {
    targets: BTreeMap<u64, BTreeSet<u64>>,
}

impl DispatchTargetMiner {
    fn observe(&mut self, dispatch_targets: &[(u64, u64)]) {
        for &(site, target) in dispatch_targets {
            self.targets.entry(site).or_default().insert(target);
        }
    }

    /// True if `target` was never seen at `site` on any clean seed. A site
    /// with no clean-seed coverage at all (never mined) is never flagged.
    fn is_anomalous(&self, site: u64, target: u64) -> bool {
        match self.targets.get(&site) {
            Some(seen) => !seen.contains(&target),
            None => false,
        }
    }
}

pub fn run_observe(
    image: &Image,
    snapshot: &Snapshot,
    config: &ObserveConfig,
) -> Result<ObserveResult, String> {
    let mut executor = FuzzExecutor::new(image, snapshot, config.cov_range, config.resume_at_recv)?;
    let checkpoint_addrs: Vec<u64> = config.checkpoints.iter().map(|&(a, _)| a).collect();
    executor.set_checkpoints(&checkpoint_addrs);
    let depth_of: BTreeMap<u64, u32> = config.checkpoints.iter().copied().collect();

    // Two relocated views of the same harness, built once, for the cross-layout
    // check (adapted ASLR-aware crash triage: we generate the layout variation
    // ourselves, there being no real ASLR to disable in the emulator).
    let mut layout_stack = FuzzExecutor::new_with_layout(
        image,
        snapshot,
        config.cov_range,
        config.resume_at_recv,
        LAYOUT_STACK,
    )?;
    let mut layout_heap = FuzzExecutor::new_with_layout(
        image,
        snapshot,
        config.cov_range,
        config.resume_at_recv,
        LAYOUT_HEAP,
    )?;

    // Baseline from clean seeds: the two footprint baselines, the per-loop
    // iteration ceilings, and the allocation baseline, all in one pass. The
    // cumulative leak ledger starts here and is not reset between executions.
    let mut baseline_footprints = Vec::new();
    let mut seed_traces: Vec<Vec<u64>> = Vec::new();
    let mut seed_net_allocs: Vec<usize> = Vec::new();
    let mut dispatch_miner = DispatchTargetMiner::default();
    let mut ledger_net: i64 = 0;
    for seed in &config.clean_seeds {
        let obs = executor.run_observed(seed);
        baseline_footprints.push(obs.touched_pages);
        let net = obs.alloc_bytes as i64 - obs.freed_bytes as i64;
        ledger_net += net;
        seed_net_allocs.push(net.max(0) as usize);
        dispatch_miner.observe(&obs.dispatch_targets);
        seed_traces.push(obs.trace.clone());
    }
    let pages_baseline = RobustBaseline::from_samples(&baseline_footprints);
    let block_diversity: Vec<usize> = seed_traces
        .iter()
        .map(|t| distinct_block_count(t))
        .collect();
    let blocks_baseline = RobustBaseline::from_samples(&block_diversity);
    let alloc_baseline = RobustBaseline::from_samples(&seed_net_allocs);
    let loop_slices: Vec<&[u64]> = seed_traces.iter().map(Vec::as_slice).collect();
    let loop_baseline = build_loop_baseline(&loop_slices);
    let baseline_net_per_exec = if config.clean_seeds.is_empty() {
        0
    } else {
        ledger_net / config.clean_seeds.len() as i64
    };

    // Calibrate each signal's base rate on the clean seeds: how often it fires
    // on known-benign input. A signal that also fires on clean input carries
    // little surprise and is down-weighted in fusion; one never seen on clean
    // input carries maximum surprise. This learned-normal baseline is what the
    // surprisal score weighs against. It touches neither the leak ledger nor
    // the exec index, so the flagged-loop metrics above are unchanged.
    let mut signal_fires: BTreeMap<String, u32> = BTreeMap::new();
    for seed in &config.clean_seeds {
        let obs = executor.run_observed(seed);
        let sig = compute_signals(
            &obs,
            &pages_baseline,
            &blocks_baseline,
            &alloc_baseline,
            &loop_baseline,
            false,
            &depth_of,
            &dispatch_miner,
        );
        for name in sig.list {
            *signal_fires.entry(name).or_insert(0) += 1;
        }
    }
    let weights = SignalWeights::new(signal_fires, config.clean_seeds.len());

    let mut findings = Vec::new();
    let mut discarded = 0u32;
    let mut high_count = 0u32;
    let mut medium_count = 0u32;

    let mut exec_index = config.clean_seeds.len() as i64;
    for flagged in &config.flagged {
        let obs = executor.run_observed(&flagged.bytes);
        ledger_net += obs.alloc_bytes as i64 - obs.freed_bytes as i64;
        exec_index += 1;
        // Long-horizon (REDOSPECTOR) check: the cumulative ledger grows faster
        // than the clean baseline would predict across all executions so far.
        let expected = baseline_net_per_exec * exec_index;
        let cumulative_leak = ledger_net - expected > CUMULATIVE_LEAK_THRESHOLD;

        let mut signals = compute_signals(
            &obs,
            &pages_baseline,
            &blocks_baseline,
            &alloc_baseline,
            &loop_baseline,
            cumulative_leak,
            &depth_of,
            &dispatch_miner,
        );
        if signals.list.is_empty() {
            discarded += 1;
            continue;
        }

        // Signal 6: cross-layout invariance. Re-run the fault under the two
        // relocated layouts and see whether its address moves with ours.
        let cross = match obs.fault {
            Some(base) => {
                cross_layout_verdict(base, &mut layout_stack, &mut layout_heap, &flagged.bytes)
            }
            None => CrossLayout::Inconsistent,
        };
        if matches!(cross, CrossLayout::Invariant | CrossLayout::HeapObject) {
            signals.list.push("cross_layout_invariant".into());
        }

        let (confidence, escalation, unresolved) = classify(
            &obs,
            &signals,
            cross,
            &weights,
            &mut executor,
            &flagged.bytes,
        );
        if matches!(
            unresolved.as_deref(),
            Some("harness_artifact") | Some("low_surprise")
        ) {
            discarded += 1;
            continue;
        }
        match confidence.as_str() {
            "high_direct" => high_count += 1,
            _ => medium_count += 1,
        }

        let reachability_depth = signals.reached_depth;
        let input_complexity = classify_input(&flagged.bytes, config.boundary_length);
        let score = severity_score(&signals.defect_class, reachability_depth, &input_complexity);

        findings.push(Finding {
            input_id: flagged.input_id.clone(),
            defect_class: signals.defect_class.clone(),
            confidence_tier: confidence,
            corroborating_signals: signals.list.clone(),
            escalation_path: escalation,
            unresolved_classification: unresolved,
            severity_indicator: Severity {
                reachability_depth,
                input_complexity,
                score,
            },
            evidence: Evidence {
                minimal_input_ref: flagged.mutated_bytes_ref.clone(),
                trace_excerpt: trace_excerpt(&obs.trace),
                canary_state: if obs.canary_corrupted {
                    "corrupted".into()
                } else {
                    "intact".into()
                },
                invariant_violated: signals.invariant_label.clone(),
                register_diff: None,
                canary_evidence: signals.canary_evidence.clone(),
                loop_evidence: signals.loop_evidence.clone(),
                sink_evidence: signals.sink_evidence.clone(),
                trace_divergence: None,
            },
            source_lane: "lane_0".into(),
            patch_verdict: None,
        });
    }

    let output = ObserveOutput {
        input_file_name: config.input_file_name.clone(),
        architecture: config.architecture.clone(),
        available_cores: config.available_cores,
        candidate_binary: config.candidate_binary.clone(),
        findings,
        discarded_low_confidence_count: discarded,
        paired_binary: None,
    };
    Ok(ObserveResult {
        output,
        high_count,
        medium_count,
        discarded,
    })
}

pub(crate) struct Signals {
    list: Vec<String>,
    defect_class: String,
    invariant_label: Option<String>,
    reached_depth: u32,
    fault_in_stack_constant: bool,
    /// Where in the call chain the canary corruption was first corroborated
    /// to have already happened, if the canary signal fired. Surfaced on the
    /// Finding's `Evidence.canary_evidence`.
    canary_evidence: Option<String>,
    /// Which loop id, and by how much, broke its learned iteration ceiling,
    /// if the per-loop baseline signal fired. Surfaced on the Finding's
    /// `Evidence.loop_evidence`.
    loop_evidence: Option<String>,
    /// Which modeled dangerous import fired the sink signal, and the CWE
    /// class it was mapped to, if the sink signal fired. Surfaced on the
    /// Finding's `Evidence.sink_evidence`.
    sink_evidence: Option<String>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_signals(
    obs: &ObserveOutcome,
    pages_baseline: &RobustBaseline,
    blocks_baseline: &RobustBaseline,
    alloc_baseline: &RobustBaseline,
    loop_baseline: &BTreeMap<u64, u64>,
    cumulative_leak: bool,
    depth_of: &BTreeMap<u64, u32>,
    dispatch_miner: &DispatchTargetMiner,
) -> Signals {
    let mut list = Vec::new();
    let mut defect_class = String::new();
    let mut invariant_label = None;
    let mut fault_in_stack_constant = false;
    let mut canary_evidence = None;
    let mut loop_evidence = None;
    let mut sink_evidence = None;

    // Signal from the crash itself.
    if let Some(fault) = obs.fault {
        match fault.kind {
            harness::FaultKind::FetchInvalid => {
                list.push("control_flow_corruption".into());
                defect_class = "control_flow_hijack".into();
                fault_in_stack_constant = (STACK_LO..STACK_HI).contains(&fault.pc);
            }
            harness::FaultKind::WriteOob | harness::FaultKind::ReadOob => {
                list.push("out_of_bounds_access".into());
                defect_class = "memory_corruption".into();
            }
        }
    }

    // Signal 1: loop detection. The original timeout + tight-trace-window
    // heuristic is kept as a fallback for loops a clean seed never reached
    // (no baseline exists for them); the per-loop baseline check below fires
    // independently and catches a structurally wrong loop that still
    // finishes inside the wall-clock budget — e.g. 50,000 iterations of a
    // cheap loop that normally runs ~50 times on clean input, which a
    // timeout alone would never see.
    if obs.result == ExecResult::Timeout && is_tight_loop(&obs.trace) {
        list.push("infinite_loop".into());
        if defect_class.is_empty() {
            defect_class = "infinite_loop".into();
        }
    }
    if let Some((loop_id, count, max)) = worst_loop_overshoot(&obs.trace, loop_baseline) {
        list.push("loop_baseline_violation".into());
        if defect_class.is_empty() {
            defect_class = "infinite_loop".into();
        }
        loop_evidence = Some(format!(
            "loop {loop_id:#010x}: {count} iterations, baseline ceiling {max}"
        ));
    }

    // Signal 2: single-execution footprint outlier, checked on two
    // independent facets — physical footprint (touched pages) and code
    // footprint (distinct blocks visited) — each against a robust
    // median/MAD baseline instead of one flat multiplier, so the threshold
    // adapts to how noisy the clean corpus actually is rather than using
    // one constant regardless of target.
    if pages_baseline.is_outlier(obs.touched_pages, FOOTPRINT_FACTOR) {
        list.push("footprint_outlier".into());
    }
    let block_count = distinct_block_count(&obs.trace);
    if blocks_baseline.is_outlier(block_count, FOOTPRINT_FACTOR) {
        list.push("block_diversity_outlier".into());
    }

    // Signal 3: allocation canary, now paired with how deep into the call
    // chain execution got before the corruption was observed — using the
    // same checkpoint data already collected for `reached_depth` below, no
    // new instrumentation required.
    if obs.canary_corrupted {
        list.push("canary_violation".into());
        defect_class = "memory_corruption".into();
        let deepest = obs
            .checkpoints
            .iter()
            .filter_map(|&(addr, _)| depth_of.get(&addr).map(|&d| (addr, d)))
            .max_by_key(|&(_, d)| d);
        canary_evidence = deepest.map(|(addr, depth)| {
            format!("canary corrupted after reaching checkpoint {addr:#010x} (depth {depth})")
        });
    }

    // Use-after-free: the program itself read or wrote through a stale
    // pointer into a chunk it had already freed (harness/fuzzexec.rs poisons
    // each chunk's original range on free and never reclaims it, so this is
    // unambiguous — no legitimate reallocation can land there). A distinct
    // defect class from the generic canary/footprint memory_corruption
    // signals above, since it maps to its own CWE (416) in Triage.
    if obs.uaf_detected {
        list.push("use_after_free_access".into());
        defect_class = "use_after_free".into();
    }

    // Double-free: `free()` called a second time on a pointer this run
    // already freed (CWE-415). Detected from the same freed-pointer
    // bookkeeping `fuzzexec.rs`'s canary check already maintains -- no new
    // instrumentation. Reported as its own defect class, distinct from UAF,
    // since a double free need not involve any later read/write at all.
    if obs.double_free_detected {
        list.push("double_free".into());
        defect_class = "double_free".into();
    }

    // Format string (CWE-134): a printf-family call's format-string
    // argument itself pointed into a buffer `recv()` wrote attacker bytes
    // into this run (harness/fuzzexec.rs's `check_format_taint`). Distinct
    // defect class, distinct CWE from the memory-corruption signals above --
    // a format-string bug need not corrupt anything to be exploitable.
    if obs.format_string_detected {
        list.push("format_string".into());
        defect_class = "format_string".into();
    }

    // CWE-125: a read overlapped a live chunk's trailing redzone -- the
    // read-side counterpart of the canary signal above. Distinct defect
    // class since it needs no corruption at all: the bug is the read
    // itself, which can already leak adjacent heap contents to an attacker
    // (e.g. an oversized reply built from an under-bounded source length).
    if obs.oob_read_detected {
        list.push("heap_oob_read".into());
        defect_class = "heap_oob_read".into();
    }

    // CWE-78/CWE-22: a modeled dangerous import (system/popen/exec*/open/
    // fopen) was reached with an argument overlapping a `recv()`-tainted
    // buffer (harness/fuzzexec.rs's `check_sink_taint`). Strongest non-crash
    // finding type available -- direct, pre-auth evidence, no fault or
    // corruption required. `sink_name` tells a command/exec sink (CWE-78)
    // apart from a filesystem sink (CWE-22).
    if obs.sink_detected {
        list.push("dangerous_sink".into());
        defect_class = match obs.sink_name.as_deref() {
            Some("open") | Some("fopen") => "path_traversal_sink".into(),
            _ => "command_injection_sink".into(),
        };
        sink_evidence = obs
            .sink_name
            .as_deref()
            .map(|name| format!("reached {name}() with an input-derived argument"));
    }

    // Signal 4: resource leak, now two sub-checks instead of one. The
    // cumulative ledger (long-horizon, REDOSPECTOR) catches slow drift
    // across many executions; the immediate check catches a single input
    // that allocates far more than any clean seed ever did, even before
    // the cumulative ledger crosses its absolute threshold.
    if cumulative_leak {
        list.push("resource_leak_cumulative".into());
        if defect_class.is_empty() {
            defect_class = "resource_leak".into();
        }
    }
    let this_input_net = (obs.alloc_bytes as i64 - obs.freed_bytes as i64).max(0) as usize;
    if alloc_baseline.is_outlier(this_input_net, ALLOC_OUTLIER_FACTOR) {
        list.push("resource_leak_immediate".into());
        if defect_class.is_empty() {
            defect_class = "resource_leak".into();
        }
    }

    // Part B §1/§3's dispatch-target-set invariant: a register-indirect
    // branch landed on a target no clean seed ever reached at that site --
    // the generalized form of a protocol state-machine desync, or of an
    // auth-bypass branch once reachable (design note Part B §1's two
    // "dispatch target ∈ learned set" rows). Lower priority than the
    // defect classes above: only sets defect_class when nothing stronger
    // already fired this run.
    if let Some(&(site, target)) = obs
        .dispatch_targets
        .iter()
        .find(|&&(site, target)| dispatch_miner.is_anomalous(site, target))
    {
        list.push("dispatch_target_anomaly".into());
        if defect_class.is_empty() {
            defect_class = "state_machine_desync".into();
        }
        invariant_label.get_or_insert_with(|| {
            format!("dispatch site {site:#010x} reached unseen target {target:#010x}")
        });
    }

    if defect_class.is_empty() {
        defect_class = "anomaly".into();
    }

    let reached_depth = obs
        .checkpoints
        .iter()
        .filter_map(|&(a, _)| depth_of.get(&a).copied())
        .max()
        .unwrap_or(0);

    Signals {
        list,
        defect_class,
        invariant_label,
        reached_depth,
        fault_in_stack_constant,
        canary_evidence,
        loop_evidence,
        sink_evidence,
    }
}

/// Fuse the signals into a confidence tier by their total surprisal, and for a
/// medium-band result run the two confirmatory checks and apply the three-way
/// classification when they disagree. Weighting each signal by its clean-baseline
/// rarity tightens the old signal count: the high bar still equals two
/// maximally-rare signals, but a finding whose signals also fire on clean input
/// is demoted or dropped. Since every weight is at most one maximally-rare
/// signal's, a tier can only fall, never rise, relative to the count.
pub(crate) fn classify(
    obs: &ObserveOutcome,
    signals: &Signals,
    cross: CrossLayout,
    weights: &SignalWeights,
    executor: &mut FuzzExecutor,
    bytes: &[u8],
) -> (String, String, Option<String>) {
    // A fault whose address tracks the harness-built stack frame is a
    // construction artifact, deterministically — feed it straight into the
    // three-way classification as harness_artifact (the caller drops it).
    if cross == CrossLayout::StackArtifact {
        return (
            "medium".into(),
            "cross_layout".into(),
            Some("harness_artifact".into()),
        );
    }

    match surprise_tier(
        weights.total(&signals.list),
        weights.tau_med(),
        weights.tau_high(),
    ) {
        // Enough surprisal to stand alone — the old "two agreeing signals" bar
        // when every signal is maximally rare.
        SurpriseTier::High => return ("high_direct".into(), "none".into(), None),
        // Below the medium bar: the signals are common enough on clean input
        // that the finding is not credible. The caller drops low_surprise.
        SurpriseTier::Discard => {
            return (
                "discard".into(),
                "surprise_below_threshold".into(),
                Some("low_surprise".into()),
            )
        }
        // Medium band: fall through to the confirmatory re-runs below.
        SurpriseTier::Medium => {}
    }

    // Medium band: confirm with a finer canary check then a memory-access log
    // (here, a second instrumented re-run). Deterministic emulation means they
    // normally agree; a disagreement triggers the three-way classification.
    let confirm_a = executor.run_observed(bytes);
    let confirm_b = executor.run_observed(bytes);
    let agree = confirm_a.result == obs.result
        && confirm_b.result == obs.result
        && confirm_a.canary_corrupted == obs.canary_corrupted;
    let escalation = "finer_canary,memory_access_log".to_string();

    if agree {
        // Both checks reproduce the result: a confirmed medium-confidence
        // finding. Per the spec the three-way drop applies only on
        // disagreement, so a reproducible lone signal is kept.
        return ("medium".into(), escalation, None);
    }

    // Checks disagree: classify three ways rather than discard. Only a likely
    // harness-construction artifact is dropped; boundary and real-but-
    // unconfirmed are kept, labeled.
    let label = if signals.fault_in_stack_constant {
        "harness_artifact"
    } else if obs.result == ExecResult::Timeout {
        "boundary"
    } else {
        "real_unconfirmed"
    };
    ("medium".into(), escalation, Some(label.into()))
}

/// The address that characterises a fault: the faulting PC for a control-flow
/// corruption, the accessed address for an out-of-bounds read or write.
fn fault_coord(f: &FaultInfo) -> u64 {
    match f.kind {
        FaultKind::FetchInvalid => f.pc,
        FaultKind::WriteOob | FaultKind::ReadOob => f.addr,
    }
}

/// Re-run the flagged input under the stack-relocated and heap-relocated
/// layouts and decide how the fault moved: with the stack (our fabricated
/// frame — an artifact), with the heap at a constant object offset, invariant,
/// or inconsistent.
pub(crate) fn cross_layout_verdict(
    base: FaultInfo,
    layout_stack: &mut FuzzExecutor,
    layout_heap: &mut FuzzExecutor,
    bytes: &[u8],
) -> CrossLayout {
    let b = fault_coord(&base);
    let fs = layout_stack.run_observed(bytes).fault;
    let fh = layout_heap.run_observed(bytes).fault;
    let (Some(fs), Some(fh)) = (fs, fh) else {
        // The fault did not reproduce under one of the layouts.
        return CrossLayout::Inconsistent;
    };
    if fs.kind != base.kind || fh.kind != base.kind {
        return CrossLayout::Inconsistent;
    }
    verdict_from_coords(b, fault_coord(&fs), fault_coord(&fh))
}

/// Decide the cross-layout verdict from the fault address under the base, the
/// stack-relocated, and the heap-relocated layouts. Pure, so it is unit-tested
/// directly.
fn verdict_from_coords(base: u64, stack: u64, heap: u64) -> CrossLayout {
    let stack_tracks = stack == base + LAYOUT_STACK.stack_delta as u64 && heap == base;
    let heap_tracks = heap == base + LAYOUT_HEAP.heap_delta as u64 && stack == base;
    if stack_tracks {
        CrossLayout::StackArtifact
    } else if heap_tracks {
        CrossLayout::HeapObject
    } else if stack == base && heap == base {
        CrossLayout::Invariant
    } else {
        CrossLayout::Inconsistent
    }
}

/// A trace is a tight loop when the last window revisits only a few blocks.
fn is_tight_loop(trace: &[u64]) -> bool {
    const WINDOW: usize = 256;
    if trace.len() < WINDOW {
        return false;
    }
    let tail = &trace[trace.len() - WINDOW..];
    let distinct: HashSet<u64> = tail.iter().copied().collect();
    distinct.len() <= 8
}

/// Backward-branch hit counts for one trace: for every block transition that
/// jumps to an earlier address, tally the jump target as a loop id.
fn backward_branch_counts(trace: &[u64]) -> BTreeMap<u64, u64> {
    let mut counts = BTreeMap::new();
    for pair in trace.windows(2) {
        let (from, to) = (pair[0], pair[1]);
        if to < from {
            *counts.entry(to).or_insert(0u64) += 1;
        }
    }
    counts
}

/// Build the per-loop iteration ceiling from the clean seed corpus: the
/// highest count any seed reached for each loop id, scaled by
/// `LOOP_SAFETY_MARGIN`.
pub(crate) fn build_loop_baseline(seed_traces: &[&[u64]]) -> BTreeMap<u64, u64> {
    let mut max_observed: BTreeMap<u64, u64> = BTreeMap::new();
    for trace in seed_traces {
        for (loop_id, count) in backward_branch_counts(trace) {
            let entry = max_observed.entry(loop_id).or_insert(0);
            if count > *entry {
                *entry = count;
            }
        }
    }
    for v in max_observed.values_mut() {
        *v = v.saturating_mul(LOOP_SAFETY_MARGIN);
    }
    max_observed
}

/// The loop id whose count most exceeds its learned ceiling, if any loop in
/// this trace overshoots. Returns (loop_id, observed_count, baseline_max).
fn worst_loop_overshoot(trace: &[u64], baseline: &BTreeMap<u64, u64>) -> Option<(u64, u64, u64)> {
    backward_branch_counts(trace)
        .into_iter()
        .filter_map(|(loop_id, count)| {
            baseline
                .get(&loop_id)
                .and_then(|&max| (count > max).then_some((loop_id, count, max)))
        })
        .max_by_key(|&(_, count, max)| count.saturating_sub(max))
}

/// Count of distinct basic-block addresses visited in a trace — the "code
/// footprint" counterpart to `touched_pages`'s memory footprint.
pub(crate) fn distinct_block_count(trace: &[u64]) -> usize {
    let distinct: HashSet<u64> = trace.iter().copied().collect();
    distinct.len()
}

pub(crate) fn trace_excerpt(trace: &[u64]) -> String {
    if trace.is_empty() {
        return "blocks: (none)".into();
    }
    let head: Vec<String> = trace.iter().take(3).map(|a| format!("{a:#x}")).collect();
    if trace.len() <= 3 {
        return format!("blocks: {}", head.join("->"));
    }
    let tail = trace.last().map(|a| format!("{a:#x}")).unwrap_or_default();
    format!(
        "blocks: {}->...->{} ({} total)",
        head.join("->"),
        tail,
        trace.len()
    )
}

pub(crate) fn classify_input(bytes: &[u8], boundary_length: u64) -> String {
    if bytes.iter().all(|&b| b == 0) {
        "zero_fill".into()
    } else if (bytes.len() as u64) == boundary_length {
        "boundary_mutation".into()
    } else {
        "random_mutation".into()
    }
}

pub(crate) fn severity_score(
    defect_class: &str,
    reachability_depth: u32,
    input_complexity: &str,
) -> f64 {
    let class_weight = match defect_class {
        "memory_corruption" => 6.0,
        "control_flow_hijack" => 6.5,
        "use_after_free" => 6.0,
        "resource_leak" => 3.5,
        "infinite_loop" => 3.0,
        "heap_oob_read" => 5.5,
        // Pre-auth command/exec injection: no crash needed at all, so
        // weighted close to a confirmed memory-safety hit.
        "command_injection_sink" => 7.0,
        "path_traversal_sink" => 5.0,
        // A dispatch hijack is directly reachability-relevant (it is, by
        // construction, a branch the attacker's own input steers).
        "state_machine_desync" => 4.5,
        _ => 2.0,
    };
    let depth_bonus = (reachability_depth as f64) * 0.3;
    let complexity_bonus = match input_complexity {
        "boundary_mutation" => 0.6,
        "random_mutation" => 0.4,
        _ => 0.1,
    };
    let raw = (class_weight + depth_bonus + complexity_bonus).min(10.0);
    // Round to one decimal so the deterministic score has no float noise.
    (raw * 10.0).round() / 10.0
}

fn median(values: &[usize]) -> usize {
    if values.is_empty() {
        return 0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    sorted[sorted.len() / 2]
}

/// Median absolute deviation of `values` around `median_value`.
fn mad(values: &[usize], median_value: usize) -> usize {
    if values.is_empty() {
        return 0;
    }
    let mut deviations: Vec<usize> = values
        .iter()
        .map(|&v| (v as i64 - median_value as i64).unsigned_abs() as usize)
        .collect();
    deviations.sort_unstable();
    deviations[deviations.len() / 2]
}

/// Per-signal clean-baseline fire counts and the surprisal weights derived from
/// them. A signal seen on `fires` of `n` clean executions has a Laplace-smoothed
/// base rate (fires+1)/(n+2); its weight is the self-information -ln(base rate),
/// so rarer signals weigh more. The tier thresholds are expressed in units of a
/// maximally-rare signal's weight, so when every signal is maximally rare the
/// fusion reduces exactly to the old signal count (one = medium, two = high).
pub(crate) struct SignalWeights {
    fires: BTreeMap<String, u32>,
    n: usize,
}

impl SignalWeights {
    fn new(fires: BTreeMap<String, u32>, n: usize) -> Self {
        Self { fires, n }
    }

    fn weight(&self, name: &str) -> f64 {
        signal_weight(self.fires.get(name).copied().unwrap_or(0), self.n)
    }

    /// The weight of a signal never seen on clean input: the maximum possible,
    /// and the unit in which the tier thresholds are set.
    fn w_max(&self) -> f64 {
        signal_weight(0, self.n)
    }

    fn tau_med(&self) -> f64 {
        self.w_max()
    }

    fn tau_high(&self) -> f64 {
        2.0 * self.w_max()
    }

    fn total(&self, list: &[String]) -> f64 {
        list.iter().map(|name| self.weight(name)).sum()
    }
}

/// Self-information -ln((fires+1)/(n+2)) of a signal with `fires` clean
/// occurrences out of `n` clean seeds. Laplace smoothing keeps a never-seen
/// signal's weight finite and maximal rather than infinite.
fn signal_weight(fires: u32, n: usize) -> f64 {
    let p = (fires as f64 + 1.0) / (n as f64 + 2.0);
    -p.ln()
}

enum SurpriseTier {
    High,
    Medium,
    Discard,
}

/// Tier a total surprisal score: `tau_high` is two maximally-rare signals (the
/// old "two agreeing signals" bar), `tau_med` is one. Below `tau_med` the
/// signals are too common on clean input to credit.
fn surprise_tier(s: f64, tau_med: f64, tau_high: f64) -> SurpriseTier {
    if s >= tau_high {
        SurpriseTier::High
    } else if s >= tau_med {
        SurpriseTier::Medium
    } else {
        SurpriseTier::Discard
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tight_loop_detected() {
        let mut trace = vec![0x1000u64; 300];
        trace.extend([0x2000, 0x2004, 0x2000, 0x2004].iter().cycle().take(0));
        assert!(is_tight_loop(&trace));
        let growing: Vec<u64> = (0..300).map(|i| 0x1000 + i * 4).collect();
        assert!(!is_tight_loop(&growing));
    }

    #[test]
    fn input_complexity_classes() {
        assert_eq!(classify_input(&[0, 0, 0], 256), "zero_fill");
        assert_eq!(classify_input(&[1u8; 256], 256), "boundary_mutation");
        assert_eq!(classify_input(&[1, 2, 3], 256), "random_mutation");
    }

    #[test]
    fn cross_layout_classification() {
        let b = 0x7007_ffe2;
        // Fault moves with the stack: a fabricated-frame artifact.
        assert_eq!(
            verdict_from_coords(b, b + LAYOUT_STACK.stack_delta as u64, b),
            CrossLayout::StackArtifact
        );
        // Fault moves with the heap at a constant object offset: real.
        assert_eq!(
            verdict_from_coords(b, b, b + LAYOUT_HEAP.heap_delta as u64),
            CrossLayout::HeapObject
        );
        // Fault address unchanged under both relocations: real, invariant.
        assert_eq!(verdict_from_coords(b, b, b), CrossLayout::Invariant);
        // No clean pattern.
        assert_eq!(
            verdict_from_coords(b, b + 4, b + 8),
            CrossLayout::Inconsistent
        );
    }

    #[test]
    fn severity_is_bounded_and_ordered() {
        let corruption = severity_score("control_flow_hijack", 5, "boundary_mutation");
        let loopy = severity_score("infinite_loop", 1, "zero_fill");
        assert!(corruption > loopy);
        assert!(corruption <= 10.0);
    }

    #[test]
    fn use_after_free_is_weighted_as_a_memory_safety_class() {
        let uaf = severity_score("use_after_free", 2, "random_mutation");
        let loopy = severity_score("infinite_loop", 2, "random_mutation");
        assert!(uaf > loopy);
        assert!(uaf <= 10.0);
    }

    #[test]
    fn signal_weight_is_self_information() {
        // Never seen on 4 clean seeds: -ln(1/6). Seen on all 4: -ln(5/6).
        let w0 = signal_weight(0, 4);
        let w4 = signal_weight(4, 4);
        assert!((w0 - (6.0f64).ln()).abs() < 1e-9);
        assert!((w4 - (6.0f64 / 5.0).ln()).abs() < 1e-9);
        assert!(w0 > w4);
    }

    #[test]
    fn surprisal_matches_count_rule_for_rare_signals() {
        // When every signal is maximally rare (never seen on clean), the
        // surprisal rule reproduces the count rule exactly: one = medium,
        // two = high, none = discard. This is the AC15 case (noise-free
        // baseline, single-signal findings) — hence measured parity there.
        let w = SignalWeights::new(BTreeMap::new(), 4);
        let one = w.total(&["control_flow_corruption".to_string()]);
        let two = w.total(&[
            "control_flow_corruption".to_string(),
            "canary_violation".to_string(),
        ]);
        assert!(matches!(
            surprise_tier(one, w.tau_med(), w.tau_high()),
            SurpriseTier::Medium
        ));
        assert!(matches!(
            surprise_tier(two, w.tau_med(), w.tau_high()),
            SurpriseTier::High
        ));
        assert!(matches!(
            surprise_tier(0.0, w.tau_med(), w.tau_high()),
            SurpriseTier::Discard
        ));
    }

    #[test]
    fn common_signal_is_demoted_below_the_count_rule() {
        // A lone signal that fires on every clean seed is too common to credit:
        // the count rule keeps it medium, the surprisal rule discards it.
        let mut fires = BTreeMap::new();
        fires.insert("footprint_outlier".to_string(), 4u32);
        let w = SignalWeights::new(fires, 4);
        let lone = w.total(&["footprint_outlier".to_string()]);
        assert!(matches!(
            surprise_tier(lone, w.tau_med(), w.tau_high()),
            SurpriseTier::Discard
        ));
    }

    #[test]
    fn mixed_weights_only_tighten_never_promote() {
        // A rare + a common signal: the count rule calls two signals high, but
        // the total is below two maximally-rare signals, so it cannot reach
        // high — fusion only ever lowers a tier, never raises it.
        let mut fires = BTreeMap::new();
        fires.insert("footprint_outlier".to_string(), 3u32);
        let w = SignalWeights::new(fires, 4);
        let pair = w.total(&[
            "control_flow_corruption".to_string(),
            "footprint_outlier".to_string(),
        ]);
        assert!(pair < w.tau_high());
        assert!(!matches!(
            surprise_tier(pair, w.tau_med(), w.tau_high()),
            SurpriseTier::High
        ));
    }

    // --- Signal 1: per-loop baseline ---

    #[test]
    fn backward_branch_counts_counts_loop_targets() {
        let trace = vec![0x1000u64, 0x2000, 0x2004, 0x2000, 0x2004, 0x2008];
        let counts = backward_branch_counts(&trace);
        assert_eq!(counts.get(&0x2000), Some(&1));
        assert_eq!(counts.get(&0x1000), None);
    }

    #[test]
    fn loop_baseline_flags_only_the_overshooting_loop() {
        let seed_a = vec![0x1000u64, 0x2000, 0x2004, 0x2000, 0x2004, 0x3000]; // 1 backward jump
        let seed_b = vec![
            0x1000u64, 0x2000, 0x2004, 0x2000, 0x2004, 0x2000, 0x2004, 0x3000,
        ]; // 2 backward jumps
        let baseline = build_loop_baseline(&[&seed_a, &seed_b]);
        assert_eq!(baseline.get(&0x2000), Some(&10)); // max(1, 2) * margin(5)

        assert!(worst_loop_overshoot(&seed_a, &baseline).is_none());

        let mut runaway = vec![0x1000u64];
        for _ in 0..50 {
            runaway.push(0x2000);
            runaway.push(0x2004);
        }
        let (loop_id, count, max) = worst_loop_overshoot(&runaway, &baseline).expect("overshoot");
        assert_eq!(loop_id, 0x2000);
        assert_eq!(max, 10);
        assert!(count > max);
    }

    // --- Signal 2: robust footprint baselines ---

    #[test]
    fn distinct_block_count_counts_unique_blocks() {
        let trace = vec![0x1000u64, 0x1004, 0x1000, 0x1004, 0x2000];
        assert_eq!(distinct_block_count(&trace), 3);
    }

    #[test]
    fn robust_baseline_flat_fallback_when_no_spread() {
        // All clean samples identical (MAD = 0): falls back to the flat ratio.
        let baseline = RobustBaseline::from_samples(&[10, 10, 10, 10]);
        assert_eq!(baseline.mad, 0);
        assert!(!baseline.is_outlier(14, FOOTPRINT_FACTOR)); // 14 < 10 * 1.5 = 15
        assert!(baseline.is_outlier(16, FOOTPRINT_FACTOR)); // 16 > 15
    }

    #[test]
    fn robust_baseline_uses_mad_when_corpus_has_spread() {
        let baseline = RobustBaseline::from_samples(&[8, 9, 10, 11, 12, 50]);
        // A value well inside the corpus's own observed spread should not
        // fire, even though a flat 1.5x-of-median rule would have flagged
        // anything over 16 (median here is 11).
        assert!(!baseline.is_outlier(14, FOOTPRINT_FACTOR));
        // Something wildly beyond the observed spread still fires.
        assert!(baseline.is_outlier(500, FOOTPRINT_FACTOR));
    }
}
