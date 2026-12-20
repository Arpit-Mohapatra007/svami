//! Stage 4 (PatchDiff) — paired observation and divergence oracle.
//!
//! Runs each flagged input through both versions' deterministic `FuzzExecutor`
//! in observe mode, computes all single-version signals on the primary/faulting
//! side alongside the PatchDiff divergence signal (final outcome difference,
//! normalized register-state diff, oracle difference, and canonicalized
//! executed block-sequence divergence), calibrates base rates against the clean
//! seed baseline via surprisal, and validates faults with cross-layout
//! relocation to filter out harness-construction artifacts.

use std::collections::BTreeMap;

use harness::{
    ExecResult, FuzzExecutor, Image, ObserveOutcome, Snapshot, TraceCanonicalizer, EXIT_REGS,
};

use crate::output::{Evidence, Finding, ObserveOutput, Severity};
use crate::{
    build_loop_baseline, classify, classify_input, compute_signals, cross_layout_verdict,
    distinct_block_count, severity_score, trace_excerpt, CrossLayout, DispatchTargetMiner,
    FlaggedInput, ObserveResult, RobustBaseline, SignalWeights, ALLOC_OUTLIER_FACTOR,
    CUMULATIVE_LEAK_THRESHOLD, FOOTPRINT_FACTOR, LAYOUT_HEAP, LAYOUT_STACK,
};

const STOP_ADDR: u64 = 0x5555_0000;
const REG_NAMES: [&str; EXIT_REGS] = [
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "sp", "lr",
    "pc", "cpsr",
];

pub struct DiffObserveVersion {
    pub cov_range: (u64, u64),
    pub resume_at_recv: Option<u64>,
    pub checkpoints: Vec<(u64, u32)>,
}

pub struct DiffObserveConfig {
    pub input_file_name: String,
    pub architecture: String,
    pub available_cores: u32,
    pub candidate_binary: String,
    pub paired_binary: String,
    pub old: DiffObserveVersion,
    pub new: DiffObserveVersion,
    pub canonicalizer: TraceCanonicalizer,
    pub boundary_length: u64,
    pub clean_seeds: Vec<Vec<u8>>,
    pub flagged: Vec<FlaggedInput>,
}

pub fn run_diff_observe(
    old_image: &Image,
    old_snapshot: &Snapshot,
    new_image: &Image,
    new_snapshot: &Snapshot,
    config: &DiffObserveConfig,
) -> Result<ObserveResult, String> {
    let mut old_exec = FuzzExecutor::new(
        old_image,
        old_snapshot,
        config.old.cov_range,
        config.old.resume_at_recv,
    )?;
    let mut new_exec = FuzzExecutor::new(
        new_image,
        new_snapshot,
        config.new.cov_range,
        config.new.resume_at_recv,
    )?;

    let old_cp_addrs: Vec<u64> = config.old.checkpoints.iter().map(|&(a, _)| a).collect();
    let new_cp_addrs: Vec<u64> = config.new.checkpoints.iter().map(|&(a, _)| a).collect();
    old_exec.set_checkpoints(&old_cp_addrs);
    new_exec.set_checkpoints(&new_cp_addrs);
    let old_depth_of: BTreeMap<u64, u32> = config.old.checkpoints.iter().copied().collect();
    let new_depth_of: BTreeMap<u64, u32> = config.new.checkpoints.iter().copied().collect();

    let mut old_layout_stack = FuzzExecutor::new_with_layout(
        old_image,
        old_snapshot,
        config.old.cov_range,
        config.old.resume_at_recv,
        LAYOUT_STACK,
    )?;
    let mut old_layout_heap = FuzzExecutor::new_with_layout(
        old_image,
        old_snapshot,
        config.old.cov_range,
        config.old.resume_at_recv,
        LAYOUT_HEAP,
    )?;
    let mut new_layout_stack = FuzzExecutor::new_with_layout(
        new_image,
        new_snapshot,
        config.new.cov_range,
        config.new.resume_at_recv,
        LAYOUT_STACK,
    )?;
    let mut new_layout_heap = FuzzExecutor::new_with_layout(
        new_image,
        new_snapshot,
        config.new.cov_range,
        config.new.resume_at_recv,
        LAYOUT_HEAP,
    )?;

    // Pass 1 over clean seeds: single-version baselines (on old & new).
    let mut old_pages = Vec::new();
    let mut new_pages = Vec::new();
    let mut old_traces = Vec::new();
    let mut new_traces = Vec::new();
    let mut old_net_allocs = Vec::new();
    let mut new_net_allocs = Vec::new();
    let mut old_ledger_net: i64 = 0;
    let mut new_ledger_net: i64 = 0;

    let mut clean_pairs = Vec::with_capacity(config.clean_seeds.len());
    for seed in &config.clean_seeds {
        let o = old_exec.run_observed(seed);
        let n = new_exec.run_observed(seed);

        old_pages.push(o.touched_pages);
        let onet = o.alloc_bytes as i64 - o.freed_bytes as i64;
        old_ledger_net += onet;
        old_net_allocs.push(onet.max(0) as usize);
        old_traces.push(o.trace.clone());

        new_pages.push(n.touched_pages);
        let nnet = n.alloc_bytes as i64 - n.freed_bytes as i64;
        new_ledger_net += nnet;
        new_net_allocs.push(nnet.max(0) as usize);
        new_traces.push(n.trace.clone());

        clean_pairs.push((o, n));
    }

    let old_pages_bl = RobustBaseline::from_samples(&old_pages);
    let new_pages_bl = RobustBaseline::from_samples(&new_pages);
    let old_blocks_bl = RobustBaseline::from_samples(
        &old_traces
            .iter()
            .map(|t| distinct_block_count(t))
            .collect::<Vec<_>>(),
    );
    let new_blocks_bl = RobustBaseline::from_samples(
        &new_traces
            .iter()
            .map(|t| distinct_block_count(t))
            .collect::<Vec<_>>(),
    );
    let old_alloc_bl = RobustBaseline::from_samples(&old_net_allocs);
    let new_alloc_bl = RobustBaseline::from_samples(&new_net_allocs);
    let old_loop_bl =
        build_loop_baseline(&old_traces.iter().map(Vec::as_slice).collect::<Vec<_>>());
    let new_loop_bl =
        build_loop_baseline(&new_traces.iter().map(Vec::as_slice).collect::<Vec<_>>());
    let old_base_net_per_exec = if config.clean_seeds.is_empty() {
        0
    } else {
        old_ledger_net / config.clean_seeds.len() as i64
    };
    let new_base_net_per_exec = if config.clean_seeds.is_empty() {
        0
    } else {
        new_ledger_net / config.clean_seeds.len() as i64
    };

    // Pass 2 over clean seeds: calibrate signal & divergence base rates.
    let mut signal_fires: BTreeMap<String, u32> = BTreeMap::new();
    for (o, n) in &clean_pairs {
        let osig = compute_signals(
            o,
            &old_pages_bl,
            &old_blocks_bl,
            &old_alloc_bl,
            &old_loop_bl,
            false,
            &old_depth_of,
            &DispatchTargetMiner::default(),
        );
        let nsig = compute_signals(
            n,
            &new_pages_bl,
            &new_blocks_bl,
            &new_alloc_bl,
            &new_loop_bl,
            false,
            &new_depth_of,
            &DispatchTargetMiner::default(),
        );
        let div = compute_divergence(
            o,
            n,
            &config.canonicalizer,
            config.old.cov_range,
            config.new.cov_range,
        );
        let mut combined = osig.list;
        for s in nsig.list {
            if !combined.contains(&s) {
                combined.push(s);
            }
        }
        combined.extend(div.signals);
        for name in combined {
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
        let o = old_exec.run_observed(&flagged.bytes);
        let n = new_exec.run_observed(&flagged.bytes);
        exec_index += 1;
        old_ledger_net += o.alloc_bytes as i64 - o.freed_bytes as i64;
        new_ledger_net += n.alloc_bytes as i64 - n.freed_bytes as i64;

        let old_cum_leak =
            old_ledger_net - old_base_net_per_exec * exec_index > CUMULATIVE_LEAK_THRESHOLD;
        let new_cum_leak =
            new_ledger_net - new_base_net_per_exec * exec_index > CUMULATIVE_LEAK_THRESHOLD;

        let osig = compute_signals(
            &o,
            &old_pages_bl,
            &old_blocks_bl,
            &old_alloc_bl,
            &old_loop_bl,
            old_cum_leak,
            &old_depth_of,
            &DispatchTargetMiner::default(),
        );
        let nsig = compute_signals(
            &n,
            &new_pages_bl,
            &new_blocks_bl,
            &new_alloc_bl,
            &new_loop_bl,
            new_cum_leak,
            &new_depth_of,
            &DispatchTargetMiner::default(),
        );
        let div = compute_divergence(
            &o,
            &n,
            &config.canonicalizer,
            config.old.cov_range,
            config.new.cov_range,
        );

        let old_defect = osig.defect_class.clone();
        let new_defect = nsig.defect_class.clone();
        let focus_new =
            !verdict_focuses_old(&div.verdict) && (n.fault.is_some() || !nsig.list.is_empty());

        let (primary_obs, mut primary_signals, layout_stack, layout_heap, primary_exec) =
            if focus_new {
                (
                    &n,
                    nsig,
                    &mut new_layout_stack,
                    &mut new_layout_heap,
                    &mut new_exec,
                )
            } else {
                (
                    &o,
                    osig,
                    &mut old_layout_stack,
                    &mut old_layout_heap,
                    &mut old_exec,
                )
            };

        for s in div.signals {
            if !primary_signals.list.contains(&s) {
                primary_signals.list.push(s);
            }
        }
        if primary_signals.list.is_empty() {
            discarded += 1;
            continue;
        }
        if primary_signals.defect_class == "anomaly" {
            if !new_defect.is_empty() && new_defect != "anomaly" {
                primary_signals.defect_class = new_defect;
            } else if !old_defect.is_empty() && old_defect != "anomaly" {
                primary_signals.defect_class = old_defect;
            } else if div.verdict == "behavioral_divergence" {
                primary_signals.defect_class = "patch_divergence".into();
            }
        }

        let cross = match primary_obs.fault {
            Some(base) => cross_layout_verdict(base, layout_stack, layout_heap, &flagged.bytes),
            None => CrossLayout::Inconsistent,
        };
        if matches!(cross, CrossLayout::Invariant | CrossLayout::HeapObject) {
            primary_signals.list.push("cross_layout_invariant".into());
        }

        let (confidence, escalation, unresolved) = classify(
            primary_obs,
            &primary_signals,
            cross,
            &weights,
            primary_exec,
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

        let reachability_depth = primary_signals.reached_depth;
        let input_complexity = classify_input(&flagged.bytes, config.boundary_length);
        let score = severity_score(
            &primary_signals.defect_class,
            reachability_depth,
            &input_complexity,
        );

        let _ = (FOOTPRINT_FACTOR, ALLOC_OUTLIER_FACTOR);
        findings.push(Finding {
            input_id: flagged.input_id.clone(),
            defect_class: primary_signals.defect_class,
            confidence_tier: confidence,
            corroborating_signals: primary_signals.list,
            escalation_path: escalation,
            unresolved_classification: unresolved,
            severity_indicator: Severity {
                reachability_depth,
                input_complexity,
                score,
            },
            evidence: Evidence {
                minimal_input_ref: flagged.mutated_bytes_ref.clone(),
                trace_excerpt: trace_excerpt(&primary_obs.trace),
                canary_state: if o.canary_corrupted || n.canary_corrupted {
                    "corrupted".into()
                } else {
                    "intact".into()
                },
                invariant_violated: primary_signals.invariant_label,
                register_diff: div.register_diff,
                canary_evidence: primary_signals.canary_evidence,
                loop_evidence: primary_signals.loop_evidence,
                sink_evidence: primary_signals.sink_evidence,
                trace_divergence: div.trace_divergence,
            },
            source_lane: "lane_0".into(),
            patch_verdict: Some(div.verdict),
        });
    }

    let output = ObserveOutput {
        input_file_name: config.input_file_name.clone(),
        architecture: config.architecture.clone(),
        available_cores: config.available_cores,
        candidate_binary: config.candidate_binary.clone(),
        findings,
        discarded_low_confidence_count: discarded,
        paired_binary: Some(config.paired_binary.clone()),
    };
    Ok(ObserveResult {
        output,
        high_count,
        medium_count,
        discarded,
    })
}

fn verdict_focuses_old(verdict: &str) -> bool {
    matches!(verdict, "fixed_in_new" | "both_vulnerable")
}

struct DivergenceReport {
    signals: Vec<String>,
    verdict: String,
    register_diff: Option<String>,
    trace_divergence: Option<String>,
}

fn compute_divergence(
    old_obs: &ObserveOutcome,
    new_obs: &ObserveOutcome,
    canonicalizer: &TraceCanonicalizer,
    old_cov: (u64, u64),
    new_cov: (u64, u64),
) -> DivergenceReport {
    let mut signals = Vec::new();
    let old_bad = has_defect(old_obs);
    let new_bad = has_defect(new_obs);

    let outcome_diverged = old_obs.result != new_obs.result
        || old_obs.fault.map(|f| f.kind) != new_obs.fault.map(|f| f.kind);
    if outcome_diverged {
        signals.push("patch_outcome_divergence".to_string());
    }

    let oracle_diverged = (
        old_obs.canary_corrupted,
        old_obs.uaf_detected,
        old_obs.double_free_detected,
        old_obs.format_string_detected,
    ) != (
        new_obs.canary_corrupted,
        new_obs.uaf_detected,
        new_obs.double_free_detected,
        new_obs.format_string_detected,
    );
    if oracle_diverged {
        signals.push("patch_oracle_divergence".to_string());
    }

    let trace_divergence = trace_diff(canonicalizer, &old_obs.trace, &new_obs.trace);
    if trace_divergence.is_some() {
        signals.push("patch_trace_divergence".to_string());
    }

    let register_diff = register_diff_summary(
        &old_obs.exit_regs,
        &new_obs.exit_regs,
        canonicalizer,
        old_cov,
        new_cov,
    );
    if register_diff.is_some() {
        signals.push("patch_register_divergence".to_string());
    }

    let verdict = if old_bad && !new_bad {
        "fixed_in_new"
    } else if !old_bad && new_bad {
        "regression_in_new"
    } else if old_bad && new_bad {
        "both_vulnerable"
    } else if !signals.is_empty() {
        "behavioral_divergence"
    } else {
        "identical"
    }
    .to_string();

    DivergenceReport {
        signals,
        verdict,
        register_diff,
        trace_divergence,
    }
}

fn has_defect(obs: &ObserveOutcome) -> bool {
    obs.result != ExecResult::Normal
        || obs.fault.is_some()
        || obs.canary_corrupted
        || obs.uaf_detected
        || obs.double_free_detected
        || obs.format_string_detected
}

fn trace_diff(
    canonicalizer: &TraceCanonicalizer,
    old_trace: &[u64],
    new_trace: &[u64],
) -> Option<String> {
    let c_old = canonicalizer.canonicalize_trace(true, old_trace);
    let c_new = canonicalizer.canonicalize_trace(false, new_trace);
    let limit = c_old.len().min(c_new.len());
    for i in 0..limit {
        if c_old[i] != c_new[i] {
            return Some(format!(
                "step {}: old={:#x} vs new={:#x} (len {} vs {})",
                i,
                old_trace[i],
                new_trace[i],
                old_trace.len(),
                new_trace.len()
            ));
        }
    }
    if c_old.len() != c_new.len() {
        return Some(format!(
            "step {}: old={} vs new={} (len {} vs {})",
            limit,
            old_trace
                .get(limit)
                .map(|a| format!("{a:#x}"))
                .unwrap_or_else(|| "end".into()),
            new_trace
                .get(limit)
                .map(|a| format!("{a:#x}"))
                .unwrap_or_else(|| "end".into()),
            old_trace.len(),
            new_trace.len()
        ));
    }
    None
}

/// Compare exit register state between old and new runs, normalizing code
/// pointers inside `cov_range` through `TraceCanonicalizer` so relocated
/// identical return/code addresses do not produce false diffs.
fn register_diff_summary(
    old_regs: &[u64; EXIT_REGS],
    new_regs: &[u64; EXIT_REGS],
    canonicalizer: &TraceCanonicalizer,
    old_cov: (u64, u64),
    new_cov: (u64, u64),
) -> Option<String> {
    let mut diffs = Vec::new();
    for i in 0..EXIT_REGS {
        let ov = old_regs[i];
        let nv = new_regs[i];
        if ov == nv {
            continue;
        }
        // Normalize code-region pointers (including lr=14 and pc=15) across
        // shifted binary layouts; STOP_ADDR (0x5555_0000) compares directly.
        let in_old_code = ov >= old_cov.0 && ov < old_cov.1;
        let in_new_code = nv >= new_cov.0 && nv < new_cov.1;
        if in_old_code
            && in_new_code
            && canonicalizer.canonicalize(true, ov) == canonicalizer.canonicalize(false, nv)
        {
            continue;
        }
        // Skip CPSR minor flag noise unless registers/outcome differ, or keep
        // exact r0..pc diffs first and cap to keep evidence concise.
        if i == 16 && ov != STOP_ADDR && nv != STOP_ADDR && diffs.is_empty() {
            // Only flag CPSR when nothing else differed if NZCV condition flags moved.
            if (ov ^ nv) & 0xf000_0000 == 0 {
                continue;
            }
        }
        diffs.push(format!("{}: old={ov:#x} vs new={nv:#x}", REG_NAMES[i]));
        if diffs.len() >= 4 {
            break;
        }
    }
    if diffs.is_empty() {
        None
    } else {
        Some(diffs.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use harness::{diff_fingerprints, BlockSig, Fingerprint, CATEGORY_COUNT};
    use std::collections::BTreeSet;

    fn make_fp(blocks: Vec<BlockSig>) -> Fingerprint {
        Fingerprint {
            bb_count: blocks.len() as u32,
            edge_count: blocks.len().saturating_sub(1) as u32,
            out_degree: 0,
            histogram: [2; CATEGORY_COUNT],
            imports: BTreeSet::new(),
            strings: BTreeSet::new(),
            norm_hash: blocks.iter().fold(0u64, |acc, b| acc ^ b.norm_hash),
            leak_score: 0,
            blocks,
        }
    }

    fn blk(start: u64, hash: u64) -> BlockSig {
        BlockSig {
            start,
            end: start + 8,
            insn_count: 2,
            histogram: [1, 1, 0, 0, 0, 0, 0, 0],
            calls: Vec::new(),
            norm_hash: hash,
        }
    }

    #[test]
    fn divergence_ignores_relocated_identical_trace_and_catches_real_branch() {
        let mut old_fps = BTreeMap::new();
        old_fps.insert(0x1000, make_fp(vec![blk(0x1000, 1), blk(0x1008, 2)]));
        let mut new_fps = BTreeMap::new();
        new_fps.insert(
            0x2000,
            make_fp(vec![blk(0x2000, 1), blk(0x2008, 99), blk(0x2010, 2)]),
        );
        let diff = diff_fingerprints(&old_fps, &new_fps);
        let canon = TraceCanonicalizer::build(&old_fps, &new_fps, &diff);

        // Identical path across shifted addresses -> no trace diff.
        assert!(trace_diff(&canon, &[0x1000, 0x1008], &[0x2000, 0x2010]).is_none());
        // Entering inserted patch check block in new -> trace diff detected.
        let td = trace_diff(&canon, &[0x1000, 0x1008], &[0x2000, 0x2008]).expect("trace diff");
        assert!(td.contains("step 1"));
    }

    #[test]
    fn register_diff_reports_return_value_and_normalizes_shifted_lr() {
        let mut old_fps = BTreeMap::new();
        old_fps.insert(0x1000, make_fp(vec![blk(0x1000, 1)]));
        let mut new_fps = BTreeMap::new();
        new_fps.insert(0x2000, make_fp(vec![blk(0x2000, 1)]));
        let diff = diff_fingerprints(&old_fps, &new_fps);
        let canon = TraceCanonicalizer::build(&old_fps, &new_fps, &diff);

        let mut o_regs = [0u64; EXIT_REGS];
        let mut n_regs = [0u64; EXIT_REGS];
        o_regs[14] = 0x1004; // shifted LR inside matched block
        n_regs[14] = 0x2004;
        assert!(register_diff_summary(
            &o_regs,
            &n_regs,
            &canon,
            (0x1000, 0x1020),
            (0x2000, 0x2020)
        )
        .is_none());

        n_regs[0] = 0xffff_ffff; // -1 return value
        let rd =
            register_diff_summary(&o_regs, &n_regs, &canon, (0x1000, 0x1020), (0x2000, 0x2020))
                .expect("register diff");
        assert!(rd.contains("r0: old=0x0 vs new=0xffffffff"));
    }
}
