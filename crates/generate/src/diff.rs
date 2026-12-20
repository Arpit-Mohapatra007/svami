//! Stage 3 (PatchDiff) — dual-snapshot differential fuzzing campaign.
//!
//! Runs each mutated input sequentially on a single core against the old
//! firmware version's snapshot and then the new firmware version's snapshot.
//! Prioritizes modified and LeakHunter allocation-heavy spans, feeds cmplog
//! compare tokens from both executors into the shared dictionary, and flags
//! cross-version crash, oracle, canonical-path, and return-register divergences.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use libafl::corpus::{Corpus, Testcase};
use libafl::inputs::{BytesInput, HasMutatorBytes};
use libafl::mutators::{havoc_mutations, tokens_mutations, HavocScheduledMutator, Tokens};
use libafl::schedulers::{QueueScheduler, Scheduler};
use libafl::state::HasCorpus;
use libafl::HasMetadata;
use libafl_bolts::tuples::Merge;

use harness::{ExecOutcome, ExecResult, FaultInfo, FuzzExecutor, Image, Snapshot, MAP_SIZE};

use crate::output::{
    Calibration, FaultJson, FlaggedExecution, GenerateOutput, PairedExecJson, RunMetadata,
};
use crate::{
    build_bandit, build_fuzz_state, build_scheduler_summary, count_new_edges,
    discover_live_checkpoints, fold_into, median, mutate_candidate, peak_memory_mb, result_str,
    CampaignResult, SchedulerMode, StructuralSignals, BLOCK_DIVERSITY_FACTOR,
    BLOCK_DIVERSITY_FLOOR, DEFAULT_ITERATIONS, FUZZ_CEILING,
};

pub struct DiffVersionConfig {
    pub cov_range: (u64, u64),
    pub resume_at_recv: Option<u64>,
    pub canon_spans: Vec<(u64, u64, u64)>,
    pub changed_spans: Vec<(u64, u64)>,
    pub leak_spans: Vec<(u64, u64)>,
}

pub struct DiffGenerateConfig {
    pub input_file_name: String,
    pub architecture: String,
    pub available_cores: u32,
    pub candidate_binary: String,
    pub paired_binary: String,
    pub old: DiffVersionConfig,
    pub new: DiffVersionConfig,
    pub ccu_function_count: u32,
    pub seeds: Vec<Vec<u8>>,
    pub pre_campaign_seeds: Vec<Vec<u8>>,
    pub dictionary: Vec<Vec<u8>>,
    pub iterations: u64,
    pub run_dir: PathBuf,
    pub scheduler_mode: SchedulerMode,
    pub dhcp_grammar: bool,
    pub http_grammar: bool,
}

impl DiffGenerateConfig {
    fn iterations_or_default(&self) -> u64 {
        if self.iterations == 0 {
            DEFAULT_ITERATIONS
        } else {
            self.iterations
        }
    }
}

pub fn run_diff_campaign(
    old_image: &Image,
    old_snapshot: &Snapshot,
    new_image: &Image,
    new_snapshot: &Snapshot,
    config: &DiffGenerateConfig,
) -> Result<CampaignResult, String> {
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
    old_exec.set_ceiling(FUZZ_CEILING);
    new_exec.set_ceiling(FUZZ_CEILING);
    old_exec.set_diff_tracking(config.old.canon_spans.clone(), priority_spans(&config.old));
    new_exec.set_diff_tracking(config.new.canon_spans.clone(), priority_spans(&config.new));

    let old_cps = discover_live_checkpoints(&mut old_exec, &config.seeds);
    old_exec.set_checkpoints(&old_cps);
    let new_cps = discover_live_checkpoints(&mut new_exec, &config.seeds);
    new_exec.set_checkpoints(&new_cps);

    let mut global_old = vec![0u8; MAP_SIZE];
    let mut global_new = vec![0u8; MAP_SIZE];
    let mut base_old_timeout = !config.seeds.is_empty();
    let mut base_new_timeout = !config.seeds.is_empty();
    let mut seed_block_counts = Vec::new();
    let mut baseline_hash_pairs: HashSet<(u64, u64)> = HashSet::new();

    for seed in &config.seeds {
        let o_out = old_exec.run(seed);
        let n_out = new_exec.run(seed);
        let o_cov = old_exec.coverage();
        let n_cov = new_exec.coverage();
        if o_out.result != ExecResult::Timeout {
            base_old_timeout = false;
        }
        if n_out.result != ExecResult::Timeout {
            base_new_timeout = false;
        }
        seed_block_counts.push(o_cov.iter().filter(|&&b| b != 0).count());
        fold_into(&mut global_old, o_cov);
        fold_into(&mut global_new, n_cov);
        baseline_hash_pairs.insert((o_out.canon_trace_hash, n_out.canon_trace_hash));
    }

    let block_diversity_threshold =
        (median(&seed_block_counts) * BLOCK_DIVERSITY_FACTOR).max(BLOCK_DIVERSITY_FLOOR);
    let distinct = combined_distinct(&global_old, &global_new);
    let calibration = Calibration {
        ccu_function_count: config.ccu_function_count,
        distinct_blocks_observed: distinct,
        agreement: distinct > 0,
    };

    let mut state = build_fuzz_state(&config.seeds, &config.dictionary)?;
    let mut mutator = HavocScheduledMutator::new(havoc_mutations().merge(tokens_mutations()));
    let mut broad_mutator = HavocScheduledMutator::new(havoc_mutations());
    let learned = config.scheduler_mode == SchedulerMode::Learned;
    let mut bandit = build_bandit(learned, config.dhcp_grammar, config.http_grammar);
    let grammar_max_len = config.seeds.iter().map(Vec::len).max().unwrap_or(0);
    let mut scheduler = QueueScheduler::new();

    let corpus_dir = config.run_dir.join("corpus");
    let cov_dir = config.run_dir.join("coverage");
    fs::create_dir_all(&corpus_dir).map_err(|e| format!("mkdir corpus: {e}"))?;
    fs::create_dir_all(&cov_dir).map_err(|e| format!("mkdir coverage: {e}"))?;

    let mut flagged: Vec<FlaggedExecution> = Vec::new();
    let mut seen_noncrash_diffs: HashSet<(u64, u64)> = HashSet::new();
    let mut total_executions = 0u64;
    let mut confirmed_true = 0u64;
    let mut flagged_total = 0u64;
    let mut diff_divergences = 0u64;
    let wall_start = Instant::now();

    let mut eval_ctx = EvalCtx {
        old_exec: &mut old_exec,
        new_exec: &mut new_exec,
        global_old: &mut global_old,
        global_new: &mut global_new,
        base_old_timeout,
        base_new_timeout,
        baseline_hash_pairs: &baseline_hash_pairs,
        seen_noncrash_diffs: &mut seen_noncrash_diffs,
        corpus_dir: &corpus_dir,
        flagged: &mut flagged,
        total_executions: &mut total_executions,
        confirmed_true: &mut confirmed_true,
        flagged_total: &mut flagged_total,
        diff_divergences: &mut diff_divergences,
    };

    // Evaluate any Stage 2 validation discrepancy seeds up front.
    for seed in &config.pre_campaign_seeds {
        let ev = evaluate_pair(&mut eval_ctx, seed);
        if ev.promote {
            let _ = state
                .corpus_mut()
                .add(Testcase::new(BytesInput::new(seed.clone())));
        }
    }

    let iterations = config.iterations_or_default();
    for _ in 0..iterations {
        let id = scheduler
            .next(&mut state)
            .map_err(|e| format!("schedule: {e}"))?;
        let base = {
            let tc = state.corpus().get(id).map_err(|e| format!("get: {e}"))?;
            let borrowed = tc.borrow();
            borrowed.input().clone()
        };
        let mut input = match base {
            Some(i) => i,
            None => continue,
        };
        let action_taken = mutate_candidate(
            &mut state,
            learned,
            &mut bandit,
            &mut broad_mutator,
            &mut mutator,
            grammar_max_len,
            &mut input,
        )?;
        let bytes = input.mutator_bytes().to_vec();
        let ev = evaluate_pair(&mut eval_ctx, &bytes);

        if let Ok(tokens) = state.metadata_mut::<Tokens>() {
            for token in eval_ctx.old_exec.cmp_tokens() {
                tokens.add_token(&token);
            }
            for token in eval_ctx.new_exec.cmp_tokens() {
                tokens.add_token(&token);
            }
        }

        if ev.promote {
            state
                .corpus_mut()
                .add(Testcase::new(input))
                .map_err(|e| format!("corpus add: {e}"))?;
        }

        if let Some(action) = action_taken {
            let signals = if ev.confirmed {
                StructuralSignals {
                    canary: ev.any_canary,
                    uaf: ev.any_uaf,
                    double_free: ev.any_double_free,
                    format_string: ev.any_format_string,
                    block_diversity: (ev.old_blocks as f64) > block_diversity_threshold,
                    ..Default::default()
                }
            } else {
                StructuralSignals::default()
            };
            let diff_bonus = if ev.confirmed && ev.diverged {
                10.0
            } else if ev.reached_changed {
                3.0
            } else {
                0.0
            };
            bandit.update_with_diff_bonus(action, ev.new_edges, ev.confirmed, signals, diff_bonus);
        }
    }

    let elapsed = wall_start.elapsed().as_secs_f64();
    let execs_per_sec = if elapsed > 0.0 {
        (total_executions as f64 / elapsed) as u64
    } else {
        0
    };

    let bitmap_name = format!(
        "coverage/{}_ccu1.bitmap",
        Path::new(&config.candidate_binary)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("candidate")
    );
    let merged_cov = merge_bitmaps(&global_old, &global_new);
    let _ = fs::write(config.run_dir.join(&bitmap_name), &merged_cov);

    let output = GenerateOutput {
        input_file_name: config.input_file_name.clone(),
        architecture: config.architecture.clone(),
        available_cores: config.available_cores,
        candidate_binary: config.candidate_binary.clone(),
        run_metadata: RunMetadata {
            lane_core_count: 1,
            total_executions,
            execs_per_sec,
            peak_memory_mb: peak_memory_mb(),
        },
        coverage_bitmap_ref: bitmap_name,
        calibration,
        flagged_executions: flagged,
        scheduler_summary: build_scheduler_summary(learned, &bandit),
        paired_binary: Some(config.paired_binary.clone()),
        diff_divergences: Some(diff_divergences),
    };

    let false_positive_rate = if flagged_total > 0 {
        1.0 - (confirmed_true as f64 / flagged_total as f64)
    } else {
        0.0
    };

    Ok(CampaignResult {
        output,
        total_executions,
        execs_per_sec,
        flagged_total,
        confirmed_true,
        false_positive_rate,
        distinct_blocks: combined_distinct(&global_old, &global_new),
        live_checkpoints: old_cps,
        wall_clock_secs: elapsed,
        time_to_first_confirmed_secs: None,
    })
}

struct EvalCtx<'a, 'uc> {
    old_exec: &'a mut FuzzExecutor<'uc>,
    new_exec: &'a mut FuzzExecutor<'uc>,
    global_old: &'a mut [u8],
    global_new: &'a mut [u8],
    base_old_timeout: bool,
    base_new_timeout: bool,
    baseline_hash_pairs: &'a HashSet<(u64, u64)>,
    seen_noncrash_diffs: &'a mut HashSet<(u64, u64)>,
    corpus_dir: &'a Path,
    flagged: &'a mut Vec<FlaggedExecution>,
    total_executions: &'a mut u64,
    confirmed_true: &'a mut u64,
    flagged_total: &'a mut u64,
    diff_divergences: &'a mut u64,
}

struct PairEval {
    new_edges: u32,
    promote: bool,
    confirmed: bool,
    diverged: bool,
    reached_changed: bool,
    any_canary: bool,
    any_uaf: bool,
    any_double_free: bool,
    any_format_string: bool,
    old_blocks: usize,
}

fn evaluate_pair(ctx: &mut EvalCtx<'_, '_>, bytes: &[u8]) -> PairEval {
    let o_out = ctx.old_exec.run(bytes);
    let o_r0 = ctx.old_exec.exit_regs()[0];
    let o_cov = ctx.old_exec.coverage().to_vec();

    let n_out = ctx.new_exec.run(bytes);
    let n_r0 = ctx.new_exec.exit_regs()[0];
    let n_cov = ctx.new_exec.coverage().to_vec();

    *ctx.total_executions += 1;

    let new_edges_old = count_new_edges(ctx.global_old, &o_cov);
    let new_edges_new = count_new_edges(ctx.global_new, &n_cov);
    let new_edges = new_edges_old + new_edges_new;
    if new_edges_old > 0 {
        fold_into(ctx.global_old, &o_cov);
    }
    if new_edges_new > 0 {
        fold_into(ctx.global_new, &n_cov);
    }

    let o_unusual = is_unusual(o_out.result, ctx.base_old_timeout) || oracle_hit(&o_out);
    let n_unusual = is_unusual(n_out.result, ctx.base_new_timeout) || oracle_hit(&n_out);

    let outcome_diff =
        o_out.result != n_out.result || fault_kind_tag(o_out.fault) != fault_kind_tag(n_out.fault);
    let oracle_diff = oracle_tuple(&o_out) != oracle_tuple(&n_out);
    let hash_pair = (o_out.canon_trace_hash, n_out.canon_trace_hash);
    let novel_trace_diff = o_out.canon_trace_hash != n_out.canon_trace_hash
        && !ctx.baseline_hash_pairs.contains(&hash_pair);
    let reg_diff =
        o_out.result == ExecResult::Normal && n_out.result == ExecResult::Normal && o_r0 != n_r0;

    let noncrash_diff_novel = (novel_trace_diff || reg_diff)
        && ctx
            .seen_noncrash_diffs
            .insert((hash_pair.0 ^ o_r0, hash_pair.1 ^ n_r0));
    let diverged = outcome_diff || oracle_diff || novel_trace_diff || reg_diff;
    let should_flag = o_unusual || n_unusual || outcome_diff || oracle_diff || noncrash_diff_novel;

    let mut confirmed = false;
    if should_flag {
        let ro = ctx.old_exec.run(bytes);
        let rn = ctx.new_exec.run(bytes);
        confirmed = ro.result == o_out.result && rn.result == n_out.result;
        *ctx.flagged_total += 1;
        if confirmed {
            *ctx.confirmed_true += 1;
        }
        if diverged {
            *ctx.diff_divergences += 1;
        }

        let div_kind = classify_divergence(
            &o_out,
            &n_out,
            outcome_diff,
            oracle_diff,
            novel_trace_diff,
            reg_diff,
        );
        let input_id = format!("exec_{:06}", ctx.flagged.len());
        let bytes_ref = format!("corpus/{input_id}.bin");
        let _ = fs::write(ctx.corpus_dir.join(format!("{input_id}.bin")), bytes);

        let primary_result = if o_unusual || !n_unusual {
            o_out.result
        } else {
            n_out.result
        };
        let primary_fault = o_out.fault.or(n_out.fault).map(fault_to_json);

        ctx.flagged.push(FlaggedExecution {
            input_id,
            mutated_bytes_ref: bytes_ref,
            execution_result: result_str(primary_result).to_string(),
            confirmed_on_rerun: confirmed,
            execution_time_us: (o_out.exec_time_us + n_out.exec_time_us) as u64,
            fault_info: primary_fault,
            new_coverage_edges: new_edges,
            paired_diff: Some(PairedExecJson {
                old_result: result_str(o_out.result).to_string(),
                new_result: result_str(n_out.result).to_string(),
                old_fault: o_out.fault.map(fault_to_json),
                new_fault: n_out.fault.map(fault_to_json),
                divergence_kind: div_kind.to_string(),
            }),
        });
    }

    PairEval {
        new_edges,
        promote: new_edges > 0 || outcome_diff || oracle_diff || noncrash_diff_novel,
        confirmed,
        diverged,
        reached_changed: o_out.changed_hits > 0 || n_out.changed_hits > 0,
        any_canary: o_out.canary_corrupted || n_out.canary_corrupted,
        any_uaf: o_out.uaf_detected || n_out.uaf_detected,
        any_double_free: o_out.double_free_detected || n_out.double_free_detected,
        any_format_string: o_out.format_string_detected || n_out.format_string_detected,
        old_blocks: o_out.blocks,
    }
}

fn priority_spans(cfg: &DiffVersionConfig) -> Vec<(u64, u64)> {
    let mut out = cfg.changed_spans.clone();
    out.extend_from_slice(&cfg.leak_spans);
    out.sort_by_key(|&(lo, _)| lo);
    out.dedup();
    out
}

fn is_unusual(res: ExecResult, baseline_all_timeout: bool) -> bool {
    match res {
        ExecResult::Crash => true,
        ExecResult::Timeout => !baseline_all_timeout,
        ExecResult::Normal => false,
    }
}

fn oracle_hit(out: &ExecOutcome) -> bool {
    out.canary_corrupted
        || out.uaf_detected
        || out.double_free_detected
        || out.format_string_detected
}

fn oracle_tuple(out: &ExecOutcome) -> (bool, bool, bool, bool) {
    (
        out.canary_corrupted,
        out.uaf_detected,
        out.double_free_detected,
        out.format_string_detected,
    )
}

fn fault_kind_tag(f: Option<FaultInfo>) -> Option<u8> {
    f.map(|info| match info.kind {
        harness::FaultKind::WriteOob => 1,
        harness::FaultKind::ReadOob => 2,
        harness::FaultKind::FetchInvalid => 3,
    })
}

fn fault_to_json(f: FaultInfo) -> FaultJson {
    FaultJson {
        pc: crate::output::hex(f.pc),
        fault_type: f.kind.as_str().to_string(),
        memory_access_addr: crate::output::hex(f.addr),
    }
}

fn classify_divergence(
    old_out: &ExecOutcome,
    new_out: &ExecOutcome,
    outcome_diff: bool,
    oracle_diff: bool,
    trace_diff: bool,
    reg_diff: bool,
) -> &'static str {
    let old_bad = old_out.result != ExecResult::Normal || oracle_hit(old_out);
    let new_bad = new_out.result != ExecResult::Normal || oracle_hit(new_out);
    if old_bad && !new_bad {
        "fixed_in_new"
    } else if !old_bad && new_bad {
        "regression_in_new"
    } else if old_bad && new_bad {
        if outcome_diff || oracle_diff {
            "fault_diverged"
        } else {
            "both_faulted"
        }
    } else if trace_diff {
        "path_diverged"
    } else if reg_diff {
        "register_diverged"
    } else {
        "none"
    }
}

fn combined_distinct(a: &[u8], b: &[u8]) -> u32 {
    a.iter()
        .zip(b.iter())
        .filter(|(&x, &y)| x != 0 || y != 0)
        .count() as u32
}

fn merge_bitmaps(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b.iter()).map(|(&x, &y)| x | y).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use harness::{
        build_function_model, construct_paired_harness, recover_from_image, CpuMode, ExecRegion,
        Image, LoadSegment,
    };
    use std::collections::BTreeMap;

    /// Build a synthetic ARM ELF image with a caller at `0x1000` (`bl 0x1008`),
    /// an ISF at `0x1008` calling `recv` (`0x2000`) then `process` (`0x1028`).
    /// When `bounded` is false (old), `len > 4` hits `udf #0` (`FetchInvalid`);
    /// when `bounded` is true (new), `cmp r1, #4; mvngt r0, #0; bxgt lr` exits
    /// cleanly with `-1`.
    fn synthetic_version(bounded: bool) -> Image {
        let mut bytes = vec![0u8; 0x1060];
        let mut put = |off: usize, word: u32| {
            bytes[off..off + 4].copy_from_slice(&word.to_le_bytes());
        };
        // Caller @ 0x1000 so phase1 recovers 0x1008 as a BL target (ISF entry):
        put(0x00, 0xeb00_0000); // bl 0x1008
        put(0x04, 0xe12f_ff1e); // bx lr

        // ISF @ 0x1008:
        put(0x08, 0xe92d_4010); // push {r4, lr}
        put(0x0c, 0xe3a0_2010); // mov r2, #16
        put(0x10, 0xe59f_100c); // ldr r1, [pc, #12] -> 0x1024 (0x4000_0000)
        put(0x14, 0xeb00_03f9); // bl 0x2000 (recv)
        put(0x18, 0xe1a0_1000); // mov r1, r0 (len)
        put(0x1c, 0xeb00_0001); // bl 0x1028 (process)
        put(0x20, 0xe8bd_8010); // pop {r4, pc}
        put(0x24, 0x4000_0000); // literal: INPUT_REGION

        // process @ 0x1028:
        if !bounded {
            put(0x28, 0xe351_0004); // cmp r1, #4
            put(0x2c, 0xc3a0_0001); // movgt r0, #1
            put(0x30, 0xca00_0001); // bgt 0x103c
            put(0x34, 0xe3a0_0000); // mov r0, #0
            put(0x38, 0xe12f_ff1e); // bx lr
            put(0x3c, 0xe7f0_00f0); // udf #0 -> FetchInvalid!
        } else {
            put(0x28, 0xe351_0004); // cmp r1, #4
            put(0x2c, 0xc3e0_0000); // mvngt r0, #0
            put(0x30, 0xc12f_ff1e); // bxgt lr
            put(0x34, 0xe3a0_0000); // mov r0, #0
            put(0x38, 0xe12f_ff1e); // bx lr
        }

        let mut imports = BTreeMap::new();
        imports.insert(0x2000u64, "recv".to_string());
        Image {
            path: PathBuf::from(if bounded { "new.elf" } else { "old.elf" }),
            entry: 0x1000,
            entry_mode: CpuMode::Arm,
            exec_regions: vec![ExecRegion {
                vaddr: 0x1000,
                bytes: bytes[..0x60].to_vec(),
            }],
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
    fn diff_campaign_rediscovers_patched_crash() {
        let old_img = synthetic_version(false);
        let new_img = synthetic_version(true);
        let old_b = recover_from_image(&old_img).unwrap();
        let new_b = recover_from_image(&new_img).unwrap();
        let old_m = build_function_model(&old_img, &old_b);
        let new_m = build_function_model(&new_img, &new_b);
        let paired = construct_paired_harness(
            &old_img, &old_m, &old_b, &new_img, &new_m, &new_b, None, None,
        )
        .expect("paired harness");

        let dir = std::env::temp_dir().join("svami_gen_diff_test");
        let _ = fs::remove_dir_all(&dir);
        let (old_canon, old_chg) = paired.canonicalizer.executor_spans(true);
        let (new_canon, new_chg) = paired.canonicalizer.executor_spans(false);

        let cfg = DiffGenerateConfig {
            input_file_name: "fw_v1.bin".to_string(),
            architecture: "ARM".to_string(),
            available_cores: 1,
            candidate_binary: "/bin/test".to_string(),
            paired_binary: "/bin/test".to_string(),
            old: DiffVersionConfig {
                cov_range: (0x1000, 0x1060),
                resume_at_recv: Some(paired.old.injection.recv_site),
                canon_spans: old_canon,
                changed_spans: old_chg,
                leak_spans: paired.leak_spans_old.clone(),
            },
            new: DiffVersionConfig {
                cov_range: (0x1000, 0x1060),
                resume_at_recv: Some(paired.new.injection.recv_site),
                canon_spans: new_canon,
                changed_spans: new_chg,
                leak_spans: paired.leak_spans_new.clone(),
            },
            ccu_function_count: paired.old.ccu.functions.len() as u32,
            // Clean seeds of length <= 4 pass both versions without crashing.
            seeds: vec![vec![0u8; 4], vec![1, 2, 3, 4]],
            pre_campaign_seeds: paired.pre_campaign_seeds.clone(),
            dictionary: paired.diff.diff_tokens.clone(),
            iterations: 40,
            run_dir: dir.clone(),
            scheduler_mode: SchedulerMode::Learned,
            dhcp_grammar: false,
            http_grammar: false,
        };

        let res = run_diff_campaign(
            &old_img,
            &paired.old.snapshot.snapshot,
            &new_img,
            &paired.new.snapshot.snapshot,
            &cfg,
        )
        .expect("diff campaign");

        assert!(res.output.diff_divergences.unwrap_or(0) > 0);
        assert!(res.output.flagged_executions.iter().any(|f| {
            f.paired_diff
                .as_ref()
                .map(|p| p.divergence_kind == "fixed_in_new")
                .unwrap_or(false)
        }));
        let _ = fs::remove_dir_all(&dir);
    }
}
