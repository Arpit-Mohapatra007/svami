//! Stage 3 — Generate.
//!
//! Runs a coverage-guided fuzzing campaign against the Stage 2 harness
//! snapshot and records every execution that behaved unusually. The execution
//! engine is the custom Unicorn executor in the harness crate (snapshot
//! restore, copy-on-write memory restore, byte injection, run to the exit
//! condition or the instruction ceiling). Mutation, corpus, and scheduling are
//! LibAFL components — a havoc+dictionary scheduled mutator over a seeded
//! corpus, picked by a queue scheduler — driven from an explicit loop that
//! feeds each mutated input to the executor. Coverage novelty is measured
//! against a global AFL-style edge map; new coverage promotes an input into
//! the corpus. A short calibration run checks that the blocks Unicorn executes
//! agree with Stage 2's static recovery, and every flagged execution is re-run
//! once to confirm it reproduces.

mod diff;
mod grammar;
mod http_grammar;
mod invariant;
mod output;
mod scheduler;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use libafl::corpus::{Corpus, InMemoryCorpus, Testcase};
use libafl::inputs::{BytesInput, HasMutatorBytes};
use libafl::mutators::{havoc_mutations, tokens_mutations, HavocScheduledMutator, Mutator, Tokens};
use libafl::schedulers::{QueueScheduler, Scheduler};
use libafl::state::{HasCorpus, HasRand, StdState};
use libafl::HasMetadata;
use libafl_bolts::rands::StdRand;
use libafl_bolts::tuples::Merge;

use harness::{ExecResult, FuzzExecutor, Image, Snapshot, MAP_SIZE};

pub use diff::{run_diff_campaign, DiffGenerateConfig, DiffVersionConfig};
pub use output::{
    ActionStatJson, Calibration, FaultJson, FlaggedExecution, GenerateOutput, PairedExecJson,
    RunMetadata, SchedulerSummaryJson,
};
// Design note Sections 4+5: a learned scheduler whose reward includes a live
// structural-oracle term, not only Generate's own loop-local signals. Kept
// behind SchedulerMode::Learned so the default Fixed path (today's
// behaviour) is untouched. See scheduler.rs for the full rationale.
use invariant::LiveDispatchSet;
use scheduler::LearnedScheduler;
pub use scheduler::{GenAction, SchedulerMode, StructuralSignals, EXPLOIT_STACK_DEPTH};

/// Fixed RNG seed so the whole campaign is reproducible run to run.
pub(crate) const RNG_SEED: u64 = 0x5641_4d49_5345_4544;
/// Fixed number of fuzzing iterations; a fixed budget keeps total_executions
/// deterministic (unlike a wall-clock budget).
pub(crate) const DEFAULT_ITERATIONS: u64 = 3000;
/// Instruction ceiling per execution; doubles as the infinite-loop detector.
pub(crate) const FUZZ_CEILING: usize = 200_000;
/// A run's distinct-block count (coverage diversity, not raw touched-page
/// count -- measured and confirmed as the metric that actually separates
/// l2tpd's crash from its clean seeds; see the module-level note on
/// `structural_hit`) is an outlier when it exceeds the calibration-seed
/// median by this factor (same constant observe/lib.rs uses for its own,
/// separate, post-hoc block-diversity signal).
pub(crate) const BLOCK_DIVERSITY_FACTOR: f64 = 1.5;
/// Floor on the outlier threshold itself, so a near-zero calibration median
/// (a CCU whose clean seeds touch almost no blocks) does not make every
/// nonzero block count "infinitely" many factors above it.
pub(crate) const BLOCK_DIVERSITY_FLOOR: f64 = 4.0;

pub struct GenerateConfig {
    pub input_file_name: String,
    pub architecture: String,
    pub available_cores: u32,
    pub candidate_binary: String,
    /// Call Chain Unit address span, so coverage is scoped to it.
    pub cov_range: (u64, u64),
    pub ccu_function_count: u32,
    /// Seed corpus — Stage 2's four validation inputs.
    pub seeds: Vec<Vec<u8>>,
    /// Dictionary tokens — protocol-signature bytes Stage 1 found.
    pub dictionary: Vec<Vec<u8>>,
    pub iterations: u64,
    /// The recv site to resume at, so the recv delivers input to the code's
    /// own buffer. None resumes just past recv (the raw snapshot PC).
    pub resume_at_recv: Option<u64>,
    /// Directory the run writes coverage/ and corpus/ under.
    pub run_dir: PathBuf,
    /// Fixed (default; byte-identical to the pipeline before this change) or
    /// Learned (the Section 4+5 fused-reward bandit scheduler). See
    /// scheduler.rs.
    pub scheduler_mode: SchedulerMode,
    /// Section 6: true when Stage 1's protocol keywords for this candidate
    /// matched DHCP, so Learned mode adds the real grammar-aware generation
    /// action (grammar.rs) to its bandit. Has no effect under Fixed mode,
    /// and no effect on any candidate whose keywords didn't match.
    pub dhcp_grammar: bool,
    /// Section 6, generalized: true when Stage 1's protocol keywords
    /// matched an HTTP-syntax format (real HTTP, or SSDP/UPnP, which shares
    /// the same request-line grammar over UDP), so Learned mode adds
    /// HttpGrammarAware (http_grammar.rs) to its bandit. Independent of
    /// dhcp_grammar -- a candidate can match either, both, or neither.
    pub http_grammar: bool,
}

impl GenerateConfig {
    pub fn iterations_or_default(&self) -> u64 {
        if self.iterations == 0 {
            DEFAULT_ITERATIONS
        } else {
            self.iterations
        }
    }
}

pub(crate) type FuzzState =
    StdState<InMemoryCorpus<BytesInput>, BytesInput, StdRand, InMemoryCorpus<BytesInput>>;

/// Run the campaign and return the Stage 3 output plus a small metrics bundle.
pub fn run_campaign(
    image: &Image,
    snapshot: &Snapshot,
    config: &GenerateConfig,
) -> Result<CampaignResult, String> {
    let mut executor = FuzzExecutor::new(image, snapshot, config.cov_range, config.resume_at_recv)?;
    executor.set_ceiling(FUZZ_CEILING);

    // Stage 3 of the fused live-oracle port, corrected: Stage 2's static CCU
    // recovery (`h.ccu.functions`, a function's own entry address) is NOT a
    // usable checkpoint source here -- verified directly, not assumed: on
    // every one of this image's 8 candidates, the configured CCU checkpoint
    // addresses had ZERO overlap with any seed's real execution trace. Root
    // cause: the harness resumes execution AT the recv call site itself, mid-
    // function, not at any function's entry, so an entry-address checkpoint
    // can never be hit by construction; and ccu.rs's own static recovery
    // only follows direct calls, missing anything reached through a register
    // or jump table. So checkpoints are discovered empirically instead:
    // every block address common to ALL calibration seeds' real traces (via
    // run_observed(), which captures the real trace -- cheap here since it
    // only runs once per seed, not per campaign iteration, unlike the fast
    // run() path the live loop below actually uses).
    let mut common_blocks: Option<BTreeSet<u64>> = None;
    for seed in &config.seeds {
        let obs = executor.run_observed(seed);
        let trace: BTreeSet<u64> = obs.trace.into_iter().collect();
        common_blocks = Some(match common_blocks {
            None => trace,
            Some(acc) => acc.intersection(&trace).copied().collect(),
        });
    }
    let live_checkpoints: Vec<u64> = common_blocks.unwrap_or_default().into_iter().collect();
    executor.set_checkpoints(&live_checkpoints);
    // Part B §1/§3's dispatch-target-set invariant: one LiveDispatchSet per
    // register-indirect dispatch site the harness statically found, keyed by
    // site address -- unconditionally captured the same way checkpoint_regs
    // is (no `set_checkpoints`-style registration needed, since a dispatch
    // hook only ever fires at a site the harness itself already scanned).
    let mut live_dispatch_sets: BTreeMap<u64, LiveDispatchSet> = BTreeMap::new();

    // Calibration: run each seed once and total the distinct blocks observed
    // globally. Also records each seed's OWN per-run distinct-block count
    // (coverage diversity), so Learned mode has a clean-input baseline for
    // the quick-structural block-diversity-outlier check (the §4 term)
    // without needing Observe's own, separate baseline.
    let mut global = vec![0u8; MAP_SIZE];
    let mut baseline_all_timeout = !config.seeds.is_empty();
    let mut seed_block_counts: Vec<usize> = Vec::new();
    for seed in &config.seeds {
        let outcome = executor.run(seed);
        let cov = executor.coverage();
        if outcome.result != ExecResult::Timeout {
            baseline_all_timeout = false;
        }
        seed_block_counts.push(cov.iter().filter(|&&b| b != 0).count());
        fold_into(&mut global, cov);
        for &(site, target) in &outcome.dispatch_targets {
            live_dispatch_sets
                .entry(site)
                .or_default()
                .observe_seed(target);
        }
    }
    let block_diversity_threshold =
        (median(&seed_block_counts) * BLOCK_DIVERSITY_FACTOR).max(BLOCK_DIVERSITY_FLOOR);
    let distinct = global.iter().filter(|&&b| b != 0).count() as u32;
    let calibration = Calibration {
        ccu_function_count: config.ccu_function_count,
        distinct_blocks_observed: distinct,
        // Agreement: emulation actually entered the CCU (non-empty coverage);
        // an empty map would mean the hashing scope is wrong.
        agreement: distinct > 0,
    };

    // LibAFL state: seeded corpus, queue scheduler, havoc + dictionary mutator.
    let rand = StdRand::with_seed(RNG_SEED);
    let corpus = InMemoryCorpus::<BytesInput>::new();
    let solutions = InMemoryCorpus::<BytesInput>::new();
    let mut nop_a = ();
    let mut nop_b = ();
    let mut state: FuzzState = StdState::new(rand, corpus, solutions, &mut nop_a, &mut nop_b)
        .map_err(|e| format!("state: {e}"))?;

    let mut tokens = Tokens::new();
    for tok in &config.dictionary {
        if !tok.is_empty() {
            tokens.add_token(tok);
        }
    }
    state.add_metadata(tokens);

    for seed in &config.seeds {
        state
            .corpus_mut()
            .add(Testcase::new(BytesInput::new(seed.clone())))
            .map_err(|e| format!("seed add: {e}"))?;
    }

    // Dictionary-biased havoc: today's only mutator under Fixed mode, and
    // also GenAction::DictionaryBiased / the base of ExploitStacked under
    // Learned mode -- same instance, so Fixed-mode behaviour is untouched.
    let mut mutator = HavocScheduledMutator::new(havoc_mutations().merge(tokens_mutations()));
    // Built unconditionally (cheap) but only ever called under Learned mode,
    // as GenAction::BroadHavoc -- a separate instance so it carries no
    // dictionary bias.
    let mut broad_mutator = HavocScheduledMutator::new(havoc_mutations());
    let learned = config.scheduler_mode == SchedulerMode::Learned;
    let dhcp_grammar = learned && config.dhcp_grammar;
    let http_grammar = learned && config.http_grammar;
    let mut extra_actions = Vec::new();
    if dhcp_grammar {
        extra_actions.push(GenAction::GrammarAware);
    }
    if http_grammar {
        extra_actions.push(GenAction::HttpGrammarAware);
    }
    let mut bandit = LearnedScheduler::new_with_extra_actions(&extra_actions);
    // Longest of Stage 2's four validation seeds -- the injection buffer's
    // real capacity for this CCU (ARCHITECTURE.md's "buffer sized exactly
    // at whatever length the static analysis detected the recv call
    // expects"). GrammarAware/HttpGrammarAware generate/mutate within this
    // same budget.
    let grammar_max_len = config.seeds.iter().map(Vec::len).max().unwrap_or(0);
    let mut scheduler = QueueScheduler::new();

    let corpus_dir = config.run_dir.join("corpus");
    let cov_dir = config.run_dir.join("coverage");
    fs::create_dir_all(&corpus_dir).map_err(|e| format!("mkdir corpus: {e}"))?;
    fs::create_dir_all(&cov_dir).map_err(|e| format!("mkdir coverage: {e}"))?;

    let iterations = config.iterations_or_default();
    let mut flagged: Vec<FlaggedExecution> = Vec::new();
    let mut total_executions = 0u64;
    let mut confirmed_true = 0u64;
    let mut flagged_total = 0u64;
    let mut time_to_first_confirmed_secs: Option<f64> = None;
    let wall_start = Instant::now();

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
        // Fixed mode: identical to the pipeline's behaviour before this
        // change -- one dictionary-biased havoc call, chosen by nothing.
        // Learned mode: the bandit picks one of three actions this
        // iteration (scheduler.rs has the full rationale for each).
        let action_taken: Option<GenAction> = if learned {
            let action = bandit.choose();
            match action {
                GenAction::BroadHavoc => {
                    let _ = broad_mutator
                        .mutate(&mut state, &mut input)
                        .map_err(|e| format!("mutate: {e}"))?;
                }
                GenAction::DictionaryBiased => {
                    let _ = mutator
                        .mutate(&mut state, &mut input)
                        .map_err(|e| format!("mutate: {e}"))?;
                }
                GenAction::ExploitStacked => {
                    // Several stacked passes on the same base input -- a
                    // coarse, honestly-available stand-in for "targeted
                    // mutation on a promising seed" (see scheduler.rs for
                    // what this does not yet do).
                    for _ in 0..EXPLOIT_STACK_DEPTH {
                        let _ = mutator
                            .mutate(&mut state, &mut input)
                            .map_err(|e| format!("mutate: {e}"))?;
                    }
                }
                GenAction::GrammarAware => {
                    // A whole-input structural rewrite (grammar.rs), not a
                    // byte-level edit -- bypasses LibAFL's Mutator trait
                    // entirely and assigns the result straight into input.
                    let bytes =
                        grammar::mutate(state.rand_mut(), input.mutator_bytes(), grammar_max_len);
                    input = BytesInput::new(bytes);
                }
                GenAction::HttpGrammarAware => {
                    // Same idea as GrammarAware, the HTTP/SSDP request-line
                    // grammar instead of DHCP TLVs (http_grammar.rs).
                    let bytes = http_grammar::mutate(
                        state.rand_mut(),
                        input.mutator_bytes(),
                        grammar_max_len,
                    );
                    input = BytesInput::new(bytes);
                }
            }
            Some(action)
        } else {
            let _ = mutator
                .mutate(&mut state, &mut input)
                .map_err(|e| format!("mutate: {e}"))?;
            None
        };

        let bytes = input.mutator_bytes().to_vec();
        let outcome = executor.run(&bytes);
        total_executions += 1;

        // Step 2 (cmplog-style input-to-state dictionary): fuzz_import
        // captures every strcmp/memcmp-family operand it sees into the
        // executor's own accumulated token set, in both Fixed and Learned
        // mode, independent of which action ran this iteration. Feed any
        // new ones straight into LibAFL's own Tokens metadata --
        // TokenInsert/TokenReplace (already part of tokens_mutations() in
        // the mutator built above) read state's Tokens metadata fresh on
        // every call, so growing it mid-campaign needs no restart.
        if let Ok(tokens) = state.metadata_mut::<Tokens>() {
            for token in executor.cmp_tokens() {
                tokens.add_token(&token);
            }
        }

        let run_cov = executor.coverage().to_vec();

        // §4's live structural-oracle term (Learned mode only): the curated
        // cheap oracle set from `ExecOutcome` (canary corruption, UAF,
        // double-free -- all now checked unconditionally by the harness, no
        // separate quick/full mode; see fuzzexec.rs), or this run's own
        // block-diversity far outside what the clean calibration seeds
        // touched -- measured and confirmed (not assumed) to be the metric
        // that actually separates a real crash from clean input on this
        // image's one real finding; a raw touched-page count was tried first
        // and found to be a no-op everywhere (see metrics.txt's "Phase 1 ...
        // re-attempted" entries for both).
        let run_block_count = run_cov.iter().filter(|&&b| b != 0).count();
        // Computed every iteration (cheap), but only ever counts toward the
        // bandit's reward when the run was ALSO confirmed-unusual (gated
        // below) -- a corroborating signal on an already-flagged result,
        // not an independent bonus on every iteration. The first version of
        // this term rewarded it standalone and that was the problem: it
        // fired on 679/3000 iterations while only 74 were real crashes, so
        // it mostly rewarded ordinary, uninteresting executions and starved
        // the one mutator strategy that actually found things (see
        // metrics.txt's second "Phase 1" entry for the measured fallout).
        // Part B §1/§3: live-widening check over the dispatch-target sets.
        // Always computed, both modes -- cheap state that should stay
        // accurate regardless of whether Learned mode reads it into a
        // reward (the same reasoning cmp_tokens already follows).
        let mut dispatch_anomaly = false;
        for &(site, target) in &outcome.dispatch_targets {
            dispatch_anomaly |= live_dispatch_sets
                .entry(site)
                .or_default()
                .check_and_absorb(target);
        }

        let oracle_signals = StructuralSignals {
            canary: learned && outcome.canary_corrupted,
            uaf: learned && outcome.uaf_detected,
            double_free: learned && outcome.double_free_detected,
            format_string: learned && outcome.format_string_detected,
            block_diversity: learned && (run_block_count as f64 > block_diversity_threshold),
            oob_read: learned && outcome.oob_read_detected,
            sink: learned && outcome.sink_detected,
            // Part B §1/§3's dispatch-target-set invariant: "tracked, not
            // rewarded until it earns it" -- see trust_weight in
            // scheduler.rs for how it ramps in with corroboration.
            dispatch_anomaly: learned && dispatch_anomaly,
        };

        let new_edges = count_new_edges(&global, &run_cov);
        if new_edges > 0 {
            fold_into(&mut global, &run_cov);
            state
                .corpus_mut()
                .add(Testcase::new(input.clone()))
                .map_err(|e| format!("corpus add: {e}"))?;
        }

        // A crash is always unusual. A timeout is unusual only when the
        // baseline seeds did not themselves loop — otherwise looping is the
        // Call Chain Unit's normal behaviour, not a deviation. A Normal
        // result is unusual too when ANY structural oracle fired on it,
        // Tier 1 (canary/UAF/double-free/format-string/OOB-read/sink) or
        // Tier 2 (dispatch_anomaly): without this, a hit that happens not to
        // also crash or time out would be computed for the bandit's reward
        // above and then silently dropped, never reaching Observe or Triage
        // at all. Tier 2 alone is weaker evidence than a Tier-1 hit (that is
        // exactly why its reward ramps in via `trust_weight` instead of
        // counting flatly), but weak evidence belongs in front of Observe's
        // own fusion for a real confidence call, not silently discarded
        // before Observe ever sees it.
        let structural_hit_this_run = outcome.canary_corrupted
            || outcome.uaf_detected
            || outcome.double_free_detected
            || outcome.format_string_detected
            || outcome.oob_read_detected
            || outcome.sink_detected
            || dispatch_anomaly;
        let unusual = match outcome.result {
            ExecResult::Crash => true,
            ExecResult::Timeout => !baseline_all_timeout,
            ExecResult::Normal => structural_hit_this_run,
        };
        // Tracks, for the bandit's reward, whether this iteration's result
        // was both unusual and survived the confirmatory re-run below.
        let mut confirmed_unusual = false;
        if unusual {
            // Confirmatory re-run: deterministic restore means a real result
            // reproduces; a non-reproducing one is a false positive. For a
            // Normal-result structural hit there is no crash/timeout to
            // compare, so the specific oracle flags themselves must also
            // reproduce, not just the overall result -- including, for the
            // Tier-2 dispatch_anomaly signal, the raw dispatch-target data it
            // was computed from (not re-running `check_and_absorb` a second
            // time, which would always say "not a violation" on the rerun
            // since the first call already widened the learned set to
            // include it).
            let rerun = executor.run(&bytes);
            let confirmed = match outcome.result {
                ExecResult::Normal => {
                    rerun.result == ExecResult::Normal
                        && rerun.canary_corrupted == outcome.canary_corrupted
                        && rerun.uaf_detected == outcome.uaf_detected
                        && rerun.double_free_detected == outcome.double_free_detected
                        && rerun.format_string_detected == outcome.format_string_detected
                        && rerun.oob_read_detected == outcome.oob_read_detected
                        && rerun.sink_detected == outcome.sink_detected
                        && rerun.dispatch_targets == outcome.dispatch_targets
                }
                _ => rerun.result == outcome.result,
            };
            confirmed_unusual = confirmed;
            flagged_total += 1;
            if confirmed {
                confirmed_true += 1;
                if time_to_first_confirmed_secs.is_none() {
                    time_to_first_confirmed_secs = Some(wall_start.elapsed().as_secs_f64());
                }
            }
            let input_id = format!("exec_{:06}", flagged.len());
            let bytes_ref = format!("corpus/{input_id}.bin");
            let _ = fs::write(corpus_dir.join(format!("{input_id}.bin")), &bytes);
            let fault_info = outcome.fault.map(|f| FaultJson {
                pc: output::hex(f.pc),
                fault_type: f.kind.as_str().to_string(),
                memory_access_addr: output::hex(f.addr),
            });
            flagged.push(FlaggedExecution {
                input_id,
                mutated_bytes_ref: bytes_ref,
                execution_result: result_str(outcome.result).to_string(),
                confirmed_on_rerun: confirmed,
                execution_time_us: outcome.exec_time_us as u64,
                fault_info,
                new_coverage_edges: new_edges,
                paired_diff: None,
            });
        }

        // Learned mode only: tell the bandit how the action it chose this
        // iteration actually did. The structural term only ever contributes
        // when the run was ALSO confirmed-unusual -- a structural oracle
        // corroborating an already-flagged result, not a standalone signal
        // an ordinary, non-crashing execution can trigger on its own.
        if let Some(action) = action_taken {
            let signals = if confirmed_unusual {
                oracle_signals
            } else {
                StructuralSignals::default()
            };
            bandit.update(action, new_edges, confirmed_unusual, signals);
        }
    }

    let elapsed = wall_start.elapsed().as_secs_f64();
    let execs_per_sec = if elapsed > 0.0 {
        (total_executions as f64 / elapsed) as u64
    } else {
        0
    };

    // Persist the accumulated coverage bitmap.
    let bitmap_name = format!(
        "coverage/{}_ccu1.bitmap",
        Path::new(&config.candidate_binary)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("candidate")
    );
    let _ = fs::write(config.run_dir.join(&bitmap_name), &global);

    // Only populated under Learned mode, so a Fixed run's JSON gains no new
    // field (output.rs skips serializing it when None).
    let scheduler_summary = if learned {
        Some(SchedulerSummaryJson {
            mode: "learned".to_string(),
            actions: bandit
                .stats()
                .into_iter()
                .map(|(action, stats)| ActionStatJson {
                    action: action.as_str().to_string(),
                    pulls: stats.pulls,
                    mean_reward: stats.mean_reward,
                })
                .collect(),
            structural_hits: bandit.structural_hits(),
            canary_hits: bandit.canary_hits(),
            uaf_hits: bandit.uaf_hits(),
            double_free_hits: bandit.double_free_hits(),
            format_string_hits: bandit.format_string_hits(),
            block_diversity_hits: bandit.block_diversity_hits(),
            oob_read_hits: bandit.oob_read_hits(),
            sink_hits: bandit.sink_hits(),
            dispatch_anomaly_hits: bandit.dispatch_anomaly_hits(),
            dispatch_anomaly_corroborations: bandit.dispatch_anomaly_corroborations(),
        })
    } else {
        None
    };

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
        scheduler_summary,
        paired_binary: None,
        diff_divergences: None,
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
        distinct_blocks: distinct,
        live_checkpoints,
        wall_clock_secs: elapsed,
        time_to_first_confirmed_secs,
    })
}

pub struct CampaignResult {
    pub output: GenerateOutput,
    pub total_executions: u64,
    pub execs_per_sec: u64,
    pub flagged_total: u64,
    pub confirmed_true: u64,
    pub false_positive_rate: f64,
    pub distinct_blocks: u32,
    /// The checkpoint addresses this campaign actually discovered reachable
    /// (empirically, by intersecting calibration seeds' real execution
    /// traces) -- not the statically-recovered Call Chain Unit addresses.
    /// Observe should use these too, not its own static list, since this is
    /// the fix for the checkpoint-unreachability bug this stage's own
    /// measurement found.
    pub live_checkpoints: Vec<u64>,
    /// Real wall-clock seconds the fuzzing loop itself ran for (excludes
    /// calibration), for coverage-per-CPU-hour -- one CPU, so wall-clock and
    /// CPU time are the same number here.
    pub wall_clock_secs: f64,
    /// Wall-clock seconds from the start of the fuzzing loop to the first
    /// execution that was both unusual and confirmed on re-run. None when no
    /// confirmed result occurred during the campaign.
    pub time_to_first_confirmed_secs: Option<f64>,
}

/// Empirically discover live checkpoints: every block address common to all
/// calibration seeds' real traces. Shared by `run_campaign` and
/// `run_diff_campaign`.
pub(crate) fn discover_live_checkpoints(
    executor: &mut FuzzExecutor,
    seeds: &[Vec<u8>],
) -> Vec<u64> {
    let mut common_blocks: Option<BTreeSet<u64>> = None;
    for seed in seeds {
        let obs = executor.run_observed(seed);
        let trace: BTreeSet<u64> = obs.trace.into_iter().collect();
        common_blocks = Some(match common_blocks {
            None => trace,
            Some(acc) => acc.intersection(&trace).copied().collect(),
        });
    }
    common_blocks.unwrap_or_default().into_iter().collect()
}

/// Build the seeded LibAFL state (corpus + dictionary) shared by both the
/// single-version and PatchDiff campaigns.
pub(crate) fn build_fuzz_state(
    seeds: &[Vec<u8>],
    dictionary: &[Vec<u8>],
) -> Result<FuzzState, String> {
    let rand = StdRand::with_seed(RNG_SEED);
    let corpus = InMemoryCorpus::<BytesInput>::new();
    let solutions = InMemoryCorpus::<BytesInput>::new();
    let mut nop_a = ();
    let mut nop_b = ();
    let mut state: FuzzState = StdState::new(rand, corpus, solutions, &mut nop_a, &mut nop_b)
        .map_err(|e| format!("state: {e}"))?;

    let mut tokens = Tokens::new();
    for tok in dictionary {
        if !tok.is_empty() {
            tokens.add_token(tok);
        }
    }
    state.add_metadata(tokens);

    for seed in seeds {
        state
            .corpus_mut()
            .add(Testcase::new(BytesInput::new(seed.clone())))
            .map_err(|e| format!("seed add: {e}"))?;
    }
    Ok(state)
}

/// Build the bandit scheduler with the grammar-aware actions this
/// candidate's protocol keywords warrant, if running under Learned mode.
pub(crate) fn build_bandit(
    learned: bool,
    dhcp_grammar: bool,
    http_grammar: bool,
) -> LearnedScheduler {
    let mut extra_actions = Vec::new();
    if learned && dhcp_grammar {
        extra_actions.push(GenAction::GrammarAware);
    }
    if learned && http_grammar {
        extra_actions.push(GenAction::HttpGrammarAware);
    }
    LearnedScheduler::new_with_extra_actions(&extra_actions)
}

/// Mutate `input` in place by whichever action the scheduler chose (Learned
/// mode) or the fixed dictionary-biased havoc mutator (Fixed mode).
pub(crate) fn mutate_candidate<M1, M2>(
    state: &mut FuzzState,
    learned: bool,
    bandit: &mut LearnedScheduler,
    broad_mutator: &mut M1,
    mutator: &mut M2,
    grammar_max_len: usize,
    input: &mut BytesInput,
) -> Result<Option<GenAction>, String>
where
    M1: Mutator<BytesInput, FuzzState>,
    M2: Mutator<BytesInput, FuzzState>,
{
    if !learned {
        let _ = mutator
            .mutate(state, input)
            .map_err(|e| format!("mutate: {e}"))?;
        return Ok(None);
    }
    let action = bandit.choose();
    match action {
        GenAction::BroadHavoc => {
            let _ = broad_mutator
                .mutate(state, input)
                .map_err(|e| format!("mutate: {e}"))?;
        }
        GenAction::DictionaryBiased => {
            let _ = mutator
                .mutate(state, input)
                .map_err(|e| format!("mutate: {e}"))?;
        }
        GenAction::ExploitStacked => {
            for _ in 0..EXPLOIT_STACK_DEPTH {
                let _ = mutator
                    .mutate(state, input)
                    .map_err(|e| format!("mutate: {e}"))?;
            }
        }
        GenAction::GrammarAware => {
            let bytes = grammar::mutate(state.rand_mut(), input.mutator_bytes(), grammar_max_len);
            *input = BytesInput::new(bytes);
        }
        GenAction::HttpGrammarAware => {
            let bytes =
                http_grammar::mutate(state.rand_mut(), input.mutator_bytes(), grammar_max_len);
            *input = BytesInput::new(bytes);
        }
    }
    Ok(Some(action))
}

/// Assemble the Learned-mode-only scheduler summary (None under Fixed mode).
pub(crate) fn build_scheduler_summary(
    learned: bool,
    bandit: &LearnedScheduler,
) -> Option<SchedulerSummaryJson> {
    if !learned {
        return None;
    }
    Some(SchedulerSummaryJson {
        mode: "learned".to_string(),
        actions: bandit
            .stats()
            .into_iter()
            .map(|(action, stats)| ActionStatJson {
                action: action.as_str().to_string(),
                pulls: stats.pulls,
                mean_reward: stats.mean_reward,
            })
            .collect(),
        structural_hits: bandit.structural_hits(),
        canary_hits: bandit.canary_hits(),
        uaf_hits: bandit.uaf_hits(),
        double_free_hits: bandit.double_free_hits(),
        format_string_hits: bandit.format_string_hits(),
        block_diversity_hits: bandit.block_diversity_hits(),
        oob_read_hits: bandit.oob_read_hits(),
        sink_hits: bandit.sink_hits(),
        dispatch_anomaly_hits: bandit.dispatch_anomaly_hits(),
        dispatch_anomaly_corroborations: bandit.dispatch_anomaly_corroborations(),
    })
}

pub(crate) fn fold_into(global: &mut [u8], run: &[u8]) {
    for (g, &r) in global.iter_mut().zip(run.iter()) {
        if r != 0 {
            *g = 1;
        }
    }
}

pub(crate) fn count_new_edges(global: &[u8], run: &[u8]) -> u32 {
    let mut n = 0u32;
    for (g, &r) in global.iter().zip(run.iter()) {
        if r != 0 && *g == 0 {
            n += 1;
        }
    }
    n
}

/// The median of a set of touched-page counts, used as the clean-seed
/// footprint baseline for the quick-structural outlier check. Returns 0.0
/// for an empty slice (no seeds -- the FOOTPRINT_FLOOR then dominates).
pub(crate) fn median(values: &[usize]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let mid = sorted.len() / 2;
    if sorted.len().is_multiple_of(2) {
        (sorted[mid - 1] + sorted[mid]) as f64 / 2.0
    } else {
        sorted[mid] as f64
    }
}

pub(crate) fn result_str(result: ExecResult) -> &'static str {
    match result {
        ExecResult::Crash => "faulted",
        ExecResult::Timeout => "timeout",
        ExecResult::Normal => "normal",
    }
}

/// Peak resident memory in megabytes, read from /proc on Linux.
pub(crate) fn peak_memory_mb() -> u64 {
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmHWM:") {
                let kb: u64 = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                return kb / 1024;
            }
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_edges_counts_only_unseen() {
        let global = vec![0u8, 1, 0, 1];
        let run = vec![1u8, 1, 0, 0];
        // index 0 is new (global 0, run !=0); index 1 already seen; others off.
        assert_eq!(count_new_edges(&global, &run), 1);
    }

    #[test]
    fn fold_marks_every_touched_index() {
        let mut global = vec![0u8; 4];
        fold_into(&mut global, &[0, 2, 0, 9]);
        assert_eq!(global, vec![0, 1, 0, 1]);
    }

    #[test]
    fn result_str_matches_schema_vocabulary() {
        assert_eq!(result_str(ExecResult::Crash), "faulted");
        assert_eq!(result_str(ExecResult::Timeout), "timeout");
        assert_eq!(result_str(ExecResult::Normal), "normal");
    }

    #[test]
    fn median_handles_odd_even_and_empty() {
        assert_eq!(median(&[]), 0.0);
        assert_eq!(median(&[5]), 5.0);
        assert_eq!(median(&[1, 3, 2]), 2.0);
        assert_eq!(median(&[1, 2, 3, 4]), 2.5);
    }
}
