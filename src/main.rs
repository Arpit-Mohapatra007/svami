//! SVAMI pipeline driver. Chains the stage crates in order.
//!
//! Usage: svami <firmware-image>
//!
//! Stage 1 catalogs the image's candidate binaries. The driver then walks the
//! candidates in priority order (HIGH tier first, then MID, then LOW — exactly
//! as Stage 1 sorted them), standing up a harness for each and fuzzing the ones
//! whose entry state DDESS can synthesise genuinely (recv reached). Candidates
//! whose harness cannot be built, or where DDESS falls back, are skipped. Every
//! confirmed cluster from every fuzzed candidate is consolidated into the single
//! per-image report under ../output (the only persistent artifact). Intermediate
//! data goes under ./run, gitignored and cleaned between runs.
//!
//! SVAMI_TARGET=<path suffix> restricts the run to one catalogued binary.
//! SVAMI_MAX_TARGETS=<n> caps how many candidates are fuzzed (default 8).
//! SVAMI_GEN_SCHEDULER=learned opts Stage 3 into the design note's §4+§5
//! fused-reward learned scheduler (crates/generate/src/scheduler.rs);
//! unset or anything else keeps today's Fixed-mode behaviour.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

const DEFAULT_MAX_TARGETS: usize = 8;

/// What one fuzzed candidate contributes to the consolidated report.
struct CandidateOutcome {
    binary: String,
    clusters: Vec<report::ReportCluster>,
    run_metric: String,
    metric_inputs: report::CandidateMetricInputs,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // `svami <old-firmware> --diff <new-firmware>`: PatchDiff mode, fuzzing
    // only the binaries that changed between the two firmware images. Any
    // other shape (including the plain single-image form) runs unchanged.
    if let [old, flag, new] = args.as_slice() {
        if flag == "--diff" {
            return run_diff(Path::new(old), Path::new(new));
        }
    }
    run_single(&args)
}

/// Runs the single-image pipeline, then unconditionally removes `./run` on
/// every exit path -- success, failure, or an early return -- so the binary
/// is self-cleaning regardless of whether a wrapper script also does it.
fn run_single(args: &[String]) -> ExitCode {
    let code = run_single_inner(args);
    let _ = std::fs::remove_dir_all(Path::new("run"));
    code
}

fn run_single_inner(args: &[String]) -> ExitCode {
    let Some(image_arg) = args.first() else {
        eprintln!(
            "usage: svami <firmware-image>\n       svami <old-firmware> --diff <new-firmware>"
        );
        return ExitCode::FAILURE;
    };
    let image_path = PathBuf::from(image_arg);
    if !image_path.is_file() {
        eprintln!("input firmware not found: {}", image_path.display());
        return ExitCode::FAILURE;
    }

    let run_dir = Path::new("run");
    let config = ingest::Config {
        image_path: image_path.clone(),
        workdir: run_dir.to_path_buf(),
    };

    let catalog = match ingest::run(&config) {
        Ok(catalog) => catalog,
        Err(err) => {
            eprintln!("stage 1 (ingest) failed: {err}");
            return ExitCode::FAILURE;
        }
    };

    match catalog.to_json() {
        Ok(json) => {
            let out_path = run_dir.join("01_ingest.json");
            if let Err(err) = std::fs::write(&out_path, &json) {
                eprintln!("writing {} failed: {err}", out_path.display());
                return ExitCode::FAILURE;
            }
        }
        Err(err) => {
            eprintln!("serialising catalog failed: {err}");
            return ExitCode::FAILURE;
        }
    }

    let count = |t: ingest::Tier| catalog.candidates.iter().filter(|c| c.tier == t).count();
    println!("stage 1 complete: run/01_ingest.json");
    println!(
        "  candidates: {} (high {}, mid {}, low {}), dropped {}",
        catalog.candidates.len(),
        count(ingest::Tier::High),
        count(ingest::Tier::Mid),
        count(ingest::Tier::Low),
        catalog.dropped.len()
    );

    let architecture = match catalog.reserved.architecture {
        ingest::Architecture::Arm => "ARM",
        ingest::Architecture::X86 => "x86",
        ingest::Architecture::Unknown => "unknown",
    };

    // SVAMI_TARGET restricts the sweep to one binary; otherwise every candidate
    // is eligible in priority order. SVAMI_MAX_TARGETS caps how many are fuzzed.
    let only = std::env::var("SVAMI_TARGET").ok();
    let max_targets = std::env::var("SVAMI_MAX_TARGETS")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(DEFAULT_MAX_TARGETS);
    let scheduler_mode =
        generate::SchedulerMode::from_env_str(std::env::var("SVAMI_GEN_SCHEDULER").ok().as_deref());

    let mut all_clusters: Vec<report::ReportCluster> = Vec::new();
    let mut fuzzed_binaries: Vec<String> = Vec::new();
    let mut run_metrics: Vec<String> = Vec::new();
    let mut metric_inputs: Vec<report::CandidateMetricInputs> = Vec::new();

    for cand in &catalog.candidates {
        if let Some(name) = &only {
            if cand.path != *name && !cand.path.ends_with(name.as_str()) {
                continue;
            }
        }
        if fuzzed_binaries.len() >= max_targets {
            println!("  reached SVAMI_MAX_TARGETS ({max_targets}); stopping candidate sweep");
            break;
        }

        println!("\n=== candidate {} ({:?}) ===", cand.path, cand.tier);
        let cand_run_dir = run_dir.join(sanitize(&cand.path));
        if let Some(outcome) =
            run_candidate(cand, &catalog, architecture, &cand_run_dir, scheduler_mode)
        {
            all_clusters.extend(outcome.clusters);
            fuzzed_binaries.push(outcome.binary);
            run_metrics.push(outcome.run_metric);
            metric_inputs.push(outcome.metric_inputs);
        }
    }

    render_report(
        &catalog,
        architecture,
        &fuzzed_binaries,
        &all_clusters,
        &run_metrics,
        &metric_inputs,
        run_dir,
    );
    ExitCode::SUCCESS
}

/// PatchDiff entry point: ingest both firmware images, pair their candidate
/// binaries, and fuzz only the ones PatchDiff found modified -- an
/// `Identical`/`AddedOnly`/`RemovedOnly` pair has nothing to differentially
/// fuzz and is skipped.
///
/// Like `run_single`, unconditionally removes `./run` on every exit path, so
/// the binary cleans up after itself the same way in both modes rather than
/// relying only on a wrapper script.
fn run_diff(old_path: &Path, new_path: &Path) -> ExitCode {
    let code = run_diff_inner(old_path, new_path);
    let _ = std::fs::remove_dir_all(Path::new("run"));
    code
}

fn run_diff_inner(old_path: &Path, new_path: &Path) -> ExitCode {
    if !old_path.is_file() || !new_path.is_file() {
        eprintln!("PatchDiff: both firmware images must exist");
        return ExitCode::FAILURE;
    }
    let run_dir = Path::new("run");
    let old_catalog = match ingest::run(&ingest::Config {
        image_path: old_path.to_path_buf(),
        workdir: run_dir.join("old"),
    }) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("stage 1 (ingest old) failed: {err}");
            return ExitCode::FAILURE;
        }
    };
    let new_catalog = match ingest::run(&ingest::Config {
        image_path: new_path.to_path_buf(),
        workdir: run_dir.join("new"),
    }) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("stage 1 (ingest new) failed: {err}");
            return ExitCode::FAILURE;
        }
    };

    let pairs = ingest::pair_catalogs(&old_catalog, &new_catalog);
    if let Ok(json) = ingest::pairs_to_json(&pairs) {
        let _ = std::fs::write(run_dir.join("01_ingest_pairs.json"), json);
    }
    let modified: Vec<&ingest::BinaryPair> = pairs
        .iter()
        .filter(|p| p.status == ingest::PairStatus::Modified)
        .collect();
    println!(
        "stage 1 complete: {} pair(s), {} modified",
        pairs.len(),
        modified.len()
    );

    let architecture = match old_catalog.reserved.architecture {
        ingest::Architecture::Arm => "ARM",
        ingest::Architecture::X86 => "x86",
        ingest::Architecture::Unknown => "unknown",
    };
    let max_targets = std::env::var("SVAMI_MAX_TARGETS")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(DEFAULT_MAX_TARGETS);
    let scheduler_mode =
        generate::SchedulerMode::from_env_str(std::env::var("SVAMI_GEN_SCHEDULER").ok().as_deref());

    let mut all_clusters: Vec<report::ReportCluster> = Vec::new();
    let mut fuzzed_binaries: Vec<String> = Vec::new();
    let mut run_metrics: Vec<String> = Vec::new();
    let mut metric_inputs: Vec<report::CandidateMetricInputs> = Vec::new();

    for pair in modified.iter().take(max_targets) {
        let (Some(old_cand), Some(new_cand)) = (&pair.old, &pair.new) else {
            continue;
        };
        println!("\n=== PatchDiff candidate {} ===", pair.path);
        let cdir = run_dir.join(sanitize(&pair.path));
        if let Some(outcome) = run_diff_candidate(
            old_cand,
            new_cand,
            &old_catalog,
            &new_catalog,
            architecture,
            &cdir,
            scheduler_mode,
        ) {
            all_clusters.extend(outcome.clusters);
            fuzzed_binaries.push(outcome.binary);
            run_metrics.push(outcome.run_metric);
            metric_inputs.push(outcome.metric_inputs);
        }
    }

    render_diff_report(
        &old_catalog,
        &new_catalog,
        architecture,
        &fuzzed_binaries,
        &all_clusters,
        &run_metrics,
        &metric_inputs,
        run_dir,
    );
    ExitCode::SUCCESS
}

/// Run the PatchDiff Stages 2-5 for one paired candidate (both versions must
/// have resolved to a real, on-disk file -- `Identical`/`AddedOnly`/
/// `RemovedOnly` pairs never reach here). Mirrors `run_candidate`'s
/// single-version pipeline, built instead around `construct_paired_harness`
/// and the `run_diff_*` dual-snapshot stages.
#[allow(clippy::too_many_arguments)]
fn run_diff_candidate(
    old_cand: &ingest::Candidate,
    new_cand: &ingest::Candidate,
    old_catalog: &ingest::Catalog,
    new_catalog: &ingest::Catalog,
    architecture: &str,
    cdir: &Path,
    scheduler_mode: generate::SchedulerMode,
) -> Option<CandidateOutcome> {
    let _ = std::fs::create_dir_all(cdir);

    let old_image = harness::Image::load(&old_cand.source_path).ok()?;
    let new_image = harness::Image::load(&new_cand.source_path).ok()?;
    let old_boundaries = harness::recover_from_image(&old_image).ok()?;
    let new_boundaries = harness::recover_from_image(&new_image).ok()?;
    let old_model = harness::build_function_model(&old_image, &old_boundaries);
    let new_model = harness::build_function_model(&new_image, &new_boundaries);
    let old_magic = old_cand
        .signals
        .protocol_keywords_matched
        .first()
        .map(|s| s.as_bytes().to_vec());
    let new_magic = new_cand
        .signals
        .protocol_keywords_matched
        .first()
        .map(|s| s.as_bytes().to_vec());

    let paired = harness::construct_paired_harness(
        &old_image,
        &old_model,
        &old_boundaries,
        &new_image,
        &new_model,
        &new_boundaries,
        old_magic.as_deref(),
        new_magic.as_deref(),
    )?;
    if paired.old.ddess.fell_back || paired.new.ddess.fell_back {
        println!("  skip: DDESS fell back on at least one paired version");
        return None;
    }
    println!(
        "  paired harness @ old {:#010x} / new {:#010x}: {} changed function(s) in CCU",
        paired.old.ccu.isf,
        paired.new.ccu.isf,
        paired.changed_in_ccu.len(),
    );

    let out = harness::HarnessOutput::build_with_pairing(
        old_catalog.reserved.input_file_name.clone(),
        architecture.to_string(),
        old_catalog.reserved.available_cores,
        old_cand.path.clone(),
        format!("snapshots/{}_old_ccu1.bin", sanitize(&old_cand.path)),
        &paired.old,
        harness::PatchdiffPairing {
            paired_version_binary: Some(new_cand.path.clone()),
            matched_ccu_ref: Some(format!(
                "snapshots/{}_new_ccu1.bin",
                sanitize(&new_cand.path)
            )),
            matched_functions: Some(paired.diff.matched.len()),
            changed_functions: Some(paired.diff.modified_count),
        },
    );
    if let Ok(json) = out.to_json() {
        let _ = std::fs::write(cdir.join("02_harness.json"), &json);
    }
    let old_snap = &paired.old.snapshot.snapshot;
    let new_snap = &paired.new.snapshot.snapshot;
    let _ = std::fs::create_dir_all(cdir.join("snapshots"));
    let _ = std::fs::write(
        cdir.join(format!(
            "snapshots/{}_old_ccu1.bin",
            sanitize(&old_cand.path)
        )),
        old_snap.serialize(),
    );
    let _ = std::fs::write(
        cdir.join(format!(
            "snapshots/{}_new_ccu1.bin",
            sanitize(&new_cand.path)
        )),
        new_snap.serialize(),
    );

    let old_cov_range = ccu_address_span(&old_model, &paired.old.ccu);
    let new_cov_range = ccu_address_span(&new_model, &paired.new.ccu);
    let (old_canon, old_changed) = paired.canonicalizer.executor_spans(true);
    let (new_canon, new_changed) = paired.canonicalizer.executor_spans(false);

    let seeds: Vec<Vec<u8>> = harness::synthetic_inputs(paired.old.length, old_magic.as_deref())
        .into_iter()
        .map(|c| c.bytes)
        .collect();
    let dictionary: Vec<Vec<u8>> = old_cand
        .signals
        .protocol_keywords_matched
        .iter()
        .map(|s| s.as_bytes().to_vec())
        .collect();
    let dhcp_grammar = old_cand
        .signals
        .protocol_keywords_matched
        .iter()
        .any(|s| s.eq_ignore_ascii_case("DHCP") || s.eq_ignore_ascii_case("udhcp"));
    let http_grammar = old_cand.signals.protocol_keywords_matched.iter().any(|s| {
        s.eq_ignore_ascii_case("HTTP/1.")
            || s.eq_ignore_ascii_case("GET ")
            || s.eq_ignore_ascii_case("POST ")
            || s.eq_ignore_ascii_case("SOAP")
            || s.eq_ignore_ascii_case("UPnP")
            || s.eq_ignore_ascii_case("ssdp")
            || s.eq_ignore_ascii_case("M-SEARCH")
    });

    let gen_config = generate::DiffGenerateConfig {
        input_file_name: old_catalog.reserved.input_file_name.clone(),
        architecture: architecture.to_string(),
        available_cores: old_catalog.reserved.available_cores as u32,
        candidate_binary: old_cand.path.clone(),
        paired_binary: new_cand.path.clone(),
        old: generate::DiffVersionConfig {
            cov_range: old_cov_range,
            resume_at_recv: Some(paired.old.injection.recv_site),
            canon_spans: old_canon,
            changed_spans: old_changed,
            leak_spans: paired.leak_spans_old.clone(),
        },
        new: generate::DiffVersionConfig {
            cov_range: new_cov_range,
            resume_at_recv: Some(paired.new.injection.recv_site),
            canon_spans: new_canon,
            changed_spans: new_changed,
            leak_spans: paired.leak_spans_new.clone(),
        },
        ccu_function_count: paired.old.ccu.functions.len() as u32,
        seeds: seeds.clone(),
        pre_campaign_seeds: paired.pre_campaign_seeds.clone(),
        dictionary,
        iterations: 0,
        run_dir: cdir.to_path_buf(),
        scheduler_mode,
        dhcp_grammar,
        http_grammar,
    };
    let result = match generate::run_diff_campaign(
        &old_image,
        old_snap,
        &new_image,
        new_snap,
        &gen_config,
    ) {
        Ok(result) => result,
        Err(err) => {
            println!("  skip: stage 3 (diff generate) failed: {err}");
            return None;
        }
    };
    if let Ok(json) = result.output.to_json() {
        let _ = std::fs::write(cdir.join("03_generate.json"), &json);
    }
    println!(
        "  stage 3: {} execs, {} execs/s, {} flagged, {} diff divergences, coverage {} edges",
        result.total_executions,
        result.execs_per_sec,
        result.flagged_total,
        result.output.diff_divergences.unwrap_or(0),
        result.distinct_blocks,
    );

    let flagged: Vec<observe::FlaggedInput> = result
        .output
        .flagged_executions
        .iter()
        .filter_map(|f| {
            std::fs::read(cdir.join(&f.mutated_bytes_ref))
                .ok()
                .map(|bytes| observe::FlaggedInput {
                    input_id: f.input_id.clone(),
                    bytes,
                    mutated_bytes_ref: f.mutated_bytes_ref.clone(),
                })
        })
        .collect();
    let checkpoints: Vec<(u64, u32)> = result.live_checkpoints.iter().map(|&a| (a, 0u32)).collect();
    let obs_config = observe::DiffObserveConfig {
        input_file_name: old_catalog.reserved.input_file_name.clone(),
        architecture: architecture.to_string(),
        available_cores: old_catalog.reserved.available_cores as u32,
        candidate_binary: old_cand.path.clone(),
        paired_binary: new_cand.path.clone(),
        old: observe::DiffObserveVersion {
            cov_range: old_cov_range,
            resume_at_recv: Some(paired.old.injection.recv_site),
            checkpoints: checkpoints.clone(),
        },
        new: observe::DiffObserveVersion {
            cov_range: new_cov_range,
            resume_at_recv: Some(paired.new.injection.recv_site),
            checkpoints,
        },
        canonicalizer: paired.canonicalizer.clone(),
        boundary_length: paired.old.length,
        clean_seeds: seeds.clone(),
        flagged,
    };
    let obs =
        match observe::run_diff_observe(&old_image, old_snap, &new_image, new_snap, &obs_config) {
            Ok(obs) => obs,
            Err(err) => {
                println!("  skip: stage 4 (diff observe) failed: {err}");
                return None;
            }
        };
    if let Ok(json) = obs.output.to_json() {
        let _ = std::fs::write(cdir.join("04_observe.json"), &json);
    }
    println!(
        "  stage 4: findings {} high, {} medium, {} discarded",
        obs.high_count, obs.medium_count, obs.discarded,
    );

    let findings: Vec<triage::DiffFindingRecord> = obs
        .output
        .findings
        .iter()
        .filter_map(|f| {
            std::fs::read(cdir.join(&f.evidence.minimal_input_ref))
                .ok()
                .map(|bytes| triage::DiffFindingRecord {
                    input_id: f.input_id.clone(),
                    bytes,
                    defect_class: f.defect_class.clone(),
                    confidence_tier: f.confidence_tier.clone(),
                    mutated_bytes_ref: f.evidence.minimal_input_ref.clone(),
                    patch_verdict: f
                        .patch_verdict
                        .clone()
                        .unwrap_or_else(|| "identical".into()),
                    register_diff: f.evidence.register_diff.clone(),
                    trace_divergence: f.evidence.trace_divergence.clone(),
                })
        })
        .collect();

    let old_ccu_roles: std::collections::BTreeMap<u64, (String, u32)> = paired
        .old
        .ccu
        .functions
        .iter()
        .map(|f| (f.address, (role_label(f.role), f.depth)))
        .collect();
    let new_ccu_roles: std::collections::BTreeMap<u64, (String, u32)> = paired
        .new
        .ccu
        .functions
        .iter()
        .map(|f| (f.address, (role_label(f.role), f.depth)))
        .collect();
    let old_changed_funcs: std::collections::BTreeSet<u64> =
        paired.changed_in_ccu.iter().map(|fd| fd.old).collect();
    let new_changed_funcs: std::collections::BTreeSet<u64> =
        paired.changed_in_ccu.iter().map(|fd| fd.new).collect();

    let tri_config = triage::DiffTriageConfig {
        input_file_name: old_catalog.reserved.input_file_name.clone(),
        paired_file_name: new_catalog.reserved.input_file_name.clone(),
        architecture: architecture.to_string(),
        available_cores: old_catalog.reserved.available_cores as u32,
        candidate_binary: old_cand.path.clone(),
        paired_binary: new_cand.path.clone(),
        old: triage::DiffTriageVersion {
            cov_range: old_cov_range,
            resume_at_recv: Some(paired.old.injection.recv_site),
            ccu_roles: old_ccu_roles,
            isf_entry: paired.old.ccu.isf,
            changed_funcs: old_changed_funcs,
        },
        new: triage::DiffTriageVersion {
            cov_range: new_cov_range,
            resume_at_recv: Some(paired.new.injection.recv_site),
            ccu_roles: new_ccu_roles,
            isf_entry: paired.new.ccu.isf,
            changed_funcs: new_changed_funcs,
        },
        is_elf_pair: false,
        run_dir: cdir.to_path_buf(),
        live_checkpoints: result.live_checkpoints.clone(),
    };
    let tri = match triage::run_diff_triage(
        &old_image,
        old_snap,
        &new_image,
        new_snap,
        &tri_config,
        &findings,
    ) {
        Ok(tri) => tri,
        Err(err) => {
            println!("  skip: stage 5 (diff triage) failed: {err}");
            return None;
        }
    };
    if let Ok(json) = tri.output.to_json() {
        let _ = std::fs::write(cdir.join("05_triage.json"), &json);
    }
    println!("  stage 5: {} clusters", tri.cluster_count);

    let label = sanitize(&old_cand.path);
    let clusters: Vec<report::ReportCluster> = tri
        .output
        .clusters
        .iter()
        .map(|c| report::ReportCluster {
            cluster_id: format!("{label}:{}", c.cluster_id),
            cwe: c.cwe.clone(),
            reachability_chain: c
                .reachability_chain
                .iter()
                .map(|n| (n.address.clone(), n.role.clone()))
                .collect(),
            severity_label: c.severity_label.clone(),
            confidence_tier: c.confidence_tier.clone(),
            minimal_input_bytes: std::fs::read(cdir.join(&c.representative_input))
                .unwrap_or_default(),
            repro_script_text: std::fs::read_to_string(cdir.join(&c.repro_script_ref))
                .unwrap_or_default(),
            patchdiff: Some(report::PatchDiffClusterInfo {
                patch_verdict: c.patch_verdict.clone().unwrap_or_else(|| "unknown".into()),
                paired_binary: new_cand.path.clone(),
                changed_functions: paired.diff.modified_count,
                patched_chain: c
                    .paired_reachability_chain
                    .as_ref()
                    .map(|chain| {
                        chain
                            .iter()
                            .map(|n| {
                                (
                                    n.address.clone(),
                                    n.role.clone(),
                                    n.patched.unwrap_or(false),
                                )
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
                register_diff: c.register_diff.clone(),
                trace_divergence: c.trace_divergence.clone(),
            }),
        })
        .collect();

    let cand_name = old_cand
        .path
        .rsplit('/')
        .next()
        .unwrap_or("candidate")
        .to_string();
    let run_metric = format!(
        "{}  Edges: {}   Execs/sec: {}   Finds: {}",
        cand_name, result.distinct_blocks, result.execs_per_sec, tri.cluster_count
    );
    println!("  {run_metric}");

    let metric_inputs = report::CandidateMetricInputs {
        total_executions: result.total_executions,
        wall_clock_secs: result.wall_clock_secs,
        distinct_blocks: result.distinct_blocks,
        peak_memory_mb: result.output.run_metadata.peak_memory_mb,
    };

    Some(CandidateOutcome {
        binary: old_cand.path.clone(),
        clusters,
        run_metric,
        metric_inputs,
    })
}

/// As `render_report`, but for a PatchDiff run: the deliverable directory is
/// named `<old>__vs__<new>` and the report banner carries both file names.
#[allow(clippy::too_many_arguments)]
fn render_diff_report(
    old_catalog: &ingest::Catalog,
    new_catalog: &ingest::Catalog,
    architecture: &str,
    fuzzed: &[String],
    clusters: &[report::ReportCluster],
    run_metrics: &[String],
    metric_inputs: &[report::CandidateMetricInputs],
    run_dir: &Path,
) {
    let candidate_summary = if fuzzed.is_empty() {
        "none (no modified DDESS-reachable candidate)".to_string()
    } else {
        format!("{} target(s): {}", fuzzed.len(), fuzzed.join(", "))
    };
    let rep_config = report::ReportConfig {
        input_file_name: old_catalog.reserved.input_file_name.clone(),
        architecture: architecture.to_string(),
        available_cores: old_catalog.reserved.available_cores as u32,
        candidate_binary: candidate_summary,
        run_metrics: run_metrics.to_vec(),
        competition_metrics: report::compute_competition_metrics(metric_inputs, clusters),
        paired_file_name: Some(new_catalog.reserved.input_file_name.clone()),
    };
    let rendered = report::render(&rep_config, clusters);
    if let Ok(json) = rendered.output.to_json() {
        let _ = std::fs::write(run_dir.join("06_report.json"), &json);
    }
    let output_dir = Path::new("../output");
    let old_stem = Path::new(&old_catalog.reserved.input_file_name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("old")
        .to_string();
    let new_stem = Path::new(&new_catalog.reserved.input_file_name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("new")
        .to_string();
    let deliverable_dir = output_dir.join(format!("{old_stem}__vs__{new_stem}"));
    let corpus_out = deliverable_dir.join("corpus");
    let repro_out = deliverable_dir.join("repro");
    let _ = std::fs::create_dir_all(&corpus_out);
    let _ = std::fs::create_dir_all(&repro_out);
    for cluster in clusters {
        let file_id = cluster.cluster_id.replace([':', '/'], "_");
        let _ = std::fs::write(
            corpus_out.join(format!("{file_id}.bin")),
            &cluster.minimal_input_bytes,
        );
        let _ = std::fs::write(
            repro_out.join(format!("{file_id}.sh")),
            &cluster.repro_script_text,
        );
    }
    let pdf_name = format!("{old_stem}__vs__{new_stem}_report.pdf");
    let pdf_path = deliverable_dir.join(&pdf_name);
    match std::fs::write(&pdf_path, &rendered.pdf) {
        Ok(()) => println!(
            "\nPatchDiff report complete: {} ({} bytes, {} cluster(s) from {} fuzzed candidate(s))",
            pdf_path.display(),
            rendered.pdf.len(),
            rendered.output.reports.len(),
            fuzzed.len(),
        ),
        Err(err) => eprintln!("writing report PDF {} failed: {err}", pdf_path.display()),
    }
}

/// Run Stages 2-5 for one candidate and return its confirmed clusters, or None
/// when the candidate is skipped (harness cannot be built, DDESS falls back, or
/// a stage errors). Reusable across the candidate sweep; writes its own
/// per-candidate intermediate handoffs under `cdir`.
fn run_candidate(
    cand: &ingest::Candidate,
    catalog: &ingest::Catalog,
    architecture: &str,
    cdir: &Path,
    scheduler_mode: generate::SchedulerMode,
) -> Option<CandidateOutcome> {
    let _ = std::fs::create_dir_all(cdir);
    let reserved = &catalog.reserved;

    let image = match harness::Image::load(&cand.source_path) {
        Ok(image) => image,
        Err(err) => {
            println!("  skip: cannot load image ({err})");
            return None;
        }
    };
    let boundaries = match harness::recover_from_image(&image) {
        Ok(b) => b,
        Err(err) => {
            println!("  skip: function recovery failed ({err})");
            return None;
        }
    };
    let model = harness::build_function_model(&image, &boundaries);
    let protocol_magic = cand
        .signals
        .protocol_keywords_matched
        .first()
        .map(|s| s.as_bytes().to_vec());

    // Stage 2: build and validate the harness. Skip the candidate when no CCU
    // builds, or when DDESS could not synthesise a genuine entry state (a
    // fabricated-frame fallback target is not worth fuzzing).
    let h = match harness::construct_harness(&image, &model, &boundaries, protocol_magic.as_deref())
    {
        Some(h) => h,
        None => {
            println!("  skip: no harness could be built");
            return None;
        }
    };
    if h.ddess.fell_back {
        println!(
            "  skip: DDESS fell back ({})",
            h.ddess
                .fallback_reason
                .clone()
                .unwrap_or_else(|| "recv not reached from entry".into())
        );
        return None;
    }
    println!(
        "  harness @ {:#010x} (depth {}): DDESS reached recv; {} snapshot regions, validation {}",
        h.ccu.isf,
        h.final_depth,
        h.snapshot.snapshot.regions.len(),
        if h.validation.accepted { "ok" } else { "weak" },
    );

    let snap = &h.snapshot.snapshot;
    let snap_rel = format!("snapshots/{}_ccu1.bin", sanitize(&cand.path));
    let snap_path = cdir.join(&snap_rel);
    let _ = std::fs::create_dir_all(snap_path.parent().unwrap());
    let _ = std::fs::write(&snap_path, snap.serialize());

    let out = harness::HarnessOutput::build(
        reserved.input_file_name.clone(),
        architecture.to_string(),
        reserved.available_cores,
        cand.path.clone(),
        snap_rel,
        &h,
    );
    if let Ok(json) = out.to_json() {
        let _ = std::fs::write(cdir.join("02_harness.json"), &json);
    }

    // Stage 3: coverage-guided campaign over the snapshot, scoped to the CCU.
    let cov_range = ccu_address_span(&model, &h.ccu);
    let seeds: Vec<Vec<u8>> = harness::synthetic_inputs(h.length, protocol_magic.as_deref())
        .into_iter()
        .map(|c| c.bytes)
        .collect();
    let dictionary: Vec<Vec<u8>> = cand
        .signals
        .protocol_keywords_matched
        .iter()
        .map(|s| s.as_bytes().to_vec())
        .collect();
    // Section 6: the one protocol grammar.rs actually has a grammar for
    // today is DHCP -- Stage 1's own protocol-keyword match is the signal,
    // same source the dictionary above already uses.
    let dhcp_grammar = cand
        .signals
        .protocol_keywords_matched
        .iter()
        .any(|s| s.eq_ignore_ascii_case("DHCP") || s.eq_ignore_ascii_case("udhcp"));
    // Section 6, generalized: HTTP/SSDP request-line-and-headers
    // (http_grammar.rs) -- real HTTP (GET/POST/HTTP/1.x) and SSDP/UPnP,
    // which shares the same request-line grammar over UDP. Deliberately
    // excludes SMB/samba: a binary header protocol, not HTTP-syntax.
    // "NOTIFY" is deliberately NOT in this list: measured, not assumed --
    // two of this image's candidates (l2tpd, udhcpd) matched it as their
    // ONLY keyword, almost certainly an unrelated string, and it falsely
    // gave each an extra bandit action that measurably regressed l2tpd's
    // Learned-mode cluster count (4 -> 2). The other markers here (SOAP/
    // UPnP/ssdp/M-SEARCH, or HTTP/1. itself) are unambiguous; "NOTIFY" on
    // its own is not.
    let http_grammar = cand.signals.protocol_keywords_matched.iter().any(|s| {
        s.eq_ignore_ascii_case("HTTP/1.")
            || s.eq_ignore_ascii_case("GET ")
            || s.eq_ignore_ascii_case("POST ")
            || s.eq_ignore_ascii_case("SOAP")
            || s.eq_ignore_ascii_case("UPnP")
            || s.eq_ignore_ascii_case("ssdp")
            || s.eq_ignore_ascii_case("M-SEARCH")
    });
    let gen_config = generate::GenerateConfig {
        input_file_name: reserved.input_file_name.clone(),
        architecture: architecture.to_string(),
        available_cores: reserved.available_cores as u32,
        candidate_binary: cand.path.clone(),
        cov_range,
        ccu_function_count: h.ccu.functions.len() as u32,
        seeds: seeds.clone(),
        dictionary,
        iterations: 0,
        resume_at_recv: Some(h.injection.recv_site),
        run_dir: cdir.to_path_buf(),
        scheduler_mode,
        dhcp_grammar,
        http_grammar,
    };
    let result = match generate::run_campaign(&image, snap, &gen_config) {
        Ok(result) => result,
        Err(err) => {
            println!("  skip: stage 3 (generate) failed: {err}");
            return None;
        }
    };
    if let Ok(json) = result.output.to_json() {
        let _ = std::fs::write(cdir.join("03_generate.json"), &json);
    }
    println!(
        "  stage 3: {} execs, {} execs/s, {} flagged, FPR {:.3}, coverage {} edges",
        result.total_executions,
        result.execs_per_sec,
        result.flagged_total,
        result.false_positive_rate,
        result.distinct_blocks,
    );

    // Stage 4: re-execute each flagged input with observe-mode instrumentation.
    let flagged: Vec<observe::FlaggedInput> = result
        .output
        .flagged_executions
        .iter()
        .filter_map(|f| {
            std::fs::read(cdir.join(&f.mutated_bytes_ref))
                .ok()
                .map(|bytes| observe::FlaggedInput {
                    input_id: f.input_id.clone(),
                    bytes,
                    mutated_bytes_ref: f.mutated_bytes_ref.clone(),
                })
        })
        .collect();
    // Checkpoint fix: use the addresses Stage 3's own campaign found actually
    // reachable (the intersection of real execution traces across the
    // calibration seeds), not the statically-recovered CCU function entries
    // -- measured to have 0% overlap with real execution on this image.
    // These live checkpoints have no principled CCU-style call-depth (they
    // are raw block addresses, not CCU function entries), so each is given
    // depth 0 rather than inventing one; reachability_depth/severity's
    // depth_bonus stays conservatively 0.
    let checkpoints: Vec<(u64, u32)> = result
        .live_checkpoints
        .iter()
        .map(|&addr| (addr, 0u32))
        .collect();
    let obs_config = observe::ObserveConfig {
        input_file_name: reserved.input_file_name.clone(),
        architecture: architecture.to_string(),
        available_cores: reserved.available_cores as u32,
        candidate_binary: cand.path.clone(),
        cov_range,
        resume_at_recv: Some(h.injection.recv_site),
        checkpoints,
        boundary_length: h.length,
        clean_seeds: seeds.clone(),
        flagged,
    };
    let obs = match observe::run_observe(&image, snap, &obs_config) {
        Ok(obs) => obs,
        Err(err) => {
            println!("  skip: stage 4 (observe) failed: {err}");
            return None;
        }
    };
    if let Ok(json) = obs.output.to_json() {
        let _ = std::fs::write(cdir.join("04_observe.json"), &json);
    }
    println!(
        "  stage 4: findings {} high, {} medium, {} discarded",
        obs.high_count, obs.medium_count, obs.discarded,
    );

    // Stage 5: cluster by root cause, classify, minimize, build reachability.
    let records: Vec<triage::FindingRecord> = obs
        .output
        .findings
        .iter()
        .filter_map(|f| {
            std::fs::read(cdir.join(&f.evidence.minimal_input_ref))
                .ok()
                .map(|bytes| triage::FindingRecord {
                    input_id: f.input_id.clone(),
                    bytes,
                    defect_class: f.defect_class.clone(),
                    confidence_tier: f.confidence_tier.clone(),
                    mutated_bytes_ref: f.evidence.minimal_input_ref.clone(),
                })
        })
        .collect();
    let ccu_roles: std::collections::BTreeMap<u64, (String, u32)> = h
        .ccu
        .functions
        .iter()
        .map(|f| (f.address, (role_label(f.role), f.depth)))
        .collect();
    let tri_config = triage::TriageConfig {
        input_file_name: reserved.input_file_name.clone(),
        architecture: architecture.to_string(),
        available_cores: reserved.available_cores as u32,
        candidate_binary: cand.path.clone(),
        cov_range,
        resume_at_recv: Some(h.injection.recv_site),
        ccu_roles,
        isf_entry: h.ccu.isf,
        run_dir: cdir.to_path_buf(),
        live_checkpoints: result.live_checkpoints.clone(),
    };
    let tri = match triage::run_triage(&image, snap, &tri_config, &records) {
        Ok(tri) => tri,
        Err(err) => {
            println!("  skip: stage 5 (triage) failed: {err}");
            return None;
        }
    };
    if let Ok(json) = tri.output.to_json() {
        let _ = std::fs::write(cdir.join("05_triage.json"), &json);
    }
    println!("  stage 5: {} clusters", tri.cluster_count);

    // Tag each cluster with its binary so the consolidated report stays
    // unambiguous across candidates; the minimal input bytes are embedded.
    let label = sanitize(&cand.path);
    let clusters: Vec<report::ReportCluster> = tri
        .output
        .clusters
        .iter()
        .map(|c| report::ReportCluster {
            cluster_id: format!("{label}:{}", c.cluster_id),
            cwe: c.cwe.clone(),
            reachability_chain: c
                .reachability_chain
                .iter()
                .map(|n| (n.address.clone(), n.role.clone()))
                .collect(),
            severity_label: c.severity_label.clone(),
            confidence_tier: c.confidence_tier.clone(),
            minimal_input_bytes: std::fs::read(cdir.join(&c.representative_input))
                .unwrap_or_default(),
            repro_script_text: std::fs::read_to_string(cdir.join(&c.repro_script_ref))
                .unwrap_or_default(),
            patchdiff: None,
        })
        .collect();

    let cand_name = cand
        .path
        .rsplit('/')
        .next()
        .unwrap_or("candidate")
        .to_string();
    let run_metric = format!(
        "{}  Edges: {}   Execs/sec: {}   Finds: {}",
        cand_name, result.distinct_blocks, result.execs_per_sec, tri.cluster_count
    );
    println!("  {run_metric}");

    let metric_inputs = report::CandidateMetricInputs {
        total_executions: result.total_executions,
        wall_clock_secs: result.wall_clock_secs,
        distinct_blocks: result.distinct_blocks,
        peak_memory_mb: result.output.run_metadata.peak_memory_mb,
    };

    Some(CandidateOutcome {
        binary: cand.path.clone(),
        clusters,
        run_metric,
        metric_inputs,
    })
}

/// Render the single per-image report consolidating every fuzzed candidate's
/// clusters (Constraint 3: exactly one report PDF per input firmware).
fn render_report(
    catalog: &ingest::Catalog,
    architecture: &str,
    fuzzed: &[String],
    clusters: &[report::ReportCluster],
    run_metrics: &[String],
    metric_inputs: &[report::CandidateMetricInputs],
    run_dir: &Path,
) {
    let candidate_summary = if fuzzed.is_empty() {
        "none (no DDESS-reachable candidate)".to_string()
    } else {
        format!("{} target(s): {}", fuzzed.len(), fuzzed.join(", "))
    };
    let rep_config = report::ReportConfig {
        input_file_name: catalog.reserved.input_file_name.clone(),
        architecture: architecture.to_string(),
        available_cores: catalog.reserved.available_cores as u32,
        candidate_binary: candidate_summary,
        run_metrics: run_metrics.to_vec(),
        competition_metrics: report::compute_competition_metrics(metric_inputs, clusters),
        paired_file_name: None,
    };
    let rendered = report::render(&rep_config, clusters);
    if let Ok(json) = rendered.output.to_json() {
        let _ = std::fs::write(run_dir.join("06_report.json"), &json);
    }
    // Deliverable layout (PS section 7): one directory per input firmware,
    // holding the report plus each finding's minimal reproducing input as
    // raw bytes and its repro script as a real, runnable file -- not only
    // embedded as PDF text, so a judge can replay a finding directly without
    // transcribing anything out of the PDF.
    let output_dir = Path::new("../output");
    let stem = Path::new(&catalog.reserved.input_file_name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("firmware")
        .to_string();
    let deliverable_dir = output_dir.join(&stem);
    let corpus_out = deliverable_dir.join("corpus");
    let repro_out = deliverable_dir.join("repro");
    let _ = std::fs::create_dir_all(&corpus_out);
    let _ = std::fs::create_dir_all(&repro_out);
    for cluster in clusters {
        let file_id = cluster.cluster_id.replace([':', '/'], "_");
        let _ = std::fs::write(
            corpus_out.join(format!("{file_id}.bin")),
            &cluster.minimal_input_bytes,
        );
        let _ = std::fs::write(
            repro_out.join(format!("{file_id}.sh")),
            &cluster.repro_script_text,
        );
    }
    let pdf_name = report::report_file_name(&catalog.reserved.input_file_name);
    let pdf_path = deliverable_dir.join(&pdf_name);
    match std::fs::write(&pdf_path, &rendered.pdf) {
        Ok(()) => println!(
            "\nreport complete: {} ({} bytes, {} cluster(s) from {} fuzzed candidate(s))",
            pdf_path.display(),
            rendered.pdf.len(),
            rendered.output.reports.len(),
            fuzzed.len(),
        ),
        Err(err) => eprintln!("writing report PDF {} failed: {err}", pdf_path.display()),
    }
}

fn role_label(role: harness::Role) -> String {
    match role {
        harness::Role::Isf => "ISF",
        harness::Role::Prf => "PRF",
        harness::Role::Hpf => "HPF",
    }
    .to_string()
}

/// A filesystem-safe label from a candidate's in-rootfs path, for its own run
/// subdirectory and report cluster tags.
fn sanitize(path: &str) -> String {
    path.trim_start_matches('/').replace('/', "_")
}

/// The address span of the accepted Call Chain Unit, from the lowest function
/// entry to the highest function end, used to scope coverage hooks.
fn ccu_address_span(model: &harness::FunctionModel, ccu: &harness::CallChainUnit) -> (u64, u64) {
    let mut lo = u64::MAX;
    let mut hi = 0u64;
    for cf in &ccu.functions {
        if let Some(func) = model.functions.iter().find(|f| f.entry == cf.address) {
            lo = lo.min(func.entry);
            hi = hi.max(func.end);
        }
    }
    if lo == u64::MAX {
        (0, 0)
    } else {
        (lo, hi)
    }
}
