//! Stage 6 — Report.
//!
//! Renders each confirmed, clustered finding from Stage 5 into the required
//! deliverable: one PDF per input firmware (the pipeline's only persistent
//! artifact), plus the stage-handoff JSON. Every field is already determined
//! by Stage 5, so this is a pure template fill — a fixed per-defect-class
//! reachability sentence, the CWE copied across unchanged, the minimal input
//! as a hex dump, and a reference to the reproduction script. No language
//! model and no free-text generation.

mod pdf;

use std::path::Path;

use serde::Serialize;

const WRAP_COLS: usize = 95;

pub struct ReportCluster {
    pub cluster_id: String,
    pub cwe: String,
    /// (address hex, role) from the ISF to the fault site.
    pub reachability_chain: Vec<(String, String)>,
    pub severity_label: String,
    pub confidence_tier: String,
    pub minimal_input_bytes: Vec<u8>,
    /// The repro script's own text, read before the run directory holding
    /// it is cleaned (CLAUDE.md rule 6), so it can still be written out to
    /// the persistent corpus/repro/ deliverable directory. The PDF itself
    /// only shows that directory's path, not the script text.
    pub repro_script_text: String,
    pub patchdiff: Option<PatchDiffClusterInfo>,
}

/// PatchDiff-only per-cluster info: the old/new verdict, which binary this
/// finding was paired against, how many functions PatchDiff flagged as
/// changed, the patched-chain annotation, and any register/trace divergence.
pub struct PatchDiffClusterInfo {
    pub patch_verdict: String,
    pub paired_binary: String,
    pub changed_functions: usize,
    /// (address hex, role, patched) along the reachability chain.
    pub patched_chain: Vec<(String, String, bool)>,
    pub register_diff: Option<String>,
    pub trace_divergence: Option<String>,
}

pub struct ReportConfig {
    pub input_file_name: String,
    pub architecture: String,
    pub available_cores: u32,
    pub candidate_binary: String,
    /// One "<candidate>  Edges: N   Execs/sec: N   Finds: N" line per fuzzed
    /// candidate, from Stage 3/5's own numbers for that candidate.
    pub run_metrics: Vec<String>,
    pub competition_metrics: CompetitionMetrics,
    /// PatchDiff: the new-version firmware/ELF file name, when this report
    /// covers a differential run. None for a single-version report.
    pub paired_file_name: Option<String>,
}

/// The measurable axes named in the competition's own problem statement
/// (bug depth, coverage per CPU-hour, time to first crash, false-positive
/// rate, reachability precision, throughput; executions per second, memory
/// use, cost to first finding), aggregated across every fuzzed candidate for
/// this one firmware run. Every field here is either read directly from an
/// existing stage's own output or a plain arithmetic aggregate of those
/// values -- nothing here is invented or estimated.
#[derive(Clone, Serialize)]
pub struct CompetitionMetrics {
    /// Total executions across all fuzzed candidates / total wall-clock
    /// seconds spent fuzzing. One core, so this is also the CPU throughput.
    pub throughput_execs_per_sec: f64,
    /// Total distinct basic blocks covered / total wall-clock hours spent
    /// fuzzing, across all fuzzed candidates.
    pub coverage_per_cpu_hour: f64,
    /// Post-dedup cluster count across all candidates (== clusters.len()).
    pub confirmed_findings: usize,
    /// Max resident-set-size watermark (VmHWM) observed across candidates.
    pub peak_memory_mb: u64,
}

#[derive(Serialize)]
pub struct ReportOutput {
    pub input_file_name: String,
    pub architecture: String,
    pub available_cores: u32,
    pub reports: Vec<ReportEntry>,
    pub run_metrics: Vec<String>,
    pub competition_metrics: CompetitionMetrics,
}

#[derive(Serialize)]
pub struct ReportEntry {
    pub cluster_id: String,
    pub minimal_input: String,
    pub repro_script: String,
    pub cwe: String,
    pub reachability_note: String,
    pub severity_label: String,
    pub confidence_tier: String,
}

impl ReportOutput {
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

pub struct RenderedReport {
    pub output: ReportOutput,
    pub pdf: Vec<u8>,
}

/// Build the report JSON and the PDF bytes. The caller writes the PDF to
/// ../output/<base>_report.pdf and the JSON to the run directory.
pub fn render(config: &ReportConfig, clusters: &[ReportCluster]) -> RenderedReport {
    let mut entries = Vec::new();
    let mut lines: Vec<String> = Vec::new();

    lines.push("SVAMI firmware vulnerability report".into());
    lines.push(format!("Firmware: {}", config.input_file_name));
    if let Some(paired) = &config.paired_file_name {
        lines.push(format!(
            "Firmware (PatchDiff): {} vs {}",
            config.input_file_name, paired
        ));
    }
    lines.push(format!(
        "Architecture: {}   Candidate: {}",
        config.architecture, config.candidate_binary
    ));
    lines.push(format!("Confirmed clusters: {}", clusters.len()));
    for metric in &config.run_metrics {
        lines.push(metric.clone());
    }
    lines.push(String::new());
    let m = &config.competition_metrics;
    lines.push(format!(
        "Throughput: {:.1} execs/sec   Peak memory: {} MB",
        m.throughput_execs_per_sec, m.peak_memory_mb
    ));
    lines.push(format!(
        "Coverage per CPU-hour: {:.1} edges/hr",
        m.coverage_per_cpu_hour
    ));
    lines.push(format!("Confirmed findings: {}", m.confirmed_findings));
    lines.push(String::new());

    if clusters.is_empty() {
        lines.push("No confirmed defect clusters were produced for this input.".into());
    }

    for cluster in clusters {
        let note = reachability_note(&cluster.reachability_chain, &cluster.cwe);
        let file_id = cluster.cluster_id.replace([':', '/'], "_");
        entries.push(ReportEntry {
            cluster_id: cluster.cluster_id.clone(),
            minimal_input: format!("corpus/{file_id}.bin"),
            repro_script: format!("repro/{file_id}.sh"),
            cwe: cluster.cwe.clone(),
            reachability_note: note.clone(),
            severity_label: cluster.severity_label.clone(),
            confidence_tier: cluster.confidence_tier.clone(),
        });

        lines.push(format!("==== {} ====", cluster.cluster_id));
        lines.push(format!(
            "CWE: {}   Severity: {}   Confidence: {}",
            cluster.cwe, cluster.severity_label, cluster.confidence_tier
        ));
        lines.extend(pdf::wrap(&format!("Reachability: {note}"), WRAP_COLS));
        lines.push(format!("Minimal input: corpus/{file_id}.bin"));
        lines.push(format!(
            "Minimal input ({} bytes), hex:",
            cluster.minimal_input_bytes.len()
        ));
        lines.extend(hex_dump(&cluster.minimal_input_bytes));
        lines.push(format!("Repro script: repro/{file_id}.sh"));
        if let Some(pd) = &cluster.patchdiff {
            lines.push(format!(
                "PatchDiff: verdict={} Paired={} ChangedFuncs={}",
                pd.patch_verdict, pd.paired_binary, pd.changed_functions
            ));
            if !pd.patched_chain.is_empty() {
                let chain = pd
                    .patched_chain
                    .iter()
                    .map(|(addr, role, patched)| {
                        format!("{addr}({role}{})", if *patched { ",patched" } else { "" })
                    })
                    .collect::<Vec<_>>()
                    .join(" -> ");
                lines.push(format!("Patched functions on path: {chain}"));
            }
            if let Some(rd) = &pd.register_diff {
                lines.push(format!("Register diff: {rd}"));
            }
            if let Some(td) = &pd.trace_divergence {
                lines.push(format!("Trace divergence: {td}"));
            }
        }
        lines.push(String::new());
    }

    let pdf = pdf::render(&lines);
    RenderedReport {
        output: ReportOutput {
            input_file_name: config.input_file_name.clone(),
            architecture: config.architecture.clone(),
            available_cores: config.available_cores,
            reports: entries,
            run_metrics: config.run_metrics.clone(),
            competition_metrics: config.competition_metrics.clone(),
        },
        pdf,
    }
}

/// Per-candidate raw numbers Stage 3 (and this module's own cluster list)
/// already produced, to fold into one run's `CompetitionMetrics`.
pub struct CandidateMetricInputs {
    pub total_executions: u64,
    pub wall_clock_secs: f64,
    pub distinct_blocks: u32,
    pub peak_memory_mb: u64,
}

/// Aggregates every fuzzed candidate's Stage 3 numbers into one run's
/// `CompetitionMetrics`: the metrics this pipeline can actually measure
/// directly, from numbers an existing stage already produced -- throughput,
/// coverage density, confirmed-cluster count, and peak memory. False-positive
/// rate and reachability precision/cost-of-first-finding were dropped: the
/// pipeline's own re-run confirmation is deterministic, so "confirmed" is not
/// an independent false-positive measurement, and the latter three were
/// almost always N/A (no confirmed findings most runs) rather than a real
/// measured quantity.
pub fn compute_competition_metrics(
    candidates: &[CandidateMetricInputs],
    clusters: &[ReportCluster],
) -> CompetitionMetrics {
    let total_execs: u64 = candidates.iter().map(|c| c.total_executions).sum();
    let total_secs: f64 = candidates.iter().map(|c| c.wall_clock_secs).sum();
    let total_blocks: u32 = candidates.iter().map(|c| c.distinct_blocks).sum();
    let peak_memory_mb = candidates
        .iter()
        .map(|c| c.peak_memory_mb)
        .max()
        .unwrap_or(0);

    CompetitionMetrics {
        throughput_execs_per_sec: if total_secs > 0.0 {
            total_execs as f64 / total_secs
        } else {
            0.0
        },
        coverage_per_cpu_hour: if total_secs > 0.0 {
            total_blocks as f64 / (total_secs / 3600.0)
        } else {
            0.0
        },
        confirmed_findings: clusters.len(),
        peak_memory_mb,
    }
}

/// The report file name for an input firmware: same base name, _report.pdf.
pub fn report_file_name(input_file_name: &str) -> String {
    let stem = Path::new(input_file_name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("firmware");
    format!("{stem}_report.pdf")
}

/// A fixed sentence per defect class (keyed through the CWE), filled with the
/// Call Chain Unit addresses — no free-text generation.
fn reachability_note(chain: &[(String, String)], cwe: &str) -> String {
    let defect = match cwe {
        "CWE-787" => "an out-of-bounds write / memory corruption",
        "CWE-125" => "an out-of-bounds read",
        "CWE-835" => "an unbounded loop (denial of service)",
        "CWE-400" => "uncontrolled resource consumption",
        _ => "an anomalous condition",
    };
    let entry = chain
        .first()
        .map(|(a, r)| format!("the {r} at {a}"))
        .unwrap_or_else(|| "the network entry point".into());
    let fault = chain
        .iter()
        .rfind(|(_, r)| r == "fault_site")
        .map(|(a, _)| a.clone())
        .unwrap_or_else(|| "an unknown location".into());
    // Intermediate hops: everything after the entry, excluding the fault site.
    let middle: Vec<String> = chain
        .iter()
        .skip(1)
        .filter(|(_, r)| r != "fault_site")
        .map(|(a, _)| a.clone())
        .collect();
    let through = if middle.is_empty() {
        String::new()
    } else {
        format!(", propagates through {}", middle.join(", "))
    };
    format!(
        "Input enters via {entry}{through}, reaching the fault point at {fault}, \
         where {defect} was observed."
    )
}

/// A classic 16-bytes-per-line hex dump, capped so a huge input stays readable.
fn hex_dump(bytes: &[u8]) -> Vec<String> {
    const CAP: usize = 256;
    let shown = &bytes[..bytes.len().min(CAP)];
    let mut lines = Vec::new();
    for (i, chunk) in shown.chunks(16).enumerate() {
        let hexpart: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
        lines.push(format!("  {:04x}: {}", i * 16, hexpart.join(" ")));
    }
    if bytes.len() > CAP {
        lines.push(format!("  ... ({} more bytes)", bytes.len() - CAP));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn note_names_entry_and_fault() {
        let chain = vec![
            ("0x0001d8f8".into(), "ISF".into()),
            ("0x000c9d90".into(), "PRF".into()),
            ("0x7007ffe2".into(), "fault_site".into()),
        ];
        let note = reachability_note(&chain, "CWE-787");
        assert!(note.contains("ISF at 0x0001d8f8"));
        assert!(note.contains("0x7007ffe2"));
        assert!(note.contains("out-of-bounds write"));
    }

    #[test]
    fn report_name_keeps_base() {
        assert_eq!(
            report_file_name("router_fw_v2.1.bin"),
            "router_fw_v2.1_report.pdf"
        );
    }

    #[test]
    fn hex_dump_caps_output() {
        let d = hex_dump(&vec![0u8; 1000]);
        assert!(d.last().unwrap().contains("more bytes"));
    }
}
