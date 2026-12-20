//! Stage 3 JSON output (03_generate.json), mirroring the schema in
//! docs/ARCHITECTURE.md.

use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct GenerateOutput {
    pub input_file_name: String,
    pub architecture: String,
    pub available_cores: u32,
    pub candidate_binary: String,
    pub run_metadata: RunMetadata,
    pub coverage_bitmap_ref: String,
    pub calibration: Calibration,
    pub flagged_executions: Vec<FlaggedExecution>,
    /// Present only when SVAMI_GEN_SCHEDULER=learned ran this campaign. None
    /// under the default Fixed mode, so existing output stays exactly as it
    /// was for every run that does not opt into the learned scheduler.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scheduler_summary: Option<SchedulerSummaryJson>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paired_binary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff_divergences: Option<u64>,
}

/// PatchDiff: the paired old/new outcome for one flagged execution.
#[derive(Debug, Serialize)]
pub struct PairedExecJson {
    pub old_result: String,
    pub new_result: String,
    pub old_fault: Option<FaultJson>,
    pub new_fault: Option<FaultJson>,
    pub divergence_kind: String,
}

/// Per-action pulls and mean reward from the learned scheduler, plus how
/// often the curated structural oracle set (the §4 term) fired across the
/// whole campaign -- both the "any" total and a per-oracle breakdown
/// (Stage 2 of the fused live-oracle port) -- so a Fixed run and a Learned
/// run of the same candidate can be compared directly from their
/// 03_generate.json files.
#[derive(Debug, Serialize)]
pub struct SchedulerSummaryJson {
    pub mode: String,
    pub actions: Vec<ActionStatJson>,
    pub structural_hits: u64,
    pub canary_hits: u64,
    pub uaf_hits: u64,
    pub double_free_hits: u64,
    pub format_string_hits: u64,
    pub block_diversity_hits: u64,
    pub oob_read_hits: u64,
    pub sink_hits: u64,
    pub dispatch_anomaly_hits: u64,
    pub dispatch_anomaly_corroborations: u64,
}

#[derive(Debug, Serialize)]
pub struct ActionStatJson {
    pub action: String,
    pub pulls: u64,
    pub mean_reward: f64,
}

#[derive(Debug, Serialize)]
pub struct RunMetadata {
    pub lane_core_count: u32,
    pub total_executions: u64,
    pub execs_per_sec: u64,
    pub peak_memory_mb: u64,
}

/// Records whether the blocks Unicorn actually executed agree with Stage 2's
/// static Call Chain Unit recovery.
#[derive(Debug, Serialize)]
pub struct Calibration {
    pub ccu_function_count: u32,
    pub distinct_blocks_observed: u32,
    pub agreement: bool,
}

#[derive(Debug, Serialize)]
pub struct FlaggedExecution {
    pub input_id: String,
    pub mutated_bytes_ref: String,
    pub execution_result: String,
    pub confirmed_on_rerun: bool,
    pub execution_time_us: u64,
    pub fault_info: Option<FaultJson>,
    pub new_coverage_edges: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paired_diff: Option<PairedExecJson>,
}

#[derive(Debug, Serialize)]
pub struct FaultJson {
    pub pc: String,
    pub fault_type: String,
    pub memory_access_addr: String,
}

impl GenerateOutput {
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

pub fn hex(value: u64) -> String {
    format!("{value:#010x}")
}
