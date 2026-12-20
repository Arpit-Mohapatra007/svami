//! Read-only mirrors of the real pipeline's stage-handoff JSON schemas
//! (crates/*/src/output.rs, catalog.rs in ../svami). Kept deliberately
//! permissive: every field we don't display is still accepted via
//! `#[serde(default)]` / loose typing so a pipeline-side field addition
//! never breaks the dashboard's parse, only loses it a cosmetic detail.

use serde::Deserialize;

// ---- 01_ingest.json ---------------------------------------------------

#[derive(Debug, Deserialize, Clone)]
pub struct Catalog {
    #[serde(default)]
    pub input_file_name: String,
    #[serde(default)]
    pub architecture: String,
    #[serde(default)]
    pub available_cores: u64,
    #[serde(default)]
    pub candidates: Vec<Candidate>,
    #[serde(default)]
    pub dropped: Vec<String>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct Candidate {
    pub path: String,
    pub tier: String, // "HIGH-PRIORITY" | "MID-PRIORITY" | "LOW-PRIORITY"
    #[serde(default)]
    pub score: f64,
    #[serde(default)]
    pub signals: Signals,
    #[serde(default)]
    pub busybox_applet: Option<String>,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct Signals {
    #[serde(default)]
    pub imported_syscalls: Vec<String>,
    #[serde(default)]
    pub init_script_port_binding: Option<String>,
    #[serde(default)]
    pub protocol_keywords_matched: Vec<String>,
    #[serde(default)]
    pub stripped: bool,
}

// ---- 02_harness.json ---------------------------------------------------

#[derive(Debug, Deserialize, Clone)]
pub struct HarnessOutput {
    #[serde(default)]
    pub candidate_binary: String,
    #[serde(default)]
    pub injection_point: InjectionPointJson,
    #[serde(default)]
    pub locked_depth: u32,
    #[serde(default)]
    pub breadth_cap: usize,
    #[serde(default)]
    pub ccu_functions: Vec<CcuFunctionJson>,
    #[serde(default)]
    pub entry_state: EntryStateJson,
    #[serde(default)]
    pub construction_metadata: ConstructionMetadata,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct InjectionPointJson {
    #[serde(default)]
    pub buffer_address: String,
    #[serde(default)]
    pub max_length: u64,
}

#[derive(Debug, Deserialize, Clone)]
pub struct CcuFunctionJson {
    pub address: String,
    pub role: String, // ISF | PRF | HPF
    pub confidence: String,
    pub detected_via: String,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct EntryStateJson {
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub reached_recv: bool,
    #[serde(default)]
    pub materialized_objects: usize,
    #[serde(default)]
    pub weak_spots: Vec<WeakSpotJson>,
    #[serde(default)]
    pub fell_back: bool,
    #[serde(default)]
    pub fallback_reason: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct WeakSpotJson {
    pub pc: String,
    pub region: String,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct ConstructionMetadata {
    #[serde(default)]
    pub rollback_path_taken: String,
    #[serde(default, rename = "stage_D_inputs_passed")]
    pub stage_d_inputs_passed: Vec<String>,
    #[serde(default)]
    pub build_timestamp: String,
}

// ---- 03_generate.json ---------------------------------------------------

#[derive(Debug, Deserialize, Clone)]
pub struct GenerateOutput {
    #[serde(default)]
    pub candidate_binary: String,
    #[serde(default)]
    pub run_metadata: RunMetadata,
    #[serde(default)]
    pub coverage_bitmap_ref: String,
    #[serde(default)]
    pub calibration: Calibration,
    #[serde(default)]
    pub flagged_executions: Vec<FlaggedExecution>,
    #[serde(default)]
    pub scheduler_summary: Option<SchedulerSummaryJson>,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct RunMetadata {
    #[serde(default)]
    pub lane_core_count: u32,
    #[serde(default)]
    pub total_executions: u64,
    #[serde(default)]
    pub execs_per_sec: u64,
    #[serde(default)]
    pub peak_memory_mb: u64,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct Calibration {
    #[serde(default)]
    pub ccu_function_count: u32,
    #[serde(default)]
    pub distinct_blocks_observed: u32,
    #[serde(default)]
    pub agreement: bool,
}

#[derive(Debug, Deserialize, Clone)]
pub struct FlaggedExecution {
    pub input_id: String,
    #[serde(default)]
    pub execution_result: String,
    #[serde(default)]
    pub confirmed_on_rerun: bool,
    #[serde(default)]
    pub fault_info: Option<FaultJson>,
    #[serde(default)]
    pub new_coverage_edges: u32,
}

#[derive(Debug, Deserialize, Clone)]
pub struct FaultJson {
    pub pc: String,
    pub fault_type: String,
    #[serde(default)]
    pub memory_access_addr: String,
}

#[derive(Debug, Deserialize, Clone)]
pub struct SchedulerSummaryJson {
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub actions: Vec<ActionStatJson>,
    #[serde(default)]
    pub structural_hits: u64,
    #[serde(default)]
    pub canary_hits: u64,
    #[serde(default)]
    pub uaf_hits: u64,
    #[serde(default)]
    pub double_free_hits: u64,
    #[serde(default)]
    pub format_string_hits: u64,
    #[serde(default)]
    pub invariant_violation_hits: u64,
    #[serde(default)]
    pub block_diversity_hits: u64,
}

#[derive(Debug, Deserialize, Clone)]
pub struct ActionStatJson {
    pub action: String,
    pub pulls: u64,
    pub mean_reward: f64,
}

// ---- 04_observe.json ---------------------------------------------------

#[derive(Debug, Deserialize, Clone)]
pub struct ObserveOutput {
    #[serde(default)]
    pub candidate_binary: String,
    #[serde(default)]
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub discarded_low_confidence_count: u32,
}

#[derive(Debug, Deserialize, Clone)]
pub struct Finding {
    pub input_id: String,
    pub defect_class: String,
    pub confidence_tier: String,
    #[serde(default)]
    pub corroborating_signals: Vec<String>,
    #[serde(default)]
    pub severity_indicator: Severity,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct Severity {
    #[serde(default)]
    pub reachability_depth: u32,
    #[serde(default)]
    pub input_complexity: String,
    #[serde(default)]
    pub score: f64,
}

// ---- 05_triage.json ---------------------------------------------------

#[derive(Debug, Deserialize, Clone)]
pub struct TriageOutput {
    #[serde(default)]
    pub candidate_binary: String,
    #[serde(default)]
    pub clusters: Vec<Cluster>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct Cluster {
    pub cluster_id: String,
    #[serde(default)]
    pub cwe: String,
    #[serde(default)]
    pub reachability_chain: Vec<ChainNode>,
    #[serde(default)]
    pub severity_label: String,
    #[serde(default)]
    pub duplicate_input_ids: Vec<String>,
    #[serde(default)]
    pub confidence_tier: String,
}

#[derive(Debug, Deserialize, Clone)]
pub struct ChainNode {
    pub address: String,
    pub role: String,
}
