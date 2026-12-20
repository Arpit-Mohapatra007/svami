//! Stage 4 JSON output (04_observe.json), mirroring docs/ARCHITECTURE.md.

use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct ObserveOutput {
    pub input_file_name: String,
    pub architecture: String,
    pub available_cores: u32,
    pub candidate_binary: String,
    pub findings: Vec<Finding>,
    pub discarded_low_confidence_count: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paired_binary: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Finding {
    pub input_id: String,
    pub defect_class: String,
    pub confidence_tier: String,
    pub corroborating_signals: Vec<String>,
    pub escalation_path: String,
    pub unresolved_classification: Option<String>,
    pub severity_indicator: Severity,
    pub evidence: Evidence,
    pub source_lane: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub patch_verdict: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Severity {
    pub reachability_depth: u32,
    pub input_complexity: String,
    pub score: f64,
}

#[derive(Debug, Serialize)]
pub struct Evidence {
    pub minimal_input_ref: String,
    pub trace_excerpt: String,
    pub canary_state: String,
    pub invariant_violated: Option<String>,
    pub register_diff: Option<String>,
    /// Call-chain depth at which the canary corruption was first corroborated
    /// to have already happened, when the canary signal fired.
    pub canary_evidence: Option<String>,
    /// Which loop id, and by how much, broke its learned clean-seed
    /// iteration ceiling, when the per-loop baseline signal fired.
    pub loop_evidence: Option<String>,
    /// Which modeled dangerous import fired the sink signal, when the
    /// command-injection/path-traversal sink oracle fired.
    pub sink_evidence: Option<String>,
    /// PatchDiff: first diverging canonicalized block step between old/new.
    pub trace_divergence: Option<String>,
}

impl ObserveOutput {
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}
