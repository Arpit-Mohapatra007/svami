//! Stage 5 JSON output (05_triage.json), mirroring docs/ARCHITECTURE.md.

use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct TriageOutput {
    pub input_file_name: String,
    pub architecture: String,
    pub available_cores: u32,
    pub candidate_binary: String,
    pub clusters: Vec<Cluster>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paired_binary: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Cluster {
    pub cluster_id: String,
    pub representative_input: String,
    pub repro_script_ref: String,
    pub cwe: String,
    pub reachability_chain: Vec<ChainNode>,
    pub severity_label: String,
    pub duplicate_input_ids: Vec<String>,
    pub confidence_tier: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub patch_verdict: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paired_reachability_chain: Option<Vec<ChainNode>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub register_diff: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace_divergence: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ChainNode {
    pub address: String,
    pub role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub patched: Option<bool>,
}

impl TriageOutput {
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

pub fn hex(value: u64) -> String {
    format!("{value:#010x}")
}
