//! The Stage 1 output schema: the tiered candidate catalog serialised to JSON,
//! matching the shape defined in docs/ARCHITECTURE.md.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::reserved::ReservedFields;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Tier {
    #[serde(rename = "HIGH-PRIORITY")]
    High,
    #[serde(rename = "MID-PRIORITY")]
    Mid,
    #[serde(rename = "LOW-PRIORITY")]
    Low,
}

impl Tier {
    /// Ordering rank for sorting, highest priority first.
    pub fn rank(self) -> u8 {
        match self {
            Tier::High => 0,
            Tier::Mid => 1,
            Tier::Low => 2,
        }
    }
}

/// The specific signals that were matched for one candidate, surfaced so a
/// human can see why it scored the way it did.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Signals {
    pub imported_syscalls: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub init_script_port_binding: Option<String>,
    pub protocol_keywords_matched: Vec<String>,
    pub stripped: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Candidate {
    pub path: String,
    pub tier: Tier,
    pub score: f64,
    pub signals: Signals,
    pub busybox_applet: Option<String>,
    /// Absolute path to the extracted file to analyse (the ELF itself, or the
    /// BusyBox binary for an applet). Kept in-process only: the next stage
    /// needs the real file, but it is not part of the published JSON schema.
    #[serde(skip)]
    pub source_path: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Catalog {
    #[serde(flatten)]
    pub reserved: ReservedFields,
    pub candidates: Vec<Candidate>,
    pub dropped: Vec<String>,
}

impl Catalog {
    /// Serialise to pretty JSON for a stage handoff file.
    pub fn to_json(&self) -> serde_json::Result<String> {
        serde_json::to_string_pretty(self)
    }
}
