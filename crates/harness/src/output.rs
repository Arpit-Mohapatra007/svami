//! Phase 4.4 — the Stage 2 JSON handoff (`02_harness.json`).
//!
//! Serializes the accepted harness into the fixed schema Stage 3 consumes:
//! reserved fields carried from Stage 1, the candidate and its snapshot
//! reference and checksum, the injection point, the exit condition, the locked
//! depth and breadth cap, the Call Chain Unit's functions with their role and
//! detection confidence, the PatchDiff pairing, and construction metadata.
//! Every field is deterministic across runs except `build_timestamp`, which is
//! wall-clock by design.

use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::roles::Role;
use crate::validate::ConstructedHarness;

#[derive(Serialize)]
pub struct HarnessOutput {
    pub input_file_name: String,
    pub architecture: String,
    pub available_cores: usize,
    pub candidate_binary: String,
    pub snapshot_file: String,
    pub snapshot_checksum: String,
    pub injection_point: InjectionPointJson,
    pub exit_condition: ExitConditionJson,
    pub locked_depth: u32,
    pub breadth_cap: usize,
    pub ccu_functions: Vec<CcuFunctionJson>,
    pub patchdiff_pairing: PatchdiffPairing,
    pub entry_state: EntryStateJson,
    pub construction_metadata: ConstructionMetadata,
}

/// How the fuzzable entry state was built: demand-driven synthesis from the ISF
/// entry (a genuine frame), or the Model B fabricated-frame fallback. The
/// weak-spot sites are entry dependencies left controlled (zero) and reported
/// rather than silently fabricated.
#[derive(Serialize)]
pub struct EntryStateJson {
    pub model: String,
    pub reached_recv: bool,
    pub materialized_objects: usize,
    pub uninitialized_dependency_sites: usize,
    pub weak_spots: Vec<WeakSpotJson>,
    pub fell_back: bool,
    pub fallback_reason: Option<String>,
    pub discovery_recv_calls: usize,
    pub discovery_final_pc: String,
    /// The real recv-time length, when the discovery run observed one --
    /// ARCHITECTURE.md's dynamic confirmation. None when recv was never
    /// reached (model_b_fallback).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dynamic_recv_len: Option<u64>,
}

#[derive(Serialize)]
pub struct WeakSpotJson {
    pub pc: String,
    pub region: String,
}

#[derive(Serialize)]
pub struct InjectionPointJson {
    pub buffer_address: String,
    pub max_length: u64,
}

#[derive(Serialize)]
pub struct ExitConditionJson {
    #[serde(rename = "type")]
    pub kind: String,
    pub value: String,
}

#[derive(Serialize)]
pub struct CcuFunctionJson {
    pub address: String,
    pub role: String,
    pub confidence: String,
    pub detected_via: String,
}

#[derive(Serialize)]
pub struct PatchdiffPairing {
    pub paired_version_binary: Option<String>,
    pub matched_ccu_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_functions: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changed_functions: Option<usize>,
}

#[derive(Serialize)]
pub struct ConstructionMetadata {
    pub rollback_path_taken: String,
    #[serde(rename = "stage_D_inputs_passed")]
    pub stage_d_inputs_passed: Vec<String>,
    pub build_timestamp: String,
}

impl HarnessOutput {
    /// Assemble the output from the accepted harness and the reserved fields
    /// Stage 1 carried forward.
    pub fn build(
        input_file_name: String,
        architecture: String,
        available_cores: usize,
        candidate_binary: String,
        snapshot_file: String,
        harness: &ConstructedHarness,
    ) -> HarnessOutput {
        Self::build_with_pairing(
            input_file_name,
            architecture,
            available_cores,
            candidate_binary,
            snapshot_file,
            harness,
            PatchdiffPairing {
                paired_version_binary: None,
                matched_ccu_ref: None,
                matched_functions: None,
                changed_functions: None,
            },
        )
    }

    /// Assemble the output with explicit PatchDiff pairing metadata.
    pub fn build_with_pairing(
        input_file_name: String,
        architecture: String,
        available_cores: usize,
        candidate_binary: String,
        snapshot_file: String,
        harness: &ConstructedHarness,
        patchdiff_pairing: PatchdiffPairing,
    ) -> HarnessOutput {
        let snap = &harness.snapshot.snapshot;
        let ccu_functions = harness
            .ccu
            .functions
            .iter()
            .map(|f| {
                let (confidence, detected_via) = role_provenance(f.role);
                CcuFunctionJson {
                    address: hex(f.address),
                    role: role_name(f.role).to_string(),
                    confidence: confidence.to_string(),
                    detected_via: detected_via.to_string(),
                }
            })
            .collect();

        HarnessOutput {
            input_file_name,
            architecture,
            available_cores,
            candidate_binary,
            snapshot_file,
            snapshot_checksum: snap.checksum(),
            injection_point: InjectionPointJson {
                buffer_address: hex(snap.injection_buffer),
                max_length: harness.length,
            },
            exit_condition: ExitConditionJson {
                kind: "ccu_completion".to_string(),
                value: hex(snap.exit_condition),
            },
            locked_depth: crate::LOCKED_DEPTH,
            breadth_cap: crate::BREADTH_CAP,
            ccu_functions,
            patchdiff_pairing,
            entry_state: EntryStateJson {
                model: harness.ddess.model.clone(),
                reached_recv: harness.ddess.reached_recv,
                materialized_objects: harness.ddess.materialized_objects,
                uninitialized_dependency_sites: harness.ddess.uninit_dependency_sites,
                weak_spots: harness
                    .ddess
                    .weak_spots
                    .iter()
                    .map(|w| WeakSpotJson {
                        pc: hex(w.pc),
                        region: w.class.clone(),
                    })
                    .collect(),
                fell_back: harness.ddess.fell_back,
                fallback_reason: harness.ddess.fallback_reason.clone(),
                discovery_recv_calls: harness.ddess.discovery_recv_calls,
                discovery_final_pc: hex(harness.ddess.discovery_final_pc),
                dynamic_recv_len: harness.ddess.dynamic_recv_len,
            },
            construction_metadata: ConstructionMetadata {
                rollback_path_taken: harness.rollback_path.as_str(),
                stage_d_inputs_passed: harness.validation.passed_names(),
                build_timestamp: build_timestamp(),
            },
        }
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

fn hex(addr: u64) -> String {
    format!("{addr:#010x}")
}

fn role_name(role: Role) -> &'static str {
    match role {
        Role::Isf => "ISF",
        Role::Prf => "PRF",
        Role::Hpf => "HPF",
    }
}

/// Map a role onto its detection confidence and how it was detected. The ISF
/// and HPF are found by a direct syntactic call into a known import; a PRF is
/// a chain member reached by following the call graph.
fn role_provenance(role: Role) -> (&'static str, &'static str) {
    match role {
        Role::Isf => ("high", "direct_call"),
        Role::Hpf => ("high", "direct_call"),
        Role::Prf => ("low", "call_graph"),
    }
}

/// Current UTC time as `YYYY-MM-DDTHH:MM:SSZ`. This is the one output field
/// that is not byte-stable across runs, by design.
fn build_timestamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64;
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let (h, min, s) = (tod / 3600, (tod % 3600) / 60, tod % 60);
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02}Z")
}

/// Convert days since the Unix epoch to a civil (year, month, day), using
/// Howard Hinnant's algorithm.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (year + if month <= 2 { 1 } else { 0 }, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_is_schema_shaped() {
        assert_eq!(hex(0x10a20), "0x00010a20");
    }

    #[test]
    fn civil_from_days_known_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        // 2000-01-01 is 10957 days after the epoch.
        assert_eq!(civil_from_days(10_957), (2000, 1, 1));
    }
}
