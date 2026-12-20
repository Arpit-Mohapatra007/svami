//! Phase 4.3 — four-input harness validation and the rollback ladder.
//!
//! The assembled harness is validated by running it, in order, against four
//! synthetic inputs — all-zero, pseudorandom (fixed seed), boundary-sized, and
//! a protocol-signature buffer (or, failing that, a deliberately oversized
//! one). All four must survive without an unresolved fault for the harness to
//! be accepted. When validation fails, the rollback ladder is walked: retry at
//! depth 6 then 8, then shrink the Call Chain Unit by dropping its
//! least-certain function, before giving up on the candidate.

use crate::ccu::{build_ccu, CallChainUnit, BREADTH_CAP, LOCKED_DEPTH};
use crate::emulate::{
    build_entry_snapshot, entry_forward, run_injection_forward, DdessReport, ForwardStatus,
    SnapshotBuild,
};
use crate::image::Image;
use crate::patchdiff::{diff_versions, BinaryDiff, FunctionDiff, TraceCanonicalizer};
use crate::propagate::{analyze as analyze_injection_point, InjectionPoint};
use crate::roles::FunctionModel;
use crate::{FunctionBoundaries, Role};
use std::collections::BTreeSet;

/// The real recv-time length the discovery run observed, when it reached one,
/// wins over the static pass's guess -- ARCHITECTURE.md's own dynamic
/// confirmation (§96-97: "the concrete, dynamically-observed result is
/// trusted over the static guess"). Falls back to `guessed` unchanged when
/// the discovery run never reached recv (model_b_fallback), or when the
/// observed length is zero -- a CCU whose length itself depends on an
/// entry-state dependency DDESS zero-filled, which is a real diagnostic
/// (kept in the harness JSON) but not a usable override: zero bytes
/// injectable would be strictly worse than the guess it would replace.
fn confirmed_length(guessed: u64, ddess: &DdessReport) -> u64 {
    ddess.dynamic_recv_len.filter(|&l| l > 0).unwrap_or(guessed)
}

/// One synthetic validation input.
pub struct InputCase {
    pub name: &'static str,
    pub bytes: Vec<u8>,
}

/// The four synthetic inputs, in the fixed order the spec requires. `length`
/// is the statically recovered recv length; `protocol_magic`, when present, is
/// a protocol signature Stage 1 found in the binary's strings.
pub fn synthetic_inputs(length: u64, protocol_magic: Option<&[u8]>) -> Vec<InputCase> {
    let n = length.max(1) as usize;
    let zero = vec![0u8; n];
    let random = pseudorandom(n);
    let boundary = vec![0x41u8; n];
    let fourth = match protocol_magic {
        Some(sig) if !sig.is_empty() => {
            // The signature, then filled out to the boundary length.
            let mut b = sig.to_vec();
            b.resize(n.max(sig.len()), 0x41);
            InputCase {
                name: "protocol_magic",
                bytes: b,
            }
        }
        _ => InputCase {
            name: "protocol_magic",
            // Fallback: a deliberately oversized buffer to probe bounds.
            bytes: vec![0x41u8; n.saturating_mul(4).max(4096)],
        },
    };
    vec![
        InputCase {
            name: "zero",
            bytes: zero,
        },
        InputCase {
            name: "random_seeded",
            bytes: random,
        },
        InputCase {
            name: "boundary_sized",
            bytes: boundary,
        },
        fourth,
    ]
}

/// A deterministic byte stream from a fixed seed (xorshift64*), so the
/// pseudorandom input is identical on every run.
fn pseudorandom(n: usize) -> Vec<u8> {
    let mut state: u64 = 0x5641_4d49_5345_4544; // fixed seed "SVAMISED"-ish
    let mut out = Vec::with_capacity(n);
    while out.len() < n {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(n);
    out
}

pub struct ValidationReport {
    pub results: Vec<(String, ForwardStatus)>,
    pub accepted: bool,
}

impl ValidationReport {
    pub fn passed_names(&self) -> Vec<String> {
        self.results
            .iter()
            .filter(|(_, s)| s.survived())
            .map(|(n, _)| n.clone())
            .collect()
    }
}

/// Run all four inputs through the injection point and accept only if every
/// one survives. `use_ddess` selects the forward model: the demand-synthesised
/// entry run (from the ISF, genuine frame) when the accepted harness is DDESS,
/// otherwise the Model B fabricated-frame forward, so validation exercises the
/// same construction the harness actually ships.
pub fn validate(
    image: &Image,
    injection: &InjectionPoint,
    length: u64,
    protocol_magic: Option<&[u8]>,
    use_ddess: bool,
) -> ValidationReport {
    let mut results = Vec::new();
    let mut accepted = true;
    for case in synthetic_inputs(length, protocol_magic) {
        let status = if use_ddess {
            entry_forward(image, injection.isf, length, &case.bytes)
        } else {
            run_injection_forward(image, injection.recv_site, length, &case.bytes)
        };
        if !status.survived() {
            accepted = false;
        }
        results.push((case.name.to_string(), status));
    }
    ValidationReport { results, accepted }
}

/// Which rung of the rollback ladder produced the accepted harness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RollbackPath {
    None,
    Depth(u32),
    CcuShrink,
    Exhausted,
}

impl RollbackPath {
    pub fn as_str(&self) -> String {
        match self {
            RollbackPath::None => "none".to_string(),
            RollbackPath::Depth(d) => format!("depth_{d}"),
            RollbackPath::CcuShrink => "ccu_shrink".to_string(),
            RollbackPath::Exhausted => "exhausted".to_string(),
        }
    }
}

pub struct ConstructedHarness {
    pub ccu: CallChainUnit,
    pub injection: InjectionPoint,
    pub length: u64,
    pub snapshot: SnapshotBuild,
    pub validation: ValidationReport,
    pub rollback_path: RollbackPath,
    pub final_depth: u32,
    /// How the entry state was built: demand-driven synthesis, or the Model B
    /// fabricated-frame fallback when recv could not be reached from the entry.
    pub ddess: DdessReport,
}

/// Build and validate a harness for the model's top (largest) Call Chain Unit,
/// walking the rollback ladder on failure: depth 7, then 6, then 8, then
/// shrink the depth-7 CCU by dropping its least-certain function. Returns the
/// accepted harness, or the last attempt with `rollback_path == Exhausted`.
pub fn construct_harness(
    image: &Image,
    model: &FunctionModel,
    boundaries: &FunctionBoundaries,
    protocol_magic: Option<&[u8]>,
) -> Option<ConstructedHarness> {
    let depth_ladder = [
        (LOCKED_DEPTH, RollbackPath::None),
        (6, RollbackPath::Depth(6)),
        (8, RollbackPath::Depth(8)),
    ];

    let mut last: Option<ConstructedHarness> = None;
    for (depth, path) in depth_ladder {
        let Some(unit) = top_unit(model, depth) else {
            continue;
        };
        if let Some(harness) =
            build_for_unit(image, model, boundaries, unit, path, depth, protocol_magic)
        {
            if harness.validation.accepted {
                return Some(harness);
            }
            last = Some(harness);
        }
    }

    // Depth ladder exhausted: shrink the depth-7 CCU by dropping its
    // least-certain function and retry once.
    if let Some(unit) = top_unit(model, LOCKED_DEPTH) {
        let shrunk = drop_least_certain(unit);
        if let Some(mut harness) = build_for_unit(
            image,
            model,
            boundaries,
            shrunk,
            RollbackPath::CcuShrink,
            LOCKED_DEPTH,
            protocol_magic,
        ) {
            if !harness.validation.accepted {
                harness.rollback_path = RollbackPath::Exhausted;
            }
            return Some(harness);
        }
    }

    last.map(|mut h| {
        h.rollback_path = RollbackPath::Exhausted;
        h
    })
}

/// Build and validate a harness rooted at a specific ISF (used by PatchDiff
/// when selecting the ISF pair whose CCU contains changed functions).
pub fn construct_harness_for_isf(
    image: &Image,
    model: &FunctionModel,
    boundaries: &FunctionBoundaries,
    isf: u64,
    protocol_magic: Option<&[u8]>,
) -> Option<ConstructedHarness> {
    // `analyze_injection_point` resolves `recv` strictly inside `isf`, so
    // varying CCU depth/shrink produces the same snapshot and validation result;
    // run once at LOCKED_DEPTH and apply the exhausted shrink metadata only on failure.
    let unit = build_ccu(model, isf, LOCKED_DEPTH, BREADTH_CAP);
    let mut harness = build_for_unit(
        image,
        model,
        boundaries,
        unit,
        RollbackPath::None,
        LOCKED_DEPTH,
        protocol_magic,
    )?;
    if !harness.validation.accepted {
        harness.ccu = drop_least_certain(harness.ccu);
        harness.rollback_path = RollbackPath::Exhausted;
    }
    Some(harness)
}

fn build_for_unit(
    image: &Image,
    model: &FunctionModel,
    boundaries: &FunctionBoundaries,
    unit: CallChainUnit,
    rollback_path: RollbackPath,
    final_depth: u32,
    protocol_magic: Option<&[u8]>,
) -> Option<ConstructedHarness> {
    let injection = analyze_injection_point(image, model, boundaries, &unit)?;
    let guessed_length = injection.static_max_length.map(u64::from).unwrap_or(256);
    let (snapshot, ddess) = build_entry_snapshot(
        image,
        injection.isf,
        injection.recv_site,
        guessed_length,
        &boundary(guessed_length),
    );
    let length = confirmed_length(guessed_length, &ddess);
    let validation = validate(image, &injection, length, protocol_magic, !ddess.fell_back);
    Some(ConstructedHarness {
        ccu: unit,
        injection,
        length,
        snapshot,
        validation,
        rollback_path,
        final_depth,
        ddess,
    })
}

/// Paired harnesses and alignment data for a two-version PatchDiff target.
pub struct PairedHarness {
    pub old: ConstructedHarness,
    pub new: ConstructedHarness,
    pub diff: BinaryDiff,
    pub canonicalizer: TraceCanonicalizer,
    pub changed_in_ccu: Vec<FunctionDiff>,
    /// Address spans of modified functions in `old` and `new` with positive
    /// LeakHunter allocation/sink scores, used to prioritize Stage 3 mutations.
    pub leak_spans_old: Vec<(u64, u64)>,
    pub leak_spans_new: Vec<(u64, u64)>,
    /// Synthetic validation inputs on which `old` already faulted while `new`
    /// survived — immediately seeded into Stage 3/4 as candidate 1-days.
    pub pre_campaign_seeds: Vec<Vec<u8>>,
}

/// Match ISFs across two binary versions, rank ISF pairs by how many modified
/// functions and LeakHunter-weighted paths lie inside their Call Chain Units,
/// and build paired harnesses for both versions.
#[allow(clippy::too_many_arguments)]
pub fn construct_paired_harness(
    old_image: &Image,
    old_model: &FunctionModel,
    old_boundaries: &FunctionBoundaries,
    new_image: &Image,
    new_model: &FunctionModel,
    new_boundaries: &FunctionBoundaries,
    old_magic: Option<&[u8]>,
    new_magic: Option<&[u8]>,
) -> Option<PairedHarness> {
    let (diff, old_fps, new_fps) = diff_versions(old_image, old_model, new_image, new_model);
    let canonicalizer = TraceCanonicalizer::build(&old_fps, &new_fps, &diff);

    let old_isf_set: BTreeSet<u64> = old_model.isf.iter().copied().collect();
    let new_isf_set: BTreeSet<u64> = new_model.isf.iter().copied().collect();

    let mut isf_pairs: Vec<(u64, u64)> = diff
        .matched
        .iter()
        .filter(|m| old_isf_set.contains(&m.old) && new_isf_set.contains(&m.new))
        .map(|m| (m.old, m.new))
        .collect();
    if isf_pairs.is_empty() {
        for &oisf in &old_model.isf {
            if let Some(&pid) = diff.old_to_pair.get(&oisf) {
                isf_pairs.push((oisf, diff.matched[pid].new));
            }
        }
    }
    if isf_pairs.is_empty() && old_model.isf.len() == 1 && new_model.isf.len() == 1 {
        isf_pairs.push((old_model.isf[0], new_model.isf[0]));
    }

    // Rank ISF pairs by number of modified functions inside their depth-7 CCU
    // and LeakHunter score, breaking ties by total CCU size.
    let mut ranked: Vec<((usize, u32, usize), u64, u64)> = isf_pairs
        .into_iter()
        .map(|(oisf, nisf)| {
            let occu = build_ccu(old_model, oisf, LOCKED_DEPTH, BREADTH_CAP);
            let nccu = build_ccu(new_model, nisf, LOCKED_DEPTH, BREADTH_CAP);
            let (changed_cnt, leak_sum) = ccu_patch_score(&occu, &nccu, &diff);
            let size = occu.functions.len() + nccu.functions.len();
            ((changed_cnt, leak_sum, size), oisf, nisf)
        })
        .collect();
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));

    // Prefer pairs where DDESS reaches recv on both versions; if none do, keep
    // the best pair where at least old reached recv via DDESS. Cap ranked ISF
    // attempts so multi-hundred-endpoint daemons complete Stage 2 promptly.
    const MAX_PAIRED_ISF_ATTEMPTS: usize = 16;
    let mut fallback_pair: Option<PairedHarness> = None;
    for (_, oisf, nisf) in ranked.into_iter().take(MAX_PAIRED_ISF_ATTEMPTS) {
        let Some(old_h) =
            construct_harness_for_isf(old_image, old_model, old_boundaries, oisf, old_magic)
        else {
            continue;
        };
        let Some(new_h) =
            construct_harness_for_isf(new_image, new_model, new_boundaries, nisf, new_magic)
        else {
            continue;
        };

        let magic = old_magic.or(new_magic);
        let max_len = old_h.length.max(new_h.length);
        let pre_campaign_seeds = find_validation_diff_seeds(&old_h, &new_h, max_len, magic);
        let changed_in_ccu = collect_changed_in_ccu(&old_h.ccu, &new_h.ccu, &diff);
        let leak_spans_old = leak_spans(old_model, &old_h.ccu, &diff, true);
        let leak_spans_new = leak_spans(new_model, &new_h.ccu, &diff, false);

        let both_ddess = !old_h.ddess.fell_back && !new_h.ddess.fell_back;
        let old_ddess = !old_h.ddess.fell_back;
        if both_ddess {
            return Some(PairedHarness {
                old: old_h,
                new: new_h,
                diff,
                canonicalizer,
                changed_in_ccu,
                leak_spans_old,
                leak_spans_new,
                pre_campaign_seeds,
            });
        }
        if old_ddess && fallback_pair.is_none() {
            fallback_pair = Some(PairedHarness {
                old: old_h,
                new: new_h,
                diff: diff.clone(),
                canonicalizer: canonicalizer.clone(),
                changed_in_ccu,
                leak_spans_old,
                leak_spans_new,
                pre_campaign_seeds,
            });
        }
    }
    fallback_pair
}

fn ccu_patch_score(
    old_ccu: &CallChainUnit,
    new_ccu: &CallChainUnit,
    diff: &BinaryDiff,
) -> (usize, u32) {
    let mut seen_pairs: BTreeSet<usize> = BTreeSet::new();
    let mut unmatched = 0usize;
    for cf in &old_ccu.functions {
        if let Some(&pid) = diff.old_to_pair.get(&cf.address) {
            if diff.matched[pid].changed {
                seen_pairs.insert(pid);
            }
        } else {
            unmatched += 1;
        }
    }
    for cf in &new_ccu.functions {
        if let Some(&pid) = diff.new_to_pair.get(&cf.address) {
            if diff.matched[pid].changed {
                seen_pairs.insert(pid);
            }
        } else {
            unmatched += 1;
        }
    }
    let leak_sum: u32 = seen_pairs
        .iter()
        .map(|&pid| diff.matched[pid].leak_score)
        .sum();
    (seen_pairs.len() + unmatched, leak_sum)
}

fn collect_changed_in_ccu(
    old_ccu: &CallChainUnit,
    new_ccu: &CallChainUnit,
    diff: &BinaryDiff,
) -> Vec<FunctionDiff> {
    let mut pids: BTreeSet<usize> = BTreeSet::new();
    for cf in &old_ccu.functions {
        if let Some(&pid) = diff.old_to_pair.get(&cf.address) {
            if diff.matched[pid].changed {
                pids.insert(pid);
            }
        }
    }
    for cf in &new_ccu.functions {
        if let Some(&pid) = diff.new_to_pair.get(&cf.address) {
            if diff.matched[pid].changed {
                pids.insert(pid);
            }
        }
    }
    pids.into_iter()
        .map(|pid| diff.matched[pid].clone())
        .collect()
}

fn leak_spans(
    model: &FunctionModel,
    ccu: &CallChainUnit,
    diff: &BinaryDiff,
    is_old: bool,
) -> Vec<(u64, u64)> {
    let mut spans = Vec::new();
    for cf in &ccu.functions {
        let is_changed_or_unmatched = if is_old {
            diff.old_to_pair
                .get(&cf.address)
                .map(|&pid| diff.matched[pid].changed && diff.matched[pid].leak_score > 0)
                .unwrap_or(true)
        } else {
            diff.new_to_pair
                .get(&cf.address)
                .map(|&pid| diff.matched[pid].changed && diff.matched[pid].leak_score > 0)
                .unwrap_or(true)
        };
        if is_changed_or_unmatched {
            if let Some(func) = model.functions.iter().find(|f| f.entry == cf.address) {
                spans.push((func.entry, func.end));
            }
        }
    }
    spans
}

/// If a validation input already faults on one version while surviving on the
/// other, retain it as an immediate differential seed for Stage 3/4.
fn find_validation_diff_seeds(
    old_h: &ConstructedHarness,
    new_h: &ConstructedHarness,
    length: u64,
    magic: Option<&[u8]>,
) -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    let cases = synthetic_inputs(length, magic);
    for (i, case) in cases.into_iter().enumerate() {
        let o_ok = old_h
            .validation
            .results
            .get(i)
            .map(|(_, s)| s.survived())
            .unwrap_or(true);
        let n_ok = new_h
            .validation
            .results
            .get(i)
            .map(|(_, s)| s.survived())
            .unwrap_or(true);
        if o_ok != n_ok {
            seeds.push(case.bytes);
        }
    }
    seeds
}

fn boundary(length: u64) -> Vec<u8> {
    vec![0x41u8; length.max(1) as usize]
}

/// The largest Call Chain Unit (most functions) built at `depth`.
fn top_unit(model: &FunctionModel, depth: u32) -> Option<CallChainUnit> {
    model
        .isf
        .iter()
        .map(|&isf| build_ccu(model, isf, depth, BREADTH_CAP))
        .max_by_key(|u| u.functions.len())
}

/// Drop the CCU's least-certain function: the one deepest from the ISF (ties
/// broken by address), never the ISF itself.
fn drop_least_certain(mut unit: CallChainUnit) -> CallChainUnit {
    let victim = unit
        .functions
        .iter()
        .filter(|f| f.role != Role::Isf)
        .max_by_key(|f| (f.depth, f.address))
        .map(|f| f.address);
    if let Some(addr) = victim {
        unit.functions.retain(|f| f.address != addr);
    }
    unit
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ccu::CcuFunction;
    use crate::emulate::WeakSpot;

    fn ddess_report(dynamic_recv_len: Option<u64>) -> DdessReport {
        DdessReport {
            model: "ddess".to_string(),
            reached_recv: dynamic_recv_len.is_some(),
            materialized_objects: 0,
            uninit_dependency_sites: 0,
            weak_spots: Vec::<WeakSpot>::new(),
            fell_back: dynamic_recv_len.is_none(),
            fallback_reason: None,
            discovery_recv_calls: if dynamic_recv_len.is_some() { 1 } else { 0 },
            discovery_final_pc: 0,
            dynamic_recv_len,
            synthesized_guards: Vec::new(),
        }
    }

    #[test]
    fn confirmed_length_prefers_the_dynamic_observation() {
        assert_eq!(confirmed_length(256, &ddess_report(Some(32))), 32);
    }

    #[test]
    fn confirmed_length_falls_back_to_the_guess_when_recv_was_never_reached() {
        assert_eq!(confirmed_length(256, &ddess_report(None)), 256);
    }

    #[test]
    fn confirmed_length_ignores_a_degenerate_zero_observation() {
        assert_eq!(confirmed_length(256, &ddess_report(Some(0))), 256);
    }

    #[test]
    fn four_inputs_in_fixed_order() {
        let cases = synthetic_inputs(256, None);
        let names: Vec<_> = cases.iter().map(|c| c.name).collect();
        assert_eq!(
            names,
            ["zero", "random_seeded", "boundary_sized", "protocol_magic"]
        );
        assert!(cases[0].bytes.iter().all(|&b| b == 0));
        assert_eq!(cases[2].bytes.len(), 256);
        // Fallback fourth input is deliberately oversized.
        assert!(cases[3].bytes.len() > 256);
    }

    #[test]
    fn protocol_magic_leads_fourth_input() {
        let cases = synthetic_inputs(16, Some(b"GET /"));
        assert_eq!(&cases[3].bytes[..5], b"GET /");
    }

    #[test]
    fn pseudorandom_is_deterministic() {
        assert_eq!(pseudorandom(64), pseudorandom(64));
        assert_eq!(pseudorandom(100).len(), 100);
        // Not a constant stream.
        let p = pseudorandom(32);
        assert!(p.iter().any(|&b| b != p[0]));
    }

    #[test]
    fn shrink_drops_deepest_non_isf() {
        let unit = CallChainUnit {
            isf: 0x1000,
            depth: 7,
            breadth_cap: 8,
            breadth_truncations: 0,
            functions: vec![
                CcuFunction {
                    address: 0x1000,
                    role: Role::Isf,
                    depth: 0,
                },
                CcuFunction {
                    address: 0x2000,
                    role: Role::Prf,
                    depth: 2,
                },
                CcuFunction {
                    address: 0x3000,
                    role: Role::Hpf,
                    depth: 5,
                },
            ],
        };
        let shrunk = drop_least_certain(unit);
        assert_eq!(shrunk.functions.len(), 2);
        assert!(shrunk.functions.iter().all(|f| f.address != 0x3000));
        // The ISF is never dropped.
        assert!(shrunk.functions.iter().any(|f| f.role == Role::Isf));
    }
}
