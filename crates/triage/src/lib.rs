//! Stage 5 — Triage.
//!
//! Groups the findings Observe produced so that one underlying bug reported
//! from many mutated inputs is counted once. Two findings are duplicates only
//! when they share the same earliest faulty operation (DEEPBINARY), not merely
//! the same crash site. A cheap first pass groups by control-flow path
//! similarity (the executed block sequence, re-derived from the deterministic
//! executor). When the first pass is ambiguous or there are more than twenty
//! distinct crash sites, a second pass takes a backward block-level slice from
//! the fault, generalizes it, and groups by ssdeep fuzzy-hash similarity.
//! Each cluster is mapped to a CWE through a fixed table, given a register-
//! state severity label, reduced to one representative input (minimized once),
//! and emitted with a reproduction script.

mod diff;
mod output;

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use harness::{ExecResult, FaultKind, FuzzExecutor, Image, ObserveOutcome, Snapshot};

pub use diff::{run_diff_triage, DiffFindingRecord, DiffTriageConfig, DiffTriageVersion};
pub use output::{ChainNode, Cluster, TriageOutput};

/// Igor's instruction-level-detail threshold: switch to the second pass once
/// more than this many distinct crash sites are being compared.
pub(crate) const DISTINCT_SITE_THRESHOLD: usize = 20;
/// ssdeep similarity threshold for the second pass (the 0.6 the Slicing paper
/// used; 0.65 was the nearby value checked for the YARA study).
const SSDEEP_THRESHOLD: u32 = 60;

pub struct FindingRecord {
    pub input_id: String,
    pub bytes: Vec<u8>,
    pub defect_class: String,
    pub confidence_tier: String,
    pub mutated_bytes_ref: String,
}

pub struct TriageConfig {
    pub input_file_name: String,
    pub architecture: String,
    pub available_cores: u32,
    pub candidate_binary: String,
    pub cov_range: (u64, u64),
    pub resume_at_recv: Option<u64>,
    /// CCU function entries -> (role, depth) for the reachability chain.
    pub ccu_roles: BTreeMap<u64, (String, u32)>,
    pub isf_entry: u64,
    pub run_dir: PathBuf,
    /// The checkpoint addresses Generate's own campaign found empirically
    /// reachable (the intersection of calibration seeds' real execution
    /// traces), used as
    /// the "call stack at trigger" for the dedup key below instead of the
    /// statically-recovered CCU addresses in `ccu_roles`, which measured 0%
    /// overlap with real execution on at least one tested image.
    pub live_checkpoints: Vec<u64>,
}

pub struct TriageResult {
    pub output: TriageOutput,
    pub cluster_count: usize,
    pub used_second_pass: bool,
}

pub(crate) struct Reexec {
    index: usize,
    trace: Vec<u64>,
    fault_pc: u64,
    fault_addr: u64,
    fault_kind: Option<FaultKind>,
    result: ExecResult,
    /// The oracle identity that flagged this finding (Observe's
    /// defect_class) -- half of the new dedup key, alongside the call
    /// stack at trigger.
    defect_class: String,
}

pub fn run_triage(
    image: &Image,
    snapshot: &Snapshot,
    config: &TriageConfig,
    findings: &[FindingRecord],
) -> Result<TriageResult, String> {
    let mut executor = FuzzExecutor::new(image, snapshot, config.cov_range, config.resume_at_recv)?;
    let checkpoint_addrs: Vec<u64> = config.ccu_roles.keys().copied().collect();
    executor.set_checkpoints(&checkpoint_addrs);

    // Re-derive each finding's deterministic trace and fault.
    let mut runs: Vec<Reexec> = Vec::with_capacity(findings.len());
    for (index, finding) in findings.iter().enumerate() {
        let obs = executor.run_observed(&finding.bytes);
        runs.push(reexec_of(index, &obs, finding.defect_class.clone()));
    }

    let distinct_sites: std::collections::HashSet<u64> = runs.iter().map(|r| r.fault_pc).collect();
    let used_second_pass = distinct_sites.len() > DISTINCT_SITE_THRESHOLD;

    let groups = if used_second_pass {
        cluster_by_ssdeep(&runs)
    } else {
        cluster_by_oracle_and_call_stack(&runs, &config.live_checkpoints)
    };

    let mut clusters = Vec::new();
    let repro_dir = config.run_dir.join("repro");
    fs::create_dir_all(&repro_dir).map_err(|e| format!("mkdir repro: {e}"))?;

    for (cluster_index, member_indices) in groups.iter().enumerate() {
        // Representative: the member with the shortest input (ties by id).
        let rep_idx = *member_indices
            .iter()
            .min_by(|&&a, &&b| {
                findings[a]
                    .bytes
                    .len()
                    .cmp(&findings[b].bytes.len())
                    .then(findings[a].input_id.cmp(&findings[b].input_id))
            })
            .expect("non-empty cluster");
        let rep = &findings[rep_idx];
        let rep_run = runs.iter().find(|r| r.index == rep_idx).unwrap();

        // Minimize only the representative, once.
        let minimized = minimize(&mut executor, &rep.bytes, rep_run);
        let rep_name = format!("cluster_{cluster_index:04}");
        let rep_input_path = format!("corpus/{}_min.bin", rep_name);
        let _ = fs::write(config.run_dir.join(&rep_input_path), &minimized);

        let repro_ref = format!("repro/{rep_name}.sh");
        let _ = fs::write(
            config.run_dir.join(&repro_ref),
            repro_script(config, &minimized, rep_run),
        );

        let cwe = cwe_for(&rep.defect_class, rep_run.fault_kind, rep_run.fault_addr);
        let severity_label = severity_label(rep_run);
        let reachability_chain = reachability_chain(config, rep_run);
        let mut duplicate_input_ids: Vec<String> = member_indices
            .iter()
            .map(|&i| findings[i].input_id.clone())
            .collect();
        duplicate_input_ids.sort();

        clusters.push(Cluster {
            cluster_id: rep_name,
            representative_input: rep_input_path,
            repro_script_ref: repro_ref,
            cwe,
            reachability_chain,
            severity_label,
            duplicate_input_ids,
            confidence_tier: rep.confidence_tier.clone(),
            patch_verdict: None,
            paired_reachability_chain: None,
            register_diff: None,
            trace_divergence: None,
        });
    }

    clusters.sort_by(|a, b| a.cluster_id.cmp(&b.cluster_id));
    let cluster_count = clusters.len();
    Ok(TriageResult {
        output: TriageOutput {
            input_file_name: config.input_file_name.clone(),
            architecture: config.architecture.clone(),
            available_cores: config.available_cores,
            candidate_binary: config.candidate_binary.clone(),
            paired_binary: None,
            clusters,
        },
        cluster_count,
        used_second_pass,
    })
}

pub(crate) fn reexec_of(index: usize, obs: &ObserveOutcome, defect_class: String) -> Reexec {
    let (fault_pc, fault_addr, fault_kind) = match obs.fault {
        Some(f) => (f.pc, f.addr, Some(f.kind)),
        None => (0, 0, None),
    };
    Reexec {
        index,
        trace: obs.trace.clone(),
        fault_pc,
        fault_addr,
        fault_kind,
        result: obs.result,
        defect_class,
    }
}

/// First pass, Section 9's dedup key: group by oracle identity (which
/// Observe signal flagged this, e.g. memory_corruption vs double_free --
/// two findings at the same PC from different underlying defects should
/// not merge) together with the call stack at trigger (the ordered sequence
/// of live, empirically-reachable checkpoints visited before the fault),
/// rather than the bare crash site. Supersedes the earlier
/// (fault_pc, path_signature) key, which conflated "same crash site" with
/// "same root cause" and ignored which oracle actually fired.
pub(crate) fn cluster_by_oracle_and_call_stack(
    runs: &[Reexec],
    live_checkpoints: &[u64],
) -> Vec<Vec<usize>> {
    let mut by_key: BTreeMap<(String, u64), Vec<usize>> = BTreeMap::new();
    for run in runs {
        let key = (
            run.defect_class.clone(),
            call_stack_signature(&run.trace, live_checkpoints),
        );
        by_key.entry(key).or_default().push(run.index);
    }
    by_key.into_values().collect()
}

/// A stable hash (FNV-1a) of the ordered sequence of live checkpoints this
/// trace actually visited -- the "call stack at trigger," built from the
/// same empirically-discovered addresses Generate's own checkpoint
/// discovery uses, not the statically-recovered CCU addresses (measured to
/// have 0% overlap with real execution on at least one tested image).
fn call_stack_signature(trace: &[u64], live_checkpoints: &[u64]) -> u64 {
    let checkpoints: std::collections::HashSet<u64> = live_checkpoints.iter().copied().collect();
    let mut seen = std::collections::HashSet::new();
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in trace {
        if checkpoints.contains(&b) && seen.insert(b) {
            for byte in b.to_le_bytes() {
                h ^= byte as u64;
                h = h.wrapping_mul(0x0000_0100_0000_01b3);
            }
        }
    }
    h
}

/// Second pass: a backward block-level slice from the fault, generalized to
/// relative deltas, then grouped by ssdeep fuzzy-hash similarity.
pub(crate) fn cluster_by_ssdeep(runs: &[Reexec]) -> Vec<Vec<usize>> {
    let hashes: Vec<String> = runs.iter().map(|r| ssdeep_of_slice(&r.trace)).collect();
    // Union-find over pairwise similarity above the threshold.
    let n = runs.len();
    let mut parent: Vec<usize> = (0..n).collect();
    #[allow(clippy::needless_range_loop)]
    for i in 0..n {
        for j in (i + 1)..n {
            if hashes[i].is_empty() || hashes[j].is_empty() {
                continue;
            }
            if ssdeep::compare(&hashes[i], &hashes[j]).unwrap_or(0) >= SSDEEP_THRESHOLD {
                union(&mut parent, i, j);
            }
        }
    }
    let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (i, run) in runs.iter().enumerate() {
        let root = find(&mut parent, i);
        groups.entry(root).or_default().push(run.index);
    }
    groups.into_values().collect()
}

/// Build the generalized backward slice and fuzzy-hash it. The slice is the
/// block trace leading to the fault, reversed, with absolute addresses reduced
/// to inter-block deltas so structurally identical paths match even when they
/// sit at different absolute addresses.
fn ssdeep_of_slice(trace: &[u64]) -> String {
    if trace.len() < 2 {
        return String::new();
    }
    let mut buf = Vec::with_capacity(trace.len() * 2);
    let mut prev = *trace.last().unwrap();
    for &b in trace.iter().rev() {
        let delta = prev.wrapping_sub(b) as i64;
        buf.extend_from_slice(&(delta as i16).to_le_bytes());
        prev = b;
    }
    match ssdeep::hash_buf(&buf) {
        Ok(h) => h.to_string(),
        Err(_) => String::new(),
    }
}

fn union(parent: &mut [usize], a: usize, b: usize) {
    let ra = find(parent, a);
    let rb = find(parent, b);
    if ra != rb {
        parent[ra] = rb;
    }
}

fn find(parent: &mut [usize], mut x: usize) -> usize {
    while parent[x] != x {
        parent[x] = parent[parent[x]];
        x = parent[x];
    }
    x
}

/// One minimization pass on the representative only: shrink the input while the
/// same fault still reproduces, by repeatedly halving the trailing bytes.
/// Root-cause fix (Observe/Generate's non-fault structural oracles, added
/// alongside the fused-oracle work, surfaced this): for a finding with no
/// `fault_kind` at all -- canary/UAF/double-free/format-string/OOB-read/sink,
/// or a crash-free timeout -- `obs.result == target.result` is true for
/// almost any truncated input (a shrunk input overwhelmingly still just
/// classifies as Normal), so without also re-checking the SPECIFIC oracle
/// flag that earned this finding its defect_class, the loop below would
/// happily shrink straight through the one thing that made the finding
/// real, accepting ever-shorter trials that stopped triggering it at all.
/// That is exactly what was shipping: minimized inputs that do not
/// reproduce the reported defect under direct replay.
///
/// `state_machine_desync` cannot be re-checked this way at all: whether a
/// given dispatch target is "a violation" depends on Generate's own
/// campaign-scoped, continuously-widening live dispatch-target state at the
/// moment this finding fired (see generate::invariant::LiveDispatchSet),
/// which a standalone re-run here has no access to and cannot reconstruct.
/// Shrinking at all would risk the same silent corruption with no way to
/// detect it, so these are shipped unminimized -- correct over minimal.
fn minimize(executor: &mut FuzzExecutor, input: &[u8], target: &Reexec) -> Vec<u8> {
    if target.fault_kind.is_none() && target.defect_class.as_str() == "state_machine_desync" {
        return input.to_vec();
    }
    let mut best = input.to_vec();
    let target_fault_pc = target.fault_kind.map(|_| target.fault_pc);
    while best.len() > 1 {
        let trial = best[..best.len() / 2].to_vec();
        let obs = executor.run_observed(&trial);
        let same = obs.result == target.result
            && obs.fault.map(|f| f.pc) == target_fault_pc
            && non_fault_signal_still_holds(target, &obs);
        if same {
            best = trial;
        } else {
            break;
        }
    }
    best
}

/// See `minimize`'s doc comment. A fault-backed finding is unaffected
/// (always true here): the fault-pc equality check above is already
/// sufficient. For a non-fault finding, requires the specific oracle flag
/// that earned `target.defect_class` to still be set on the trial.
fn non_fault_signal_still_holds(target: &Reexec, obs: &ObserveOutcome) -> bool {
    if target.fault_kind.is_some() {
        return true;
    }
    match target.defect_class.as_str() {
        "memory_corruption" => obs.canary_corrupted,
        "use_after_free" => obs.uaf_detected,
        "double_free" => obs.double_free_detected,
        "format_string" => obs.format_string_detected,
        "heap_oob_read" => obs.oob_read_detected,
        "command_injection_sink" | "path_traversal_sink" => obs.sink_detected,
        _ => true,
    }
}

/// Which `verify_repro --expect-signal` name independently re-confirms a
/// non-fault defect class, shared between `repro_script` (what to ask
/// verify_repro to check) and `non_fault_signal_still_holds` above (what
/// `minimize` itself checks). `None` for a class with no standalone,
/// independently-re-derivable signal (see `minimize`'s doc comment).
fn non_fault_signal_name(defect_class: &str) -> Option<&'static str> {
    match defect_class {
        "memory_corruption" => Some("canary"),
        "use_after_free" => Some("uaf"),
        "double_free" => Some("double_free"),
        "format_string" => Some("format_string"),
        "heap_oob_read" => Some("oob_read"),
        "command_injection_sink" | "path_traversal_sink" => Some("sink"),
        _ => None,
    }
}

/// Human-readable "expect:" line for the repro script. A real fault always
/// gets its kind and PC; a non-fault finding with a re-checkable oracle
/// names that oracle; a genuine timeout is reported as such; anything else
/// (state_machine_desync, or a result that does not actually match any of
/// the above) is described plainly rather than
/// defaulting to the misleading, blanket "timeout/hang" this used to say
/// regardless of what the finding actually was.
fn describe_finding(run: &Reexec) -> String {
    if let Some(k) = run.fault_kind {
        return format!("{} at pc {}", k.as_str(), output::hex(run.fault_pc));
    }
    if let Some(sig) = non_fault_signal_name(&run.defect_class) {
        return format!("{sig} signal ({})", run.defect_class);
    }
    if run.result == ExecResult::Timeout {
        return "timeout/hang".into();
    }
    format!("non-crashing anomaly ({})", run.defect_class)
}

/// Fixed defect-class + fault-kind (+ fault address, for the null-deref
/// special case) -> CWE table. A write/read fault at a near-null address
/// (the same `< 0x1000` threshold `severity_label` already uses) is CWE-476
/// (null pointer dereference) rather than the generic OOB write/read CWEs --
/// a classification refinement only, no new detection.
pub(crate) fn cwe_for(
    defect_class: &str,
    fault_kind: Option<FaultKind>,
    fault_addr: u64,
) -> String {
    match (defect_class, fault_kind) {
        (_, Some(FaultKind::WriteOob | FaultKind::ReadOob)) if fault_addr < 0x1000 => "CWE-476",
        (_, Some(FaultKind::WriteOob)) => "CWE-787",
        (_, Some(FaultKind::ReadOob)) => "CWE-125",
        ("control_flow_hijack", _) => "CWE-787",
        ("memory_corruption", _) => "CWE-787",
        ("infinite_loop", _) => "CWE-835",
        ("resource_leak", _) => "CWE-400",
        ("use_after_free", _) => "CWE-416",
        ("double_free", _) => "CWE-415",
        ("format_string", _) => "CWE-134",
        ("heap_oob_read", _) => "CWE-125",
        ("command_injection_sink", _) => "CWE-78",
        ("path_traversal_sink", _) => "CWE-22",
        // Design note Part B §1's state-machine-desync row (CWE-444/662);
        // CWE-662 (Improper Synchronization) picked as the single fixed
        // mapping this table needs, same one-pick-per-class convention
        // every other row here already follows.
        ("state_machine_desync", _) => "CWE-662",
        _ => "CWE-664",
    }
    .to_string()
}

/// A register-state severity label in the spirit of libcasr's classification
/// (write-what-where vs a benign read/near-null access), computed from the
/// fault record Observe produced. See update.txt for why libcasr itself is not
/// linked (its classifier expects a debugger-obtained process crash).
pub(crate) fn severity_label(run: &Reexec) -> String {
    match run.fault_kind {
        Some(FaultKind::FetchInvalid) => {
            // Control transferred to a bad PC: a corrupted-return / hijack.
            "high"
        }
        Some(FaultKind::WriteOob) => {
            if run.fault_addr < 0x1000 {
                "medium"
            } else {
                "high"
            }
        }
        Some(FaultKind::ReadOob) => {
            if run.fault_addr < 0x1000 {
                "low"
            } else {
                "medium"
            }
        }
        None => {
            if run.result == ExecResult::Timeout {
                "medium"
            } else {
                "low"
            }
        }
    }
    .to_string()
}

/// ISF entry -> any CCU functions on the executed path -> the fault site.
fn reachability_chain(config: &TriageConfig, run: &Reexec) -> Vec<ChainNode> {
    let mut chain = Vec::new();
    if let Some((role, _)) = config.ccu_roles.get(&config.isf_entry) {
        chain.push(ChainNode {
            address: output::hex(config.isf_entry),
            role: role.clone(),
            patched: None,
        });
    }
    // CCU functions whose entry appears in the trace, nearest the fault last.
    let on_path: std::collections::HashSet<u64> = run.trace.iter().copied().collect();
    for (&addr, (role, _)) in &config.ccu_roles {
        if addr != config.isf_entry && on_path.contains(&addr) {
            chain.push(ChainNode {
                address: output::hex(addr),
                role: role.clone(),
                patched: None,
            });
        }
    }
    if run.fault_kind.is_some() {
        chain.push(ChainNode {
            address: output::hex(run.fault_pc),
            role: "fault_site".into(),
            patched: None,
        });
    }
    chain
}

/// Build the reproduction script with the minimized input's bytes encoded
/// directly into it (as hex), rather than referenced by a sibling path: the
/// script is handed out inside the Stage 6 report after the run directory
/// that held `corpus/`/`repro/` has been cleaned (CLAUDE.md rule 6), so it
/// must carry everything it needs to run on its own.
///
/// Running the script is a real replay, not a description of one: it
/// decodes the embedded bytes, locates the svami project and the original
/// firmware image as siblings of the output/ directory it was shipped in
/// (overridable via SVAMI_ROOT / SVAMI_IMAGE, for a judge who laid the
/// submission out differently), builds the `verify_repro` binary if it is
/// not already built, and hands it the image, the candidate, and the input.
/// `verify_repro` deterministically rebuilds the same Stage 2 harness and
/// replays the input through the same Stage 3 executor used during the
/// original run, so the comparison is against a freshly re-derived fault
/// (or, for a non-fault finding, oracle flag), never against the stored
/// report. With a known fault or oracle signal to expect, it prints PASS
/// or MISMATCH and exits non-zero on a mismatch; a genuine timeout/hang, or
/// a defect class Triage cannot independently re-check standalone
/// (state_machine_desync -- see `minimize`'s doc comment), has nothing to
/// compare against, so the script just reports the outcome.
fn repro_script(config: &TriageConfig, input_bytes: &[u8], run: &Reexec) -> String {
    let fault_desc = describe_finding(run);
    let hex = to_hex_string(input_bytes);
    let expect_args = match run.fault_kind {
        Some(k) => format!(
            "--expect-kind {} --expect-pc {}",
            k.as_str(),
            output::hex(run.fault_pc)
        ),
        None => match non_fault_signal_name(&run.defect_class) {
            Some(sig) => format!("--expect-signal {sig}"),
            None => String::new(),
        },
    };
    format!(
        "#!/usr/bin/env sh\n\
         # SVAMI reproduction — cluster for {candidate}\n\
         # Fault: {fault_desc}\n\
         # Self-contained: the minimized input is embedded below as hex, so\n\
         # this script needs no sibling file from the pipeline's run\n\
         # directory (deleted per CLAUDE.md rule 6). It actually replays the\n\
         # input through the deterministic Stage 2/3 harness and executor —\n\
         # it does not just print the bytes. Offline; no device required.\n\
         set -eu\n\
         HEX='{hex}'\n\
         INPUT=\"$(mktemp)\"\n\
         if command -v xxd >/dev/null 2>&1; then\n\
         \tprintf '%s' \"$HEX\" | xxd -r -p >\"$INPUT\"\n\
         else\n\
         \tprintf '%s' \"$HEX\" | python3 -c \\\n\
         \t\t'import sys,binascii;sys.stdout.buffer.write(binascii.unhexlify(sys.stdin.read()))' \\\n\
         \t\t>\"$INPUT\"\n\
         fi\n\
         echo \"candidate: {candidate}\"\n\
         echo \"input:     $INPUT ($(wc -c <\"$INPUT\") bytes)\"\n\
         echo \"expect:    {fault_desc}\"\n\
         \n\
         # Locate the svami project and the original firmware image. Default\n\
         # assumes the usual submission layout — svami/, input/, output/ as\n\
         # siblings — but both are overridable for a different layout.\n\
         SCRIPT_DIR=\"$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd)\"\n\
         SVAMI_ROOT=\"${{SVAMI_ROOT:-$SCRIPT_DIR/../../../svami}}\"\n\
         SVAMI_IMAGE=\"${{SVAMI_IMAGE:-$SCRIPT_DIR/../../../input/{image}}}\"\n\
         \n\
         if [ ! -d \"$SVAMI_ROOT\" ]; then\n\
         \techo \"cannot find the svami project at $SVAMI_ROOT — set SVAMI_ROOT=/path/to/svami\" >&2\n\
         \texit 2\n\
         fi\n\
         if [ ! -f \"$SVAMI_IMAGE\" ]; then\n\
         \techo \"cannot find the firmware image at $SVAMI_IMAGE — set SVAMI_IMAGE=/path/to/image\" >&2\n\
         \texit 2\n\
         fi\n\
         \n\
         [ -f \"$HOME/.cargo/env\" ] && . \"$HOME/.cargo/env\"\n\
         VERIFY_BIN=\"$SVAMI_ROOT/target/release/verify_repro\"\n\
         if [ ! -x \"$VERIFY_BIN\" ]; then\n\
         \techo \"building the replayer (one-time)...\" >&2\n\
         \t( cd \"$SVAMI_ROOT\" && cargo build --release --bin verify_repro ) >&2\n\
         fi\n\
         \n\
         echo \"run: replaying through the Stage 2 harness / Stage 3 executor\"\n\
         \"$VERIFY_BIN\" \"$SVAMI_IMAGE\" \"{candidate}\" \"$INPUT\" {expect_args}\n",
        candidate = config.candidate_binary,
        fault_desc = fault_desc,
        hex = hex,
        image = config.input_file_name,
        expect_args = expect_args,
    )
}

/// Lowercase hex, no separators — what the shell script above decodes.
pub(crate) fn to_hex_string(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(index: usize, trace: Vec<u64>, pc: u64) -> Reexec {
        run_with_class(index, trace, pc, "memory_corruption")
    }

    fn run_with_class(index: usize, trace: Vec<u64>, pc: u64, defect_class: &str) -> Reexec {
        Reexec {
            index,
            trace,
            fault_pc: pc,
            fault_addr: pc,
            fault_kind: Some(FaultKind::FetchInvalid),
            result: ExecResult::Crash,
            defect_class: defect_class.into(),
        }
    }

    #[test]
    fn hex_string_round_trips_every_byte() {
        assert_eq!(to_hex_string(&[0x00, 0xab, 0xff]), "00abff");
        assert_eq!(to_hex_string(&[]), "");
    }

    #[test]
    fn repro_script_embeds_bytes_not_a_sibling_path() {
        let config = TriageConfig {
            input_file_name: "fw.bin".into(),
            architecture: "ARM".into(),
            available_cores: 1,
            candidate_binary: "/bin/example".into(),
            cov_range: (0, 0),
            resume_at_recv: None,
            ccu_roles: BTreeMap::new(),
            isf_entry: 0,
            run_dir: PathBuf::from("/tmp/unused"),
            live_checkpoints: Vec::new(),
        };
        let r = run(0, vec![0x1000], 0x7000_0000);
        let script = repro_script(&config, &[0xde, 0xad, 0xbe, 0xef], &r);
        // The script must carry the input itself, not a reference to a
        // run-directory file that CLAUDE.md rule 6 deletes after testing.
        // It locates the sibling svami/input directories to actually
        // replay (hence "../" is expected), but never a run-dir path.
        assert!(script.contains("deadbeef"));
        assert!(!script.contains("corpus/"));
        assert!(!script.contains("/tmp/unused"));
        assert!(script.contains("verify_repro"));
        assert!(script.contains("--expect-kind"));
    }

    #[test]
    fn same_oracle_same_call_stack_clusters_together() {
        let live_checkpoints = [0x1000, 0x1010, 0x1020, 0x2000, 0x2010];
        let runs = vec![
            run(0, vec![0x1000, 0x1010, 0x1020], 0x7000_0000),
            run(1, vec![0x1000, 0x1010, 0x1020], 0x7000_0000),
            run(2, vec![0x2000, 0x2010], 0x7000_1111),
        ];
        let groups = cluster_by_oracle_and_call_stack(&runs, &live_checkpoints);
        assert_eq!(groups.len(), 2);
    }

    #[test]
    fn same_call_stack_different_oracle_does_not_merge() {
        // Section 9's whole point: two findings reaching the same checkpoints
        // (even the same crash site) from different underlying oracles are
        // different bugs, not one -- the old (fault_pc, path_signature) key
        // would have merged these.
        let live_checkpoints = [0x1000, 0x1010];
        let runs = vec![
            run_with_class(0, vec![0x1000, 0x1010], 0x7000_0000, "memory_corruption"),
            run_with_class(1, vec![0x1000, 0x1010], 0x7000_0000, "double_free"),
        ];
        let groups = cluster_by_oracle_and_call_stack(&runs, &live_checkpoints);
        assert_eq!(groups.len(), 2);
    }

    #[test]
    fn call_stack_signature_ignores_addresses_outside_live_checkpoints() {
        // Only Generate's empirically-reachable checkpoints count toward the
        // "call stack" -- noise from blocks that aren't checkpoints at all
        // (e.g. intermediate basic blocks) must not fragment the clustering.
        let live_checkpoints = [0x1000];
        let a = call_stack_signature(&[0x1000, 0x9999, 0x8888], &live_checkpoints);
        let b = call_stack_signature(&[0x1000, 0x1111, 0x2222], &live_checkpoints);
        assert_eq!(a, b);
    }

    #[test]
    fn cwe_table_maps_kinds() {
        assert_eq!(
            cwe_for("memory_corruption", Some(FaultKind::WriteOob), 0x7000_0000),
            "CWE-787"
        );
        assert_eq!(
            cwe_for("memory_corruption", Some(FaultKind::ReadOob), 0x7000_0000),
            "CWE-125"
        );
        assert_eq!(cwe_for("infinite_loop", None, 0), "CWE-835");
        assert_eq!(cwe_for("resource_leak", None, 0), "CWE-400");
        assert_eq!(cwe_for("use_after_free", None, 0x7000_0000), "CWE-416");
        assert_eq!(cwe_for("double_free", None, 0), "CWE-415");
        assert_eq!(cwe_for("format_string", None, 0), "CWE-134");
        assert_eq!(cwe_for("heap_oob_read", None, 0x6000_0000), "CWE-125");
        assert_eq!(cwe_for("command_injection_sink", None, 0), "CWE-78");
        assert_eq!(cwe_for("path_traversal_sink", None, 0), "CWE-22");
        assert_eq!(cwe_for("state_machine_desync", None, 0), "CWE-662");
    }

    #[test]
    fn near_null_fault_address_overrides_to_null_deref_cwe() {
        assert_eq!(
            cwe_for("memory_corruption", Some(FaultKind::WriteOob), 0x10),
            "CWE-476"
        );
        assert_eq!(
            cwe_for("memory_corruption", Some(FaultKind::ReadOob), 0x10),
            "CWE-476"
        );
        // Still the generic OOB CWE once the address is away from the
        // near-null window.
        assert_eq!(
            cwe_for("memory_corruption", Some(FaultKind::WriteOob), 0x1000),
            "CWE-787"
        );
    }

    #[test]
    fn ssdeep_slice_groups_identical_traces() {
        let a: Vec<u64> = (0..200).map(|i| 0x1000 + i * 4).collect();
        let b: Vec<u64> = (0..200).map(|i| 0x9000 + i * 4).collect(); // same deltas
        let ha = ssdeep_of_slice(&a);
        let hb = ssdeep_of_slice(&b);
        assert!(!ha.is_empty() && !hb.is_empty());
        assert!(ssdeep::compare(&ha, &hb).unwrap_or(0) >= SSDEEP_THRESHOLD);
    }

    fn blank_observe_outcome() -> ObserveOutcome {
        ObserveOutcome {
            result: ExecResult::Normal,
            fault: None,
            touched_pages: 0,
            trace: Vec::new(),
            distinct_blocks: 0,
            canary_corrupted: false,
            alloc_bytes: 0,
            freed_bytes: 0,
            uaf_detected: false,
            double_free_detected: false,
            format_string_detected: false,
            oob_read_detected: false,
            sink_detected: false,
            sink_name: None,
            checkpoints: Vec::new(),
            dispatch_targets: Vec::new(),
            exit_regs: [0u64; harness::EXIT_REGS],
        }
    }

    fn non_fault_run(index: usize, defect_class: &str, result: ExecResult) -> Reexec {
        Reexec {
            index,
            trace: Vec::new(),
            fault_pc: 0,
            fault_addr: 0,
            fault_kind: None,
            result,
            defect_class: defect_class.into(),
        }
    }

    #[test]
    fn non_fault_signal_still_holds_requires_the_specific_oracle_not_just_the_result() {
        // The actual bug this guards against: before this check existed, a
        // trial that was merely still `Normal` was accepted as "same" even
        // though it had stopped tripping the canary oracle entirely --
        // exactly what let `minimize` shrink a real finding down to a byte
        // that reproduces nothing.
        let target = non_fault_run(0, "memory_corruption", ExecResult::Normal);
        let mut trial = blank_observe_outcome();
        trial.canary_corrupted = false;
        assert!(!non_fault_signal_still_holds(&target, &trial));
        trial.canary_corrupted = true;
        assert!(non_fault_signal_still_holds(&target, &trial));
    }

    #[test]
    fn non_fault_signal_still_holds_checks_the_right_field_per_defect_class() {
        let cases = [
            ("use_after_free", "uaf_detected"),
            ("double_free", "double_free_detected"),
            ("format_string", "format_string_detected"),
            ("heap_oob_read", "oob_read_detected"),
            ("command_injection_sink", "sink_detected"),
            ("path_traversal_sink", "sink_detected"),
        ];
        for (defect_class, field) in cases {
            let target = non_fault_run(0, defect_class, ExecResult::Normal);
            let mut trial = blank_observe_outcome();
            assert!(
                !non_fault_signal_still_holds(&target, &trial),
                "{defect_class} should require {field}"
            );
            match field {
                "uaf_detected" => trial.uaf_detected = true,
                "double_free_detected" => trial.double_free_detected = true,
                "format_string_detected" => trial.format_string_detected = true,
                "oob_read_detected" => trial.oob_read_detected = true,
                "sink_detected" => trial.sink_detected = true,
                _ => unreachable!(),
            }
            assert!(non_fault_signal_still_holds(&target, &trial));
        }
    }

    #[test]
    fn non_fault_signal_still_holds_is_a_pass_through_for_a_real_fault() {
        let target = run(0, vec![0x1000], 0x1000);
        // fault_kind is Some here, so this must be true regardless of any
        // oracle flag -- the fault-pc equality check in `minimize` is
        // already the real condition for a crash-backed finding.
        assert!(non_fault_signal_still_holds(
            &target,
            &blank_observe_outcome()
        ));
    }

    #[test]
    fn non_fault_signal_name_has_no_entry_for_campaign_scoped_classes() {
        // state_machine_desync depends on Generate's own live,
        // continuously-widening state at the moment it fired, which a
        // standalone re-run cannot reconstruct -- see `minimize`'s doc
        // comment. Covered here via the public symptom (no signal name,
        // hence no --expect-signal, hence `minimize` must not shrink them).
        assert_eq!(non_fault_signal_name("state_machine_desync"), None);
        assert_eq!(non_fault_signal_name("memory_corruption"), Some("canary"));
    }

    #[test]
    fn describe_finding_does_not_claim_timeout_for_a_non_timeout_non_fault_anomaly() {
        // This was the user-visible symptom of the bug: every non-fault
        // finding's repro script said "expect: timeout/hang" regardless of
        // what actually happened, because the old fallback didn't check
        // `result` at all. A genuine timeout still says so; a non-fault,
        // non-timeout, non-signal-backed class (e.g. resource_leak on a
        // Normal result) must not.
        let leak = non_fault_run(0, "resource_leak", ExecResult::Normal);
        assert_eq!(
            describe_finding(&leak),
            "non-crashing anomaly (resource_leak)"
        );
        let hang = non_fault_run(0, "infinite_loop", ExecResult::Timeout);
        assert_eq!(describe_finding(&hang), "timeout/hang");
        let canary = non_fault_run(0, "memory_corruption", ExecResult::Normal);
        assert_eq!(
            describe_finding(&canary),
            "canary signal (memory_corruption)"
        );
    }
}
