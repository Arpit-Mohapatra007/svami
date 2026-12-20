//! Stage 5 (PatchDiff) — differential clustering, dual-version input
//! minimization, CWE/verdict assignment, paired reachability chains, and
//! differential reproduction script generation.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::PathBuf;

use harness::{ExecResult, FuzzExecutor, Image, ObserveOutcome, Snapshot};

use crate::{
    cluster_by_oracle_and_call_stack, cluster_by_ssdeep, cwe_for, reexec_of, severity_label,
    to_hex_string, Reexec, DISTINCT_SITE_THRESHOLD,
};
use crate::{
    output::{hex, ChainNode, Cluster, TriageOutput},
    TriageResult,
};

pub struct DiffFindingRecord {
    pub input_id: String,
    pub bytes: Vec<u8>,
    pub defect_class: String,
    pub confidence_tier: String,
    pub mutated_bytes_ref: String,
    pub patch_verdict: String,
    pub register_diff: Option<String>,
    pub trace_divergence: Option<String>,
}

pub struct DiffTriageVersion {
    pub cov_range: (u64, u64),
    pub resume_at_recv: Option<u64>,
    pub ccu_roles: BTreeMap<u64, (String, u32)>,
    pub isf_entry: u64,
    pub changed_funcs: BTreeSet<u64>,
}

pub struct DiffTriageConfig {
    pub input_file_name: String,
    pub paired_file_name: String,
    pub architecture: String,
    pub available_cores: u32,
    pub candidate_binary: String,
    pub paired_binary: String,
    pub old: DiffTriageVersion,
    pub new: DiffTriageVersion,
    pub is_elf_pair: bool,
    pub run_dir: PathBuf,
    pub live_checkpoints: Vec<u64>,
}

pub fn run_diff_triage(
    old_image: &Image,
    old_snapshot: &Snapshot,
    new_image: &Image,
    new_snapshot: &Snapshot,
    config: &DiffTriageConfig,
    findings: &[DiffFindingRecord],
) -> Result<TriageResult, String> {
    let mut old_exec = FuzzExecutor::new(
        old_image,
        old_snapshot,
        config.old.cov_range,
        config.old.resume_at_recv,
    )?;
    let mut new_exec = FuzzExecutor::new(
        new_image,
        new_snapshot,
        config.new.cov_range,
        config.new.resume_at_recv,
    )?;
    let old_cps: Vec<u64> = config.old.ccu_roles.keys().copied().collect();
    let new_cps: Vec<u64> = config.new.ccu_roles.keys().copied().collect();
    old_exec.set_checkpoints(&old_cps);
    new_exec.set_checkpoints(&new_cps);

    let mut old_runs = Vec::with_capacity(findings.len());
    let mut new_runs = Vec::with_capacity(findings.len());
    let mut primary_runs = Vec::with_capacity(findings.len());
    let mut old_oracles = Vec::with_capacity(findings.len());
    let mut new_oracles = Vec::with_capacity(findings.len());

    for (index, finding) in findings.iter().enumerate() {
        let o = old_exec.run_observed(&finding.bytes);
        let n = new_exec.run_observed(&finding.bytes);
        let ro = reexec_of(index, &o, finding.defect_class.clone());
        let rn = reexec_of(index, &n, finding.defect_class.clone());
        let primary = if finding.patch_verdict == "regression_in_new" {
            reexec_of(index, &n, finding.defect_class.clone())
        } else {
            reexec_of(index, &o, finding.defect_class.clone())
        };
        old_oracles.push(oracle_sig(&o));
        new_oracles.push(oracle_sig(&n));
        old_runs.push(ro);
        new_runs.push(rn);
        primary_runs.push(primary);
    }

    // Partition findings first by patch_verdict so e.g. fixed_in_new and
    // both_vulnerable findings never merge even if they share a crash site.
    let mut by_verdict: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (idx, f) in findings.iter().enumerate() {
        by_verdict
            .entry(f.patch_verdict.as_str())
            .or_default()
            .push(idx);
    }

    let mut used_second_pass = false;
    let mut groups: Vec<Vec<usize>> = Vec::new();
    for (_, indices) in by_verdict {
        let sub_runs: Vec<Reexec> = indices
            .iter()
            .map(|&i| Reexec {
                index: i,
                trace: primary_runs[i].trace.clone(),
                fault_pc: primary_runs[i].fault_pc,
                fault_addr: primary_runs[i].fault_addr,
                fault_kind: primary_runs[i].fault_kind,
                result: primary_runs[i].result,
                defect_class: primary_runs[i].defect_class.clone(),
            })
            .collect();
        let distinct_sites: HashSet<u64> = sub_runs.iter().map(|r| r.fault_pc).collect();
        if distinct_sites.len() > DISTINCT_SITE_THRESHOLD {
            used_second_pass = true;
            groups.extend(cluster_by_ssdeep(&sub_runs));
        } else {
            groups.extend(cluster_by_oracle_and_call_stack(
                &sub_runs,
                &config.live_checkpoints,
            ));
        }
    }

    let mut clusters = Vec::new();
    let repro_dir = config.run_dir.join("repro");
    let corpus_dir = config.run_dir.join("corpus");
    fs::create_dir_all(&repro_dir).map_err(|e| format!("mkdir repro: {e}"))?;
    fs::create_dir_all(&corpus_dir).map_err(|e| format!("mkdir corpus: {e}"))?;

    for (cluster_index, member_indices) in groups.iter().enumerate() {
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
        let rep_primary = &primary_runs[rep_idx];
        let rep_old = &old_runs[rep_idx];
        let rep_new = &new_runs[rep_idx];

        let minimized = minimize_diff(
            &mut old_exec,
            &mut new_exec,
            &rep.bytes,
            rep_old,
            rep_new,
            old_oracles[rep_idx],
            new_oracles[rep_idx],
        );

        let rep_name = format!("cluster_{cluster_index:04}");
        let rep_input_path = format!("corpus/{rep_name}_min.bin");
        let _ = fs::write(config.run_dir.join(&rep_input_path), &minimized);

        let repro_ref = format!("repro/{rep_name}.sh");
        let _ = fs::write(
            config.run_dir.join(&repro_ref),
            diff_repro_script(config, &minimized, rep_old, rep_new),
        );

        let cwe = cwe_for(
            &rep.defect_class,
            rep_primary.fault_kind,
            rep_primary.fault_addr,
        );
        let sev = severity_label(rep_primary);
        let old_chain = annotated_chain(&config.old, rep_old);
        let new_chain = annotated_chain(&config.new, rep_new);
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
            reachability_chain: old_chain,
            severity_label: sev,
            duplicate_input_ids,
            confidence_tier: rep.confidence_tier.clone(),
            patch_verdict: Some(rep.patch_verdict.clone()),
            paired_reachability_chain: Some(new_chain),
            register_diff: rep.register_diff.clone(),
            trace_divergence: rep.trace_divergence.clone(),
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
            clusters,
            paired_binary: Some(config.paired_binary.clone()),
        },
        cluster_count,
        used_second_pass,
    })
}

fn oracle_sig(obs: &ObserveOutcome) -> (bool, bool, bool, bool) {
    (
        obs.canary_corrupted,
        obs.uaf_detected,
        obs.double_free_detected,
        obs.format_string_detected,
    )
}

/// Halve trailing bytes only while BOTH old and new versions preserve their
/// exact execution outcomes, fault PCs, and structural oracle hits.
fn minimize_diff(
    old_exec: &mut FuzzExecutor,
    new_exec: &mut FuzzExecutor,
    input: &[u8],
    target_old: &Reexec,
    target_new: &Reexec,
    old_oracle: (bool, bool, bool, bool),
    new_oracle: (bool, bool, bool, bool),
) -> Vec<u8> {
    let mut best = input.to_vec();
    let old_pc = target_old.fault_kind.map(|_| target_old.fault_pc);
    let new_pc = target_new.fault_kind.map(|_| target_new.fault_pc);
    while best.len() > 1 {
        let trial = best[..best.len() / 2].to_vec();
        let o = old_exec.run_observed(&trial);
        let n = new_exec.run_observed(&trial);
        let same_old = o.result == target_old.result
            && o.fault.map(|f| f.pc) == old_pc
            && oracle_sig(&o) == old_oracle;
        let same_new = n.result == target_new.result
            && n.fault.map(|f| f.pc) == new_pc
            && oracle_sig(&n) == new_oracle;
        if same_old && same_new {
            best = trial;
        } else {
            break;
        }
    }
    best
}

fn annotated_chain(ver: &DiffTriageVersion, run: &Reexec) -> Vec<ChainNode> {
    let mut chain = Vec::new();
    if let Some((role, _)) = ver.ccu_roles.get(&ver.isf_entry) {
        chain.push(ChainNode {
            address: hex(ver.isf_entry),
            role: role.clone(),
            patched: Some(ver.changed_funcs.contains(&ver.isf_entry)),
        });
    }
    let on_path: HashSet<u64> = run.trace.iter().copied().collect();
    for (&addr, (role, _)) in &ver.ccu_roles {
        if addr != ver.isf_entry && on_path.contains(&addr) {
            chain.push(ChainNode {
                address: hex(addr),
                role: role.clone(),
                patched: Some(ver.changed_funcs.contains(&addr)),
            });
        }
    }
    if run.fault_kind.is_some() {
        chain.push(ChainNode {
            address: hex(run.fault_pc),
            role: "fault_site".into(),
            patched: None,
        });
    }
    chain
}

fn diff_repro_script(
    config: &DiffTriageConfig,
    input_bytes: &[u8],
    old_run: &Reexec,
    new_run: &Reexec,
) -> String {
    let old_desc = old_run
        .fault_kind
        .map(|k| format!("{} at pc {}", k.as_str(), hex(old_run.fault_pc)))
        .unwrap_or_else(|| result_label(old_run.result).to_string());
    let new_desc = new_run
        .fault_kind
        .map(|k| format!("{} at pc {}", k.as_str(), hex(new_run.fault_pc)))
        .unwrap_or_else(|| result_label(new_run.result).to_string());
    let hex_bytes = to_hex_string(input_bytes);

    let mut expect_flags = Vec::new();
    if let Some(k) = old_run.fault_kind {
        expect_flags.push(format!("--expect-kind {}", k.as_str()));
        expect_flags.push(format!("--expect-pc {}", hex(old_run.fault_pc)));
    } else {
        expect_flags.push(format!(
            "--expect-old-result {}",
            result_label(old_run.result)
        ));
    }
    expect_flags.push(format!(
        "--expect-new-result {}",
        result_label(new_run.result)
    ));
    let expect_args = expect_flags.join(" ");

    let elf_flag = if config.is_elf_pair { "--elf " } else { "" };
    let cand_args = if config.is_elf_pair {
        format!(
            "\"{}\" \"$INPUT\" --diff \"$SVAMI_NEW_IMAGE\"",
            config.candidate_binary
        )
    } else {
        format!(
            "\"{}\" \"$INPUT\" --diff \"$SVAMI_NEW_IMAGE\" --new-candidate \"{}\"",
            config.candidate_binary, config.paired_binary
        )
    };

    format!(
        "#!/usr/bin/env sh\n\
         # SVAMI PatchDiff reproduction — {candidate} vs {paired}\n\
         # Old: {old_desc} | New: {new_desc}\n\
         set -eu\n\
         HEX='{hex_bytes}'\n\
         INPUT=\"$(mktemp)\"\n\
         if command -v xxd >/dev/null 2>&1; then\n\
         \tprintf '%s' \"$HEX\" | xxd -r -p >\"$INPUT\"\n\
         else\n\
         \tprintf '%s' \"$HEX\" | python3 -c \\\n\
         \t\t'import sys,binascii;sys.stdout.buffer.write(binascii.unhexlify(sys.stdin.read()))' \\\n\
         \t\t>\"$INPUT\"\n\
         fi\n\
         echo \"old candidate: {candidate} (expect: {old_desc})\"\n\
         echo \"new candidate: {paired} (expect: {new_desc})\"\n\
         echo \"input:         $INPUT ($(wc -c <\"$INPUT\") bytes)\"\n\
         \n\
         SCRIPT_DIR=\"$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd)\"\n\
         SVAMI_ROOT=\"${{SVAMI_ROOT:-$SCRIPT_DIR/../../../svami}}\"\n\
         SVAMI_IMAGE=\"${{SVAMI_IMAGE:-$SCRIPT_DIR/../../../input/{old_img}}}\"\n\
         SVAMI_NEW_IMAGE=\"${{SVAMI_NEW_IMAGE:-$SCRIPT_DIR/../../../input/{new_img}}}\"\n\
         \n\
         [ -d \"$SVAMI_ROOT\" ] || {{ echo \"missing SVAMI_ROOT=$SVAMI_ROOT\" >&2; exit 2; }}\n\
         [ -f \"$SVAMI_IMAGE\" ] || {{ echo \"missing SVAMI_IMAGE=$SVAMI_IMAGE\" >&2; exit 2; }}\n\
         [ -f \"$SVAMI_NEW_IMAGE\" ] || {{ echo \"missing SVAMI_NEW_IMAGE=$SVAMI_NEW_IMAGE\" >&2; exit 2; }}\n\
         \n\
         [ -f \"$HOME/.cargo/env\" ] && . \"$HOME/.cargo/env\"\n\
         VERIFY_BIN=\"$SVAMI_ROOT/target/release/verify_repro\"\n\
         if [ ! -x \"$VERIFY_BIN\" ]; then\n\
         \techo \"building the replayer (one-time)...\" >&2\n\
         \t( cd \"$SVAMI_ROOT\" && cargo build --release --bin verify_repro ) >&2\n\
         fi\n\
         \n\
         \"$VERIFY_BIN\" {elf_flag}\"$SVAMI_IMAGE\" {cand_args} {expect_args}\n",
        candidate = config.candidate_binary,
        paired = config.paired_binary,
        old_desc = old_desc,
        new_desc = new_desc,
        hex_bytes = hex_bytes,
        old_img = config.input_file_name,
        new_img = config.paired_file_name,
        elf_flag = elf_flag,
        cand_args = cand_args,
        expect_args = expect_args,
    )
}

fn result_label(r: ExecResult) -> &'static str {
    match r {
        ExecResult::Normal => "normal",
        ExecResult::Crash => "faulted",
        ExecResult::Timeout => "timeout",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use harness::FaultKind;

    #[test]
    fn diff_repro_script_carries_both_images_and_verdict_expectations() {
        let cfg = DiffTriageConfig {
            input_file_name: "fw_v1.bin".into(),
            paired_file_name: "fw_v2.bin".into(),
            architecture: "ARM".into(),
            available_cores: 1,
            candidate_binary: "/bin/httpd".into(),
            paired_binary: "/bin/httpd".into(),
            old: DiffTriageVersion {
                cov_range: (0, 0),
                resume_at_recv: None,
                ccu_roles: BTreeMap::new(),
                isf_entry: 0,
                changed_funcs: BTreeSet::new(),
            },
            new: DiffTriageVersion {
                cov_range: (0, 0),
                resume_at_recv: None,
                ccu_roles: BTreeMap::new(),
                isf_entry: 0,
                changed_funcs: BTreeSet::new(),
            },
            is_elf_pair: false,
            run_dir: PathBuf::from("/tmp/unused"),
            live_checkpoints: Vec::new(),
        };
        let old_run = Reexec {
            index: 0,
            trace: vec![0x1000],
            fault_pc: 0x8020,
            fault_addr: 0x8020,
            fault_kind: Some(FaultKind::FetchInvalid),
            result: ExecResult::Crash,
            defect_class: "memory_corruption".into(),
        };
        let new_run = Reexec {
            index: 0,
            trace: vec![0x2000],
            fault_pc: 0,
            fault_addr: 0,
            fault_kind: None,
            result: ExecResult::Normal,
            defect_class: "memory_corruption".into(),
        };
        let script = diff_repro_script(&cfg, &[0x41, 0x42], &old_run, &new_run);
        assert!(script.contains("4142"));
        assert!(script.contains("--diff"));
        assert!(script.contains("fw_v2.bin"));
        assert!(script.contains("--expect-new-result normal"));
        assert!(script.contains("--expect-kind fetch_invalid"));
    }
}
