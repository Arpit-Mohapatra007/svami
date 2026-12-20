//! Cross-version candidate pairing for PatchDiff runs.
//!
//! Pairs candidates from an older firmware catalog with their counterparts in a
//! newer firmware catalog (exact device path first, then unique filename match
//! if relocated) and checks byte identity so unchanged binaries can be skipped.

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::catalog::Candidate;
use crate::{base_name, Catalog};

/// Relationship between a candidate binary across the old and new firmware.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairStatus {
    Modified,
    Identical,
    RemovedOnly,
    AddedOnly,
}

impl PairStatus {
    fn sort_rank(self) -> u8 {
        match self {
            PairStatus::Modified => 0,
            PairStatus::AddedOnly => 1,
            PairStatus::RemovedOnly => 2,
            PairStatus::Identical => 3,
        }
    }
}

/// One paired (or single-version unmatched) candidate entry across firmware versions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinaryPair {
    pub path: String,
    pub paired_path: String,
    pub status: PairStatus,
    pub priority_score: f64,
    pub match_reason: String,
    pub old: Option<Candidate>,
    pub new: Option<Candidate>,
}

/// Pair candidates from `old` and `new` catalogs and sort modified targets first
/// by priority score. Unchanged binaries are marked `Identical` so later stages
/// can skip fuzzing them while preserving full accounting.
pub fn pair_catalogs(old: &Catalog, new: &Catalog) -> Vec<BinaryPair> {
    let mut used_old: HashSet<usize> = HashSet::new();
    let mut used_new: HashSet<usize> = HashSet::new();
    let mut pairs: Vec<BinaryPair> = Vec::new();

    // Pass 1: exact device-path matches (preserving BusyBox applet identity).
    for (oi, oc) in old.candidates.iter().enumerate() {
        if let Some((ni, nc)) = new.candidates.iter().enumerate().find(|(ni, nc)| {
            !used_new.contains(ni) && nc.path == oc.path && nc.busybox_applet == oc.busybox_applet
        }) {
            used_old.insert(oi);
            used_new.insert(ni);
            pairs.push(make_pair(oc, nc, "exact_path"));
        }
    }

    // Pass 2: relocated binaries sharing the same basename and applet status.
    for (oi, oc) in old.candidates.iter().enumerate() {
        if used_old.contains(&oi) {
            continue;
        }
        let obase = base_name(&oc.path);
        let best = new
            .candidates
            .iter()
            .enumerate()
            .filter(|(ni, nc)| {
                !used_new.contains(ni)
                    && base_name(&nc.path) == obase
                    && nc.busybox_applet == oc.busybox_applet
            })
            .max_by_key(|(_, nc)| signal_overlap(oc, nc));
        if let Some((ni, nc)) = best {
            used_old.insert(oi);
            used_new.insert(ni);
            pairs.push(make_pair(oc, nc, "basename_relocated"));
        }
    }

    // Unmatched old and new candidates.
    for (oi, oc) in old.candidates.iter().enumerate() {
        if !used_old.contains(&oi) {
            pairs.push(BinaryPair {
                path: oc.path.clone(),
                paired_path: String::new(),
                status: PairStatus::RemovedOnly,
                priority_score: oc.score,
                match_reason: "removed_in_new".to_string(),
                old: Some(oc.clone()),
                new: None,
            });
        }
    }
    for (ni, nc) in new.candidates.iter().enumerate() {
        if !used_new.contains(&ni) {
            pairs.push(BinaryPair {
                path: nc.path.clone(),
                paired_path: nc.path.clone(),
                status: PairStatus::AddedOnly,
                priority_score: nc.score,
                match_reason: "added_in_new".to_string(),
                old: None,
                new: Some(nc.clone()),
            });
        }
    }

    pairs.sort_by(|a, b| {
        a.status
            .sort_rank()
            .cmp(&b.status.sort_rank())
            .then(
                b.priority_score
                    .partial_cmp(&a.priority_score)
                    .unwrap_or(std::cmp::Ordering::Equal),
            )
            .then(a.path.cmp(&b.path))
    });
    pairs
}

/// Serialise paired catalogs to pretty JSON for `01_ingest_pairs.json`.
pub fn pairs_to_json(pairs: &[BinaryPair]) -> serde_json::Result<String> {
    serde_json::to_string_pretty(pairs)
}

fn make_pair(oc: &Candidate, nc: &Candidate, reason: &str) -> BinaryPair {
    let identical =
        oc.busybox_applet == nc.busybox_applet && files_identical(&oc.source_path, &nc.source_path);
    BinaryPair {
        path: oc.path.clone(),
        paired_path: nc.path.clone(),
        status: if identical {
            PairStatus::Identical
        } else {
            PairStatus::Modified
        },
        priority_score: oc.score.max(nc.score),
        match_reason: reason.to_string(),
        old: Some(oc.clone()),
        new: Some(nc.clone()),
    }
}

fn signal_overlap(a: &Candidate, b: &Candidate) -> usize {
    let set_a: BTreeSet<&str> = a
        .signals
        .imported_syscalls
        .iter()
        .chain(a.signals.protocol_keywords_matched.iter())
        .map(String::as_str)
        .collect();
    let set_b: BTreeSet<&str> = b
        .signals
        .imported_syscalls
        .iter()
        .chain(b.signals.protocol_keywords_matched.iter())
        .map(String::as_str)
        .collect();
    set_a.intersection(&set_b).count()
}

/// True only when both files exist on disk and are byte-for-byte identical.
fn files_identical(a: &Path, b: &Path) -> bool {
    let (Ok(ma), Ok(mb)) = (fs::metadata(a), fs::metadata(b)) else {
        return false;
    };
    if !ma.is_file() || !mb.is_file() || ma.len() != mb.len() {
        return false;
    }
    match (fs::read(a), fs::read(b)) {
        (Ok(ba), Ok(bb)) => ba == bb,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{Signals, Tier};
    use crate::{Architecture, ReservedFields};
    use std::path::PathBuf;

    fn cand(path: &str, score: f64, source: PathBuf, applet: Option<&str>) -> Candidate {
        Candidate {
            path: path.to_string(),
            tier: if score >= 6.0 { Tier::High } else { Tier::Mid },
            score,
            signals: Signals {
                imported_syscalls: vec!["recv".to_string()],
                init_script_port_binding: None,
                protocol_keywords_matched: vec!["HTTP/1.".to_string()],
                stripped: true,
            },
            busybox_applet: applet.map(str::to_string),
            source_path: source,
        }
    }

    fn catalog_with(name: &str, candidates: Vec<Candidate>) -> Catalog {
        Catalog {
            reserved: ReservedFields {
                input_file_name: name.to_string(),
                architecture: Architecture::Arm,
                available_cores: 1,
            },
            candidates,
            dropped: Vec::new(),
        }
    }

    #[test]
    fn pairs_identical_modified_relocated_and_unmatched_candidates() {
        let dir = std::env::temp_dir().join("svami_ingest_pair_test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let same_a = dir.join("same_a.elf");
        let same_b = dir.join("same_b.elf");
        let old_mod = dir.join("old_mod.elf");
        let new_mod = dir.join("new_mod.elf");
        fs::write(&same_a, b"ELF_SAME").unwrap();
        fs::write(&same_b, b"ELF_SAME").unwrap();
        fs::write(&old_mod, b"ELF_OLD_V1").unwrap();
        fs::write(&new_mod, b"ELF_NEW_V2").unwrap();

        let old_cat = catalog_with(
            "fw_v1.bin",
            vec![
                cand("/bin/unchanged", 7.0, same_a, None),
                cand("/bin/l2tpd", 8.0, old_mod.clone(), None),
                cand("/bin/old_only", 4.0, old_mod, None),
            ],
        );
        let new_cat = catalog_with(
            "fw_v2.bin",
            vec![
                cand("/bin/unchanged", 7.0, same_b, None),
                cand("/usr/sbin/l2tpd", 8.5, new_mod.clone(), None),
                cand("/bin/new_only", 5.0, new_mod, None),
            ],
        );

        let pairs = pair_catalogs(&old_cat, &new_cat);
        assert_eq!(pairs.len(), 4);
        assert_eq!(pairs[0].path, "/bin/l2tpd");
        assert_eq!(pairs[0].paired_path, "/usr/sbin/l2tpd");
        assert_eq!(pairs[0].status, PairStatus::Modified);
        assert_eq!(pairs[0].match_reason, "basename_relocated");

        let added = pairs
            .iter()
            .find(|p| p.path == "/bin/new_only")
            .expect("added");
        assert_eq!(added.status, PairStatus::AddedOnly);

        let removed = pairs
            .iter()
            .find(|p| p.path == "/bin/old_only")
            .expect("removed");
        assert_eq!(removed.status, PairStatus::RemovedOnly);

        let unchanged = pairs
            .iter()
            .find(|p| p.path == "/bin/unchanged")
            .expect("unchanged");
        assert_eq!(unchanged.status, PairStatus::Identical);

        let _ = fs::remove_dir_all(&dir);
    }
}
