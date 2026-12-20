//! Read-only polling of the pipeline's own directories. Never writes
//! anything. `run/` is the pipeline's gitignored intermediate working dir
//! (kept alive across the whole dashboard session only because we launch
//! the pipeline with `--keep-run`); `output/` holds the final deliverables.
//! `output_afl/` holds the *separate*, standalone AFL++ baseline's own
//! fuzzer_stats — read here only to compute C2/C3, never written to.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::schemas::*;

#[derive(Debug, Default, Clone)]
#[allow(dead_code)]
pub struct CandidateRun {
    pub dir_name: String,
    pub harness: Option<HarnessOutput>,
    pub generate: Option<GenerateOutput>,
    pub observe: Option<ObserveOutput>,
    pub triage: Option<TriageOutput>,
    /// Corpus file count in this candidate's run dir — the best "it's alive"
    /// signal while Stage 3 is still running and 03_generate.json hasn't
    /// been written yet.
    pub corpus_files: usize,
    pub coverage_bytes: u64,
    /// The standalone AFL++ baseline's own fuzzer_stats for this candidate,
    /// if that baseline has actually been run (scripts/baseline/
    /// run_standalone_afl*.sh). None, not a guess, when it hasn't.
    pub afl_baseline: Option<AflBaselineStats>,
}

/// A small subset of AFL++'s `out/default/fuzzer_stats` (plain `key : value`
/// text, not JSON — AFL++'s own format, parsed here, never written to).
#[derive(Debug, Default, Clone)]
#[allow(dead_code)]
pub struct AflBaselineStats {
    pub execs_done: u64,
    pub execs_per_sec: f64,
    pub run_time_secs: u64,
    pub saved_crashes: u64,
    pub saved_hangs: u64,
}

#[derive(Debug, Default, Clone)]
pub struct DiskSnapshot {
    pub catalog: Option<Catalog>,
    pub candidates: BTreeMap<String, CandidateRun>,
    pub deliverables: Vec<Deliverable>,
    /// Only set while Stage 1 is still running (before `01_ingest.json`
    /// exists) — unblob pours extracted files onto disk under `run/extract`
    /// well before the pipeline's own code finishes walking and scoring
    /// them, so this is the only live signal Stage 1 has to show at all.
    pub extracting: Option<ExtractProgress>,
}

#[derive(Debug, Default, Clone)]
pub struct ExtractProgress {
    pub file_count: usize,
    pub capped: bool,
    /// Most-recently-written files first, basenames only.
    pub recent: Vec<String>,
}

/// Not yet surfaced in the story feed (the ReportComplete stdout line
/// already covers it); kept for a future "deliverable confirmed on disk"
/// line that cross-checks stdout against the actual output/ directory.
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct Deliverable {
    pub name: String,
    pub report_pdf: Option<(PathBuf, u64)>,
    pub corpus_count: usize,
    pub repro_count: usize,
}

/// `path.to_string()`-safe sanitize matching `src/main.rs`'s own
/// `sanitize()` is not needed here: we just walk whatever directories
/// `run/` actually contains rather than recomputing the name.
pub fn scan(svami_dir: &Path, output_dir: &Path, output_afl_dir: &Path) -> DiskSnapshot {
    let run_dir = svami_dir.join("run");
    let mut snap = DiskSnapshot {
        catalog: read_json(&run_dir.join("01_ingest.json")),
        ..Default::default()
    };

    if snap.catalog.is_none() {
        snap.extracting = Some(scan_extract_progress(&run_dir.join("extract")));
    }

    if let Ok(entries) = fs::read_dir(&run_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let dir_name = entry.file_name().to_string_lossy().into_owned();
            if dir_name == "snapshots" {
                continue;
            }
            let mut cand = CandidateRun {
                dir_name: dir_name.clone(),
                ..Default::default()
            };
            cand.harness = read_json(&path.join("02_harness.json"));
            cand.generate = read_json(&path.join("03_generate.json"));
            cand.observe = read_json(&path.join("04_observe.json"));
            cand.triage = read_json(&path.join("05_triage.json"));
            cand.corpus_files = count_files(&path.join("corpus"));
            cand.coverage_bytes = dir_size(&path.join("coverage"));

            // The baseline script may key its own ../output_afl/<x>/ folder
            // either by this same run/<dir_name> or by the bare binary
            // basename (e.g. "l2tpd") — try both rather than assume one.
            let basename = cand
                .harness
                .as_ref()
                .map(|h| {
                    h.candidate_binary
                        .rsplit('/')
                        .next()
                        .unwrap_or(&h.candidate_binary)
                        .to_string()
                })
                .unwrap_or_else(|| dir_name.clone());
            cand.afl_baseline = find_afl_stats(output_afl_dir, &dir_name, &basename);

            snap.candidates.insert(dir_name, cand);
        }
    }

    if let Ok(entries) = fs::read_dir(output_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let report_pdf = fs::read_dir(&path)
                .ok()
                .and_then(|it| {
                    it.flatten().find(|e| {
                        e.path()
                            .extension()
                            .map(|ext| ext == "pdf")
                            .unwrap_or(false)
                    })
                })
                .map(|e| {
                    let len = e.metadata().map(|m| m.len()).unwrap_or(0);
                    (e.path(), len)
                });
            snap.deliverables.push(Deliverable {
                name,
                report_pdf,
                corpus_count: count_files(&path.join("corpus")),
                repro_count: count_files(&path.join("repro")),
            });
        }
    }

    snap
}

/// Tries `<output_afl_dir>/<candidate_dir>/out/default/fuzzer_stats` for
/// each of a couple of plausible directory-naming conventions. Returns None
/// (not a zeroed struct) when nothing is found, so the caller can show "–"
/// honestly instead of a fabricated zero.
fn find_afl_stats(
    output_afl_dir: &Path,
    dir_name: &str,
    basename: &str,
) -> Option<AflBaselineStats> {
    for candidate_dir in [dir_name, basename] {
        let stats_path = output_afl_dir
            .join(candidate_dir)
            .join("out")
            .join("default")
            .join("fuzzer_stats");
        if let Some(s) = read_afl_stats(&stats_path) {
            return Some(s);
        }
    }
    None
}

/// AFL++'s own `fuzzer_stats` format: one `key   : value` pair per line,
/// plain text, not JSON. Unknown/missing keys default to 0 rather than
/// failing the whole parse — a partially-written stats file (baseline
/// still running) still yields whatever fields are already there.
fn read_afl_stats(path: &Path) -> Option<AflBaselineStats> {
    let text = fs::read_to_string(path).ok()?;
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    let get_u64 = |k: &str| map.get(k).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    let get_f64 = |k: &str| {
        map.get(k)
            .and_then(|v| v.parse::<f64>().ok())
            .unwrap_or(0.0)
    };
    Some(AflBaselineStats {
        execs_done: get_u64("execs_done"),
        execs_per_sec: get_f64("execs_per_sec"),
        run_time_secs: get_u64("run_time"),
        saved_crashes: get_u64("saved_crashes"),
        saved_hangs: get_u64("saved_hangs"),
    })
}

/// Walks `run/extract` (unblob's output tree, growing live while Stage 1
/// runs) and returns a total file count plus the most-recently-written few,
/// for a "files pouring in" display. Bounded at `CAP` files visited so a
/// huge or deeply nested firmware image can't make every poll tick expensive.
fn scan_extract_progress(dir: &Path) -> ExtractProgress {
    const CAP: usize = 20_000;
    let mut files: Vec<(PathBuf, SystemTime)> = Vec::new();
    let mut stack: Vec<PathBuf> = vec![dir.to_path_buf()];
    let mut capped = false;

    while let Some(d) = stack.pop() {
        let Ok(entries) = fs::read_dir(&d) else {
            continue;
        };
        for entry in entries.flatten() {
            if files.len() >= CAP {
                capped = true;
                break;
            }
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                let mtime = entry
                    .metadata()
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .unwrap_or(SystemTime::UNIX_EPOCH);
                files.push((path, mtime));
            }
        }
        if capped {
            break;
        }
    }

    files.sort_by_key(|f| std::cmp::Reverse(f.1));
    let recent = files
        .iter()
        .take(6)
        .map(|(p, _)| {
            p.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
        })
        .collect();

    ExtractProgress {
        file_count: files.len(),
        capped,
        recent,
    }
}

fn read_json<T: for<'de> serde::Deserialize<'de>>(path: &Path) -> Option<T> {
    let bytes = fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn count_files(dir: &Path) -> usize {
    fs::read_dir(dir)
        .map(|it| it.flatten().filter(|e| e.path().is_file()).count())
        .unwrap_or(0)
}

fn dir_size(dir: &Path) -> u64 {
    fs::read_dir(dir)
        .map(|it| {
            it.flatten()
                .filter_map(|e| e.metadata().ok())
                .map(|m| m.len())
                .sum()
        })
        .unwrap_or(0)
}

/// mtime of a path, for staleness/"still active" display; not currently
/// rendered but kept small and cheap for a future activity-heartbeat.
#[allow(dead_code)]
pub fn mtime(path: &Path) -> Option<SystemTime> {
    fs::metadata(path).ok().and_then(|m| m.modified().ok())
}
