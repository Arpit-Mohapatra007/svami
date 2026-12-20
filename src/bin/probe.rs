//! Target-selection reconnaissance (read-only; NOT part of the pipeline).
//!
//! Usage:
//!   probe <firmware-image> [max_candidates]
//!   probe <old-firmware> --diff <new-firmware> [max_candidates]

use std::collections::BTreeSet;
use std::panic;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const DEFAULT_MAX: usize = 12;

/// Imports that mean the binary runs its own TCP accept loop.
const TCP_SERVER: [&str; 2] = ["accept", "listen"];
/// Datagram receive imports: recv sits close to the entry, no accept loop.
const DGRAM: [&str; 2] = ["recv", "recvfrom"];
/// Imports that mean the binary reads input from a file or descriptor, which
/// is what AFL++'s `@@` file argument can drive without a socket shim.
const FILE_READ: [&str; 6] = ["fopen", "fread", "fgets", "open", "read", "getline"];

struct Probe {
    path: String,
    harnessed: bool,
    reached_recv: bool,
    recv_calls: usize,
    recv_import: String,
    role: &'static str,
    afl_ready: &'static str,
    note: String,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() >= 3 && args[1] == "--diff" {
        let old_path = PathBuf::from(&args[0]);
        let new_path = PathBuf::from(&args[2]);
        let max = args
            .get(3)
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(DEFAULT_MAX);
        return probe_diff(&old_path, &new_path, max);
    }
    let Some(image_arg) = args.first() else {
        eprintln!("usage: probe <firmware-image> [max_candidates]");
        eprintln!("       probe <old-firmware> --diff <new-firmware> [max_candidates]");
        return ExitCode::FAILURE;
    };
    let max = args
        .get(1)
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(DEFAULT_MAX);

    let image_path = PathBuf::from(image_arg);
    if !image_path.is_file() {
        eprintln!("input firmware not found: {}", image_path.display());
        return ExitCode::FAILURE;
    }

    let run_dir = Path::new("run");
    let catalog = match ingest::run(&ingest::Config {
        image_path,
        workdir: run_dir.to_path_buf(),
    }) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("ingest failed: {err}");
            return ExitCode::FAILURE;
        }
    };

    let high: Vec<_> = catalog
        .candidates
        .iter()
        .filter(|c| c.tier == ingest::Tier::High)
        .take(max)
        .collect();

    println!(
        "Probing top {} of {} HIGH candidates (of {} total)\n",
        high.len(),
        catalog
            .candidates
            .iter()
            .filter(|c| c.tier == ingest::Tier::High)
            .count(),
        catalog.candidates.len()
    );

    let mut results = Vec::new();
    for cand in high {
        eprint!("  probing {} ... ", cand.path);
        let probe = probe_one(cand);
        eprintln!(
            "{}",
            if probe.harnessed {
                if probe.reached_recv {
                    "DDESS reaches recv"
                } else {
                    "fell back"
                }
            } else {
                "no harness"
            }
        );
        results.push(probe);
    }

    print_table(&results);
    recommend(&results);
    ExitCode::SUCCESS
}

/// Run the existing harness build for one candidate and read its DDESS report
/// plus an import-derived role. Wrapped so one bad candidate cannot abort the
/// sweep; the harness's own instruction ceilings bound the emulation.
fn probe_one(cand: &ingest::Candidate) -> Probe {
    let path = cand.path.clone();
    let protocol_magic = cand
        .signals
        .protocol_keywords_matched
        .first()
        .map(|s| s.as_bytes().to_vec());
    let source = cand.source_path.clone();

    let built = panic::catch_unwind(panic::AssertUnwindSafe(|| {
        let image = harness::Image::load(&source).ok()?;
        let boundaries = harness::recover_from_image(&image).ok()?;
        let model = harness::build_function_model(&image, &boundaries);
        let (role, afl_ready) = classify_role(&image);
        let harness =
            harness::construct_harness(&image, &model, &boundaries, protocol_magic.as_deref());
        Some((harness, role, afl_ready))
    }));

    match built {
        Ok(Some((Some(h), role, afl_ready))) => Probe {
            path,
            harnessed: true,
            reached_recv: h.ddess.reached_recv,
            recv_calls: h.ddess.discovery_recv_calls,
            recv_import: h.injection.recv_import.clone(),
            role,
            afl_ready,
            note: if h.ddess.reached_recv {
                "genuine frame".into()
            } else {
                h.ddess
                    .fallback_reason
                    .clone()
                    .unwrap_or_else(|| "fell back".into())
            },
        },
        Ok(Some((None, role, afl_ready))) => Probe {
            path,
            harnessed: false,
            reached_recv: false,
            recv_calls: 0,
            recv_import: "-".into(),
            role,
            afl_ready,
            note: "harness construction failed".into(),
        },
        Ok(None) => bad(path, "image/recover failed"),
        Err(_) => bad(path, "panicked during harness build"),
    }
}

fn bad(path: String, note: &str) -> Probe {
    Probe {
        path,
        harnessed: false,
        reached_recv: false,
        recv_calls: 0,
        recv_import: "-".into(),
        role: "unknown",
        afl_ready: "unknown",
        note: note.into(),
    }
}

/// Classify a binary's input seam from its resolved imports: a TCP accept loop,
/// a UDP datagram handler, or a file/descriptor parser. The role decides both
/// how far DDESS must travel to reach recv and whether AFL++'s file argument
/// can drive the same target without a socket shim.
fn classify_role(image: &harness::Image) -> (&'static str, &'static str) {
    let names: BTreeSet<&str> = image.imports.values().map(|s| s.as_str()).collect();
    let has = |set: &[&str]| set.iter().any(|n| names.contains(n));

    if has(&TCP_SERVER) {
        ("socket:TCP-accept-loop", "needs desock shim")
    } else if has(&DGRAM) {
        ("socket:UDP-datagram", "needs desock shim")
    } else if has(&FILE_READ) {
        ("file/fd-parser", "AFL @@ works")
    } else {
        ("unknown", "unknown")
    }
}

fn print_table(results: &[Probe]) {
    println!(
        "\n{:<24} {:>7} {:<22} {:<16} recv/note",
        "candidate", "DDESS", "role", "AFL baseline"
    );
    println!("{}", "-".repeat(96));
    for p in results {
        let ddess = if !p.harnessed {
            "n/a"
        } else if p.reached_recv {
            "REACH"
        } else {
            "fallbk"
        };
        let note = format!("recv_calls={} {}", p.recv_calls, trunc(&p.note, 24));
        println!(
            "{:<24} {:>7} {:<22} {:<16} {} ({})",
            trunc(&p.path, 24),
            ddess,
            p.role,
            p.afl_ready,
            p.recv_import,
            note,
        );
    }
}

/// Rank by what we actually need next: DDESS firing (a genuine-frame finding is
/// possible) and a file-driven seam (AFL++ baseline runs on the same target).
fn recommend(results: &[Probe]) {
    let mut ranked: Vec<(&Probe, i32)> = results
        .iter()
        .filter(|p| p.harnessed)
        .map(|p| {
            let mut s = 0;
            if p.reached_recv {
                s += 3;
            }
            if p.afl_ready == "AFL @@ works" {
                s += 2;
            }
            if p.role == "socket:UDP-datagram" {
                s += 1;
            }
            (p, s)
        })
        .collect();
    ranked.sort_by_key(|a| std::cmp::Reverse(a.1));

    println!("\nRecommended targets (DDESS fires and/or AFL++ can run the same binary):");
    if ranked.is_empty() {
        println!("  none harnessed — all candidates fell back or failed to build.");
        return;
    }
    for (p, score) in ranked.iter().take(3) {
        println!(
            "  [{}] {}  — DDESS {}, {}",
            score,
            p.path,
            if p.reached_recv {
                "reaches recv"
            } else {
                "falls back"
            },
            p.afl_ready,
        );
    }
}

fn trunc(s: &str, n: usize) -> String {
    if s.len() <= n {
        s.to_string()
    } else {
        format!("{}…", &s[..n.saturating_sub(1)])
    }
}

fn probe_diff(old_path: &Path, new_path: &Path, max: usize) -> ExitCode {
    if !old_path.is_file() || !new_path.is_file() {
        eprintln!("both firmware images must exist for --diff probe");
        return ExitCode::FAILURE;
    }
    let old_cat = match ingest::run(&ingest::Config {
        image_path: old_path.to_path_buf(),
        workdir: PathBuf::from("run/probe_old"),
    }) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("old ingest failed: {err}");
            return ExitCode::FAILURE;
        }
    };
    let new_cat = match ingest::run(&ingest::Config {
        image_path: new_path.to_path_buf(),
        workdir: PathBuf::from("run/probe_new"),
    }) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("new ingest failed: {err}");
            return ExitCode::FAILURE;
        }
    };
    let pairs = ingest::pair_catalogs(&old_cat, &new_cat);
    let modified: Vec<_> = pairs
        .iter()
        .filter(|p| p.status == ingest::PairStatus::Modified)
        .take(max)
        .collect();
    println!(
        "PatchDiff pairs: {} total, {} modified (showing up to {})\n",
        pairs.len(),
        pairs
            .iter()
            .filter(|p| p.status == ingest::PairStatus::Modified)
            .count(),
        modified.len()
    );
    for pair in modified {
        let (Some(oc), Some(nc)) = (&pair.old, &pair.new) else {
            continue;
        };
        let status = panic::catch_unwind(panic::AssertUnwindSafe(|| {
            let oi = harness::Image::load(&oc.source_path).ok()?;
            let ni = harness::Image::load(&nc.source_path).ok()?;
            let ob = harness::recover_from_image(&oi).ok()?;
            let nb = harness::recover_from_image(&ni).ok()?;
            let om = harness::build_function_model(&oi, &ob);
            let nm = harness::build_function_model(&ni, &nb);
            let (diff, _, _) = harness::diff_versions(&oi, &om, &ni, &nm);
            Some((diff.matched.len(), diff.modified_count))
        }));
        match status {
            Ok(Some((matched, changed))) => {
                println!(
                    "  {} <-> {}: matched={}, changed={}",
                    oc.path, nc.path, matched, changed
                );
            }
            _ => println!("  {} <-> {}: analysis failed", oc.path, nc.path),
        }
    }
    ExitCode::SUCCESS
}
