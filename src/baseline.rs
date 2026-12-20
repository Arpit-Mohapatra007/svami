//! The AFL++ baseline — an analytically-separate comparison step, not part of
//! SVAMI's pipeline. After the pipeline finishes a candidate, this fuzzes the
//! same unmodified candidate binary from the extracted rootfs with AFL++ in
//! QEMU mode, using the same seeds, a fixed time budget, and a fixed seed. None
//! of SVAMI's harness, snapshot, or CCU code is involved. Its only product is a
//! single comparison line, read straight from both tools' own numbers. The run
//! is tool-gated: if AFL++ cannot execute the target (for example its QEMU mode
//! is not built for this CPU), the baseline is reported unavailable, with the
//! reason, rather than fabricated.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;

const AFL_FUZZ: &str = "../AFLplusplus/afl-fuzz";
const OUTPUT_AFL: &str = "../output_afl";
/// The desock shim's source and prebuilt-artifact paths, both inside svami/
/// (constraint 2). The shim converts a network daemon's socket calls to
/// stdin, matching the organizer's stated baseline methodology ("socket
/// converted to stdin") -- without it, AFL++ in file-mode against a daemon
/// that reads from a socket it never opens for real shows flat, near-zero
/// new-paths regardless of the target, because the fuzzed bytes never reach
/// the program's input-handling code at all.
const DESOCK_SRC: &str = "scripts/baseline/desock.c";
const DESOCK_SO: &str = "scripts/baseline/desock_arm.so";
/// Fixed wall-clock budget for the baseline run, in seconds.
pub const BUDGET_SECS: u64 = 300;
/// Fixed AFL++ RNG seed, for as-reproducible-as-AFL++-gets behaviour.
const AFL_SEED: &str = "1";
/// Attempts per candidate. A QEMU-mode fork-server handshake can fail
/// transiently under host load (e.g. several AFL++ campaigns run back-to-back
/// in one sweep); retry once before reporting the candidate unavailable.
const ATTEMPTS: u32 = 2;

pub struct BaselineStats {
    pub available: bool,
    pub execs_per_sec: f64,
    pub findings: u64,
    /// AFL++'s corpus size at the end; growth beyond the seeds is how many new
    /// coverage paths it discovered during the run.
    pub corpus: u64,
    pub note: String,
}

/// Run the AFL++ baseline against `candidate_real_path`, writing under
/// ../output_afl/<candidate_name>/. Returns the parsed stats, or an
/// unavailable result carrying the reason when AFL++ could not run the target.
pub fn run_afl_baseline(
    candidate_real_path: &Path,
    candidate_rootfs_path: &str,
    candidate_name: &str,
    architecture: &str,
    seeds: &[Vec<u8>],
) -> BaselineStats {
    let base = PathBuf::from(OUTPUT_AFL).join(candidate_name);
    let in_dir = base.join("in");
    let out_dir = base.join("out");

    if !Path::new(AFL_FUZZ).exists() {
        return unavailable("afl-fuzz not found at ../AFLplusplus/afl-fuzz");
    }
    if let Err(e) = prepare_seeds(&in_dir, seeds) {
        return unavailable(&format!("could not stage seeds: {e}"));
    }

    // Desock the target so AFL++ actually drives it past its socket layer,
    // matching the organizer's stated methodology, instead of file-mode
    // fuzzing that a socket daemon never reads from. Only built for ARM
    // today (the shim is ARM-EABI raw syscalls); any other architecture, or
    // a missing cross-compiler, falls back to the prior file-mode behaviour
    // unchanged rather than failing the baseline outright.
    let desock = if architecture.eq_ignore_ascii_case("ARM") {
        ensure_desock_built()
    } else {
        None
    };
    let shim_root = desock.as_ref().and_then(|so| {
        let real_root = rootfs_root(candidate_real_path, candidate_rootfs_path);
        let shim_dir = base.join("shimroot");
        build_shim_root(&real_root, &shim_dir, so).ok().map(|_| {
            let candidate_in_shim = shim_dir.join(candidate_rootfs_path.trim_start_matches('/'));
            (shim_dir, candidate_in_shim)
        })
    });

    let mut result = unavailable("afl-fuzz did not run");
    for attempt in 1..=ATTEMPTS {
        result = run_once(
            candidate_real_path,
            candidate_rootfs_path,
            &base,
            &in_dir,
            &out_dir,
            attempt,
            shim_root.as_ref(),
        );
        if result.available {
            break;
        }
    }
    result
}

/// Build (or rebuild if the source changed) the desock shim. `None` when the
/// source is absent or the ARM cross-compiler is not installed -- tool-gated
/// the same way the rest of this module degrades, never a hard failure.
fn ensure_desock_built() -> Option<PathBuf> {
    let src = Path::new(DESOCK_SRC);
    let so = Path::new(DESOCK_SO);
    if !src.exists() {
        return None;
    }
    let stale = match (
        fs::metadata(so).and_then(|m| m.modified()),
        fs::metadata(src).and_then(|m| m.modified()),
    ) {
        (Ok(so_t), Ok(src_t)) => src_t > so_t,
        _ => true,
    };
    if stale {
        let status = Command::new("arm-linux-gnueabi-gcc")
            .args([
                "-shared",
                "-fPIC",
                "-nostdlib",
                "-ffreestanding",
                "-Os",
                "-fno-stack-protector",
                "-Wl,--hash-style=sysv",
                "-o",
            ])
            .arg(so)
            .arg(src)
            .status();
        if !matches!(status, Ok(s) if s.success()) {
            return None;
        }
    }
    Some(so.to_path_buf())
}

/// A non-destructive overlay of the extracted rootfs: every top-level entry
/// symlinked through, except lib/, which is rebuilt as a real directory of
/// symlinks to every real library plus the desock shim. QEMU_LD_PREFIX then
/// points at this overlay instead of the shared extraction tree, so the
/// baseline never writes into run/extract/ (constraint 2: read the extracted
/// candidate, write only under ../output_afl/<candidate>/).
fn build_shim_root(real_root: &Path, shim_dir: &Path, desock_so: &Path) -> std::io::Result<()> {
    // Symlink targets must be absolute: a relative target resolves against
    // the symlink's own directory, not the process's cwd, and shim_dir lives
    // several levels away from real_root.
    let real_root = fs::canonicalize(real_root)?;
    let _ = fs::remove_dir_all(shim_dir);
    fs::create_dir_all(shim_dir)?;
    for entry in fs::read_dir(&real_root)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == "lib" {
            let shim_lib = shim_dir.join("lib");
            fs::create_dir_all(&shim_lib)?;
            for lib_entry in fs::read_dir(entry.path())? {
                let lib_entry = lib_entry?;
                let _ = symlink(lib_entry.path(), shim_lib.join(lib_entry.file_name()));
            }
            fs::copy(desock_so, shim_lib.join("desock_arm.so"))?;
        } else {
            let _ = symlink(entry.path(), shim_dir.join(&name));
        }
    }
    Ok(())
}

/// One AFL++ attempt: fresh output directory, run, read `fuzzer_stats`. The
/// raw run output is written to `<base>/afl_run_attempt<N>.log` for diagnosis —
/// an intermediate file under the already-authorized output_afl path, deleted
/// by the normal post-test cleanup (CLAUDE.md rule 6), not committed.
fn run_once(
    candidate_real_path: &Path,
    candidate_rootfs_path: &str,
    base: &Path,
    in_dir: &Path,
    out_dir: &Path,
    attempt: u32,
    shim_root: Option<&(PathBuf, PathBuf)>,
) -> BaselineStats {
    // AFL++ refuses a non-empty output directory, so start it fresh each run.
    let _ = fs::remove_dir_all(out_dir);
    let _ = fs::create_dir_all(out_dir);

    // AFL++ in QEMU mode (-Q). The time budget is BUDGET_SECS by default,
    // overridable with SVAMI_AFL_BUDGET so a multi-candidate sweep stays quick.
    let budget = std::env::var("SVAMI_AFL_BUDGET")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(BUDGET_SECS);
    let mut cmd = Command::new(AFL_FUZZ);
    cmd.args([
        "-Q",
        "-i",
        in_dir.to_str().unwrap_or("in"),
        "-o",
        out_dir.to_str().unwrap_or("out"),
        "-V",
        &budget.to_string(),
        "-s",
        AFL_SEED,
        "--",
    ]);
    match shim_root {
        Some((shim_dir, candidate_in_shim)) => {
            // Desocked: stdin mode (no @@) so AFL writes mutated bytes to the
            // target's stdin, which the shim's recv()/recvfrom() read from.
            // LD_PRELOAD is set as a GUEST-only env var via QEMU_SET_ENV,
            // never the host's own -- the host's dynamically linked
            // afl-qemu-trace would otherwise try to preload the 32-bit .so
            // into itself and fail with a wrong-ELF-class error.
            cmd.arg(candidate_in_shim)
                .env("QEMU_LD_PREFIX", shim_dir)
                .env("QEMU_SET_ENV", "LD_PRELOAD=/lib/desock_arm.so");
        }
        None => {
            cmd.arg(candidate_real_path).arg("@@").env(
                "QEMU_LD_PREFIX",
                rootfs_root(candidate_real_path, candidate_rootfs_path),
            );
        }
    }
    let run = cmd
        .env("AFL_SKIP_CPUFREQ", "1")
        .env("AFL_NO_AFFINITY", "1")
        .env("AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES", "1")
        .env("AFL_BENCH_UNTIL_CRASH", "0")
        .env("AFL_SKIP_BIN_CHECK", "1")
        .output();

    // AFL++ prints its abort reason on stdout or stderr depending on the build.
    let stderr = match &run {
        Ok(o) => format!(
            "{}\n{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
        Err(e) => return unavailable(&format!("could not launch afl-fuzz: {e}")),
    };
    let _ = fs::write(base.join(format!("afl_run_attempt{attempt}.log")), &stderr);

    // AFL++ writes its stats under <out>/default/fuzzer_stats.
    let stats_path = out_dir.join("default").join("fuzzer_stats");
    match fs::read_to_string(&stats_path) {
        Ok(text) => parse_stats(&text),
        Err(_) => unavailable(&format!(
            "no fuzzer_stats produced on attempt {attempt} ({})",
            last_reason(&stderr)
        )),
    }
}

/// The extracted rootfs root: the candidate's real path minus its in-rootfs
/// path. QEMU needs it as the library prefix for dynamically linked targets.
fn rootfs_root(real_path: &Path, rootfs_path: &str) -> PathBuf {
    let real = real_path.to_string_lossy();
    let root = real.strip_suffix(rootfs_path).unwrap_or(&real);
    PathBuf::from(root)
}

fn prepare_seeds(in_dir: &Path, seeds: &[Vec<u8>]) -> std::io::Result<()> {
    fs::create_dir_all(in_dir)?;
    let mut wrote = false;
    for (i, seed) in seeds.iter().enumerate() {
        // AFL++ ignores empty seeds; give each at least one byte.
        let bytes: &[u8] = if seed.is_empty() { b"\0" } else { seed };
        fs::write(in_dir.join(format!("seed_{i}")), bytes)?;
        wrote = true;
    }
    if !wrote {
        fs::write(in_dir.join("seed_0"), b"\0")?;
    }
    Ok(())
}

/// Pull `execs_per_sec` and the crash count straight from AFL++'s own
/// fuzzer_stats; no interpretation.
fn parse_stats(text: &str) -> BaselineStats {
    let mut execs_per_sec = 0.0;
    let mut findings = 0u64;
    let mut corpus = 0u64;
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        match key {
            "execs_per_sec" => execs_per_sec = value.parse().unwrap_or(0.0),
            "saved_crashes" | "unique_crashes" => findings = value.parse().unwrap_or(0),
            "corpus_count" => corpus = value.parse().unwrap_or(0),
            _ => {}
        }
    }
    BaselineStats {
        available: true,
        execs_per_sec,
        findings,
        corpus,
        note: String::new(),
    }
}

fn unavailable(reason: &str) -> BaselineStats {
    BaselineStats {
        available: false,
        execs_per_sec: 0.0,
        findings: 0,
        corpus: 0,
        note: reason.to_string(),
    }
}

/// The most telling one-line reason from AFL++'s stderr, for the unavailable
/// note (AFL++ prints a `PROGRAM ABORT : <reason>` line on failure).
fn last_reason(stderr: &str) -> String {
    for line in stderr.lines().rev() {
        if let Some(idx) = line.find("PROGRAM ABORT :") {
            let msg = strip_ansi(&line[idx + "PROGRAM ABORT :".len()..]);
            let msg = msg.trim();
            if !msg.is_empty() {
                return msg.to_string();
            }
        }
    }
    "afl-fuzz did not start".to_string()
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            // Skip a CSI escape sequence up to its final letter.
            while let Some(&n) = chars.peek() {
                chars.next();
                if n.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// The comparison line placed in the report. The honest axis is reachability:
/// SVAMI's parser-edge count is coverage reached past recv, inside the service's
/// own input parser; AFL++'s new-paths is how much coverage it discovered beyond
/// the seeds (near zero on a socket daemon it cannot drive past startup).
/// Throughput and findings are each tool's own numbers, no interpretation.
pub fn comparison_line(
    svami_execs_per_sec: u64,
    svami_parser_edges: u64,
    svami_findings: usize,
    seed_count: usize,
    afl: &BaselineStats,
) -> String {
    let afl_part = if afl.available {
        let new_paths = afl.corpus.saturating_sub(seed_count as u64);
        format!(
            "{} new-paths, {:.0}/s, {} finds",
            new_paths, afl.execs_per_sec, afl.findings
        )
    } else {
        format!("unavailable ({})", afl.note)
    };
    format!(
        "Baseline  SVAMI: {} parser-edges, {}/s, {} finds | AFL++: {}",
        svami_parser_edges, svami_execs_per_sec, svami_findings, afl_part
    )
}
