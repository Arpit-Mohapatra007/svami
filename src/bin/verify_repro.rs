//! Reproduction replayer.
//!
//! Rebuilds the exact same harness Stage 2 would build for one candidate
//! (same construct_harness call main.rs makes), then replays a given raw
//! input directly through the same FuzzExecutor Stage 3 uses, and prints the
//! real fault info Unicorn reports -- independent of, and not trusting, any
//! JSON/PDF the pipeline already wrote for that run.
//!
//! This is the mechanism every generated repro/*.sh script in a deliverable
//! directory shells out to, so "run the script" is a real replay and not a
//! description of one. It changes no pipeline analysis behaviour -- it only
//! re-runs the same deterministic construction and execution Stages 2 and 3
//! already perform, on demand, for one candidate and one input.
//!
//! Usage:
//!   verify_repro <firmware-image> <candidate-path> <input-file>
//!       [--expect-kind <write_oob|read_oob|fetch_invalid>] [--expect-pc <hex>]
//!       [--expect-signal <canary|uaf|double_free|format_string|oob_read|sink>]
//!
//! Without --expect-*, it just reports what happened (exit 0).
//! With --expect-kind/--expect-pc, it exits 0 only if the replay reproduces
//! that exact fault kind and PC (PASS), and non-zero otherwise (MISMATCH /
//! NO FAULT). With --expect-signal, it exits 0 only if the named non-fault
//! structural oracle (triage::non_fault_signal_name's own vocabulary --
//! kept in sync by hand, not by a shared crate, since harness/triage/this
//! binary are deliberately separate compilation units) is set on replay,
//! and non-zero otherwise -- the non-crash counterpart of --expect-kind,
//! so a canary/UAF/double-free/format-string/OOB-read/sink finding can be
//! independently re-confirmed too, not just reported.

use std::path::PathBuf;

struct Args {
    image: String,
    candidate: String,
    input: String,
    expect_kind: Option<String>,
    expect_pc: Option<u64>,
    expect_signal: Option<String>,
}

fn usage() -> ! {
    eprintln!(
        "usage: verify_repro <image> <candidate-path> <input-file> \
         [--expect-kind <kind>] [--expect-pc <hex>] [--expect-signal <name>]"
    );
    std::process::exit(2);
}

fn parse_args() -> Args {
    let mut rest = std::env::args().skip(1);
    let image = rest.next().unwrap_or_else(|| usage());
    let candidate = rest.next().unwrap_or_else(|| usage());
    let input = rest.next().unwrap_or_else(|| usage());
    let mut expect_kind = None;
    let mut expect_pc = None;
    let mut expect_signal = None;
    while let Some(flag) = rest.next() {
        match flag.as_str() {
            "--expect-kind" => expect_kind = Some(rest.next().unwrap_or_else(|| usage())),
            "--expect-pc" => {
                let v = rest.next().unwrap_or_else(|| usage());
                let v = v.trim_start_matches("0x");
                expect_pc = Some(u64::from_str_radix(v, 16).unwrap_or_else(|_| usage()));
            }
            "--expect-signal" => expect_signal = Some(rest.next().unwrap_or_else(|| usage())),
            _ => usage(),
        }
    }
    Args {
        image,
        candidate,
        input,
        expect_kind,
        expect_pc,
        expect_signal,
    }
}

/// True if the named non-fault oracle (verify_repro's own small vocabulary,
/// matching triage::non_fault_signal_name) is set on this outcome.
fn signal_is_set(name: &str, outcome: &harness::ExecOutcome) -> Option<bool> {
    match name {
        "canary" => Some(outcome.canary_corrupted),
        "uaf" => Some(outcome.uaf_detected),
        "double_free" => Some(outcome.double_free_detected),
        "format_string" => Some(outcome.format_string_detected),
        "oob_read" => Some(outcome.oob_read_detected),
        "sink" => Some(outcome.sink_detected),
        _ => None,
    }
}

fn main() {
    let args = parse_args();

    let run_dir = PathBuf::from("run_verify");
    let catalog = ingest::run(&ingest::Config {
        image_path: PathBuf::from(&args.image),
        workdir: run_dir.clone(),
    })
    .expect("stage 1 (ingest) failed");

    let cand = catalog
        .candidates
        .iter()
        .find(|c| c.path == args.candidate || c.path.ends_with(args.candidate.as_str()))
        .unwrap_or_else(|| {
            panic!(
                "candidate matching '{}' not found in catalog",
                args.candidate
            )
        });
    println!("candidate: {} (tier {:?})", cand.path, cand.tier);

    let image = harness::Image::load(&cand.source_path).expect("load image");
    let boundaries = harness::recover_from_image(&image).expect("function recovery");
    let model = harness::build_function_model(&image, &boundaries);
    let protocol_magic = cand
        .signals
        .protocol_keywords_matched
        .first()
        .map(|s| s.as_bytes().to_vec());

    let h = harness::construct_harness(&image, &model, &boundaries, protocol_magic.as_deref())
        .expect("harness construction failed");
    if h.ddess.fell_back {
        panic!("DDESS fell back -- no genuine entry state, nothing to verify");
    }
    println!(
        "harness @ {:#010x} (depth {}): DDESS reached recv; {} snapshot regions, validation {}",
        h.ccu.isf,
        h.final_depth,
        h.snapshot.snapshot.regions.len(),
        if h.validation.accepted { "ok" } else { "weak" },
    );

    let cov_range = ccu_address_span(&model, &h.ccu);
    let bytes =
        std::fs::read(&args.input).unwrap_or_else(|e| panic!("reading {}: {e}", args.input));

    let mut exec = harness::FuzzExecutor::new(
        &image,
        &h.snapshot.snapshot,
        cov_range,
        Some(h.injection.recv_site),
    )
    .expect("executor construction failed");
    let outcome = exec.run(&bytes);
    println!(
        "--- {} ({} bytes) ---\n  result: {:?}\n  blocks touched: {}\n  exec_time_us: {}",
        args.input,
        bytes.len(),
        outcome.result,
        outcome.blocks,
        outcome.exec_time_us,
    );
    println!(
        "  signals: canary={} uaf={} double_free={} format_string={} oob_read={} sink={}",
        outcome.canary_corrupted,
        outcome.uaf_detected,
        outcome.double_free_detected,
        outcome.format_string_detected,
        outcome.oob_read_detected,
        outcome.sink_detected,
    );

    let _ = std::fs::remove_dir_all(&run_dir);

    if let Some(name) = &args.expect_signal {
        match signal_is_set(name, &outcome) {
            Some(true) => {
                println!("RESULT: PASS -- replay reproduces the reported {name} signal.");
                std::process::exit(0);
            }
            Some(false) => {
                println!("RESULT: MISMATCH -- expected signal={name}, replay did not set it.");
                std::process::exit(1);
            }
            None => {
                eprintln!("unknown --expect-signal '{name}'");
                std::process::exit(2);
            }
        }
    }

    match (&args.expect_kind, outcome.fault) {
        (None, Some(f)) => {
            println!(
                "  FAULT: kind={} pc={:#010x} addr={:#010x}",
                f.kind.as_str(),
                f.pc,
                f.addr
            );
            std::process::exit(0);
        }
        (None, None) => {
            println!("  FAULT: none");
            std::process::exit(0);
        }
        (Some(kind), Some(f)) => {
            let kind_ok = f.kind.as_str() == kind;
            let pc_ok = args.expect_pc.map(|pc| pc == f.pc).unwrap_or(true);
            println!(
                "  FAULT: kind={} pc={:#010x} addr={:#010x}",
                f.kind.as_str(),
                f.pc,
                f.addr
            );
            if kind_ok && pc_ok {
                println!("RESULT: PASS -- replay reproduces the reported fault.");
                std::process::exit(0);
            } else {
                println!(
                    "RESULT: MISMATCH -- expected kind={} pc={:?}, got kind={} pc={:#010x}",
                    kind,
                    args.expect_pc,
                    f.kind.as_str(),
                    f.pc
                );
                std::process::exit(1);
            }
        }
        (Some(kind), None) => {
            println!("  FAULT: none");
            println!("RESULT: MISMATCH -- expected kind={kind}, replay produced no fault.");
            std::process::exit(1);
        }
    }
}

fn ccu_address_span(model: &harness::FunctionModel, ccu: &harness::CallChainUnit) -> (u64, u64) {
    let mut lo = u64::MAX;
    let mut hi = 0u64;
    for cf in &ccu.functions {
        if let Some(func) = model.functions.iter().find(|f| f.entry == cf.address) {
            lo = lo.min(func.entry);
            hi = hi.max(func.end);
        }
    }
    if lo == u64::MAX {
        (0, 0)
    } else {
        (lo, hi)
    }
}
