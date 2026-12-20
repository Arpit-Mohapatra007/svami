# SVAMI — Sovereign Vulnerability Automated Monitoring Intelligence

![Rust](https://img.shields.io/badge/Rust-stable-orange?logo=rust)
![Unicorn Engine](https://img.shields.io/badge/Unicorn-CPU%20Emulator-blue)
![LibAFL](https://img.shields.io/badge/LibAFL-Fuzzing%20Toolkit-green)
![Capstone](https://img.shields.io/badge/Capstone-Disassembler-lightgrey)
![unblob](https://img.shields.io/badge/unblob-Firmware%20Extraction-yellow?logo=python)
![Bash](https://img.shields.io/badge/Bash-run.sh-black?logo=gnubash)
[![Coded with Claude Code](https://vibecoded.fyi/badges/flat/agents/claude-code.svg)](https://vibecoded.fyi/)

---
## About

A six-stage, fully offline, single-core pipeline that takes one closed-source
ARM firmware image and produces reproducible, de-duplicated, CWE-classified
findings — no source code, no debug symbols, no physical device, and no
network dependency at analysis time. There is no LLM used anywhere in whole pipeline, hence it is a fully deterministic pipeline.

*We designed and developed this pipeline within 3 days for Inter IIT Techmeet 15.0.*

*A note on the name:* Saptang Labs takes its own name from
Saptanga, the seven limbs of a thriving state as set out by Kautilya(Chanakya)in the Arthashastra. Of those seven, Svāmı̄ (स्वामी), the
sovereign, is the element tied most directly to sovereignty itself,
derived from svayam, “self-determining,” and described by Kautilya as owing allegiance to none and as the consummation of all
other elements. SVAMI borrows the same word for the same reason: a system meant to stand on its own, from analysis to finding,
with no source, no cloud, and no dependency it does not itself
control.

## What this is

Given one firmware image, SVAMI:

1. Unpacks it and ranks the binaries inside it by how likely they are to be
   network-facing attack surface.
2. Picks one candidate binary and builds a runnable, fuzzable snapshot of it
   with no source code or debug symbols available.
3. Fuzzes that snapshot with a coverage-guided campaign.
4. Runs several independent runtime oracles over every unusual execution, to
   catch more than a plain crash.
5. Groups the results by root cause, so one bug isn't reported many times.
6. Renders every confirmed finding into a report, with the exact bytes and
   script needed to reproduce it.

Every handoff between stages is a plain JSON file. Every stage except the
final report's prose is fully deterministic — the same firmware image always
produces the same output. No LLM or model of any kind is used anywhere in the
analysis path.

---

## Tech stack

| Component | Role |
|---|---|
| **Rust** (stable, via `rustup`) | The pipeline itself (stages 1–6) and the dashboard, both written end to end in Rust. |
| **unblob** (external Python tool) | Stage 1 — unpacks nested firmware filesystems (squashfs, jffs2, cramfs, …). Used as-is, not reimplemented. |
| **goblin** (Rust crate) | Parses ELF headers, architecture, import table, and stripped status. |
| **capstone** (Rust binding) | Disassembles the stripped binary to recover function boundaries with no debug info. |
| **Unicorn / unicorn-engine** (Rust binding) | The CPU emulator every harness build and fuzzing execution actually runs on. Built on QEMU's instruction-translation core, but does not boot an OS. |
| **LibAFL** (Rust fuzzing toolkit) | Assembles the custom executor, mutators, and scheduler used in Stage 3, around the Unicorn snapshot. |
| **ssdeep** | Fuzzy hashing, used in Stage 5's second-pass crash deduplication. |
| **libcasr** (CASR / ISPRAS) | Register-state-based severity classification in Stage 5. |
| **tera or askama** (templating library) | Renders the fixed report and repro-script templates in Stage 6. Plain string substitution — not an LLM. |
| **AFL++** (QEMU mode, `qemuafl`) | The mandated external baseline fuzzer SVAMI is compared against. Run as a wholly separate process; not a dependency of SVAMI itself. |

No LLM and no model weights of any kind are used in the analysis path, so
there is nothing to set up offline on that front.

---

## Architecture

### The six pipeline stages

1. **Ingest & Catalog** — extracts the firmware image, parses every ELF
   inside it, scores each binary against a fixed weighted rule table
   (networking-syscall imports, init-script port bindings, protocol
   keywords, BusyBox applet resolution), and outputs a ranked candidate list
   tagged HIGH / MID / LOW priority.

2. **Harness** — takes one candidate binary and builds an executable
   snapshot of it. Recovers function boundaries from the stripped binary via
   disassembly, builds a Call Chain Unit (the set of functions the input
   buffer can reach, up to a fixed depth), tracks where the input buffer
   actually goes through a combined static + dynamic analysis, and
   constructs the entry CPU/memory state by running the function's own
   prologue rather than guessing a stack frame (demand-driven, poison-tracked
   synthesis). Also handles matching functions across two firmware versions,
   for differential/PatchDiff analysis.

3. **Generate** — runs a coverage-guided fuzzing campaign against the Stage 2
   snapshot using a custom LibAFL executor built on the same Unicorn
   instance. Supports dictionary-biased mutation, grammar-aware mutation for
   recognized protocols, and an optional learned (UCB1 bandit) scheduler
   that picks mutation strategies based on a live, fused oracle reward.

4. **Observe** — examines every flagged execution from Stage 3 using several
   independent runtime oracles (loop detection, resource-use outliers,
   canary-based memory corruption, long-horizon resource leaks, dispatch-
   target anomalies, cross-layout invariance), since no source-level
   sanitizer is available without a compiler. Signals are fused by total
   surprisal into one confidence decision.

5. **Triage** — groups findings that share a root cause by control-flow path
   similarity, falling back to backward-slice fuzzy hashing only when needed,
   so the same bug reached by many different mutated inputs isn't reported
   many times over. Classifies each cluster against a fixed CWE table and
   computes a severity indicator.

6. **Report** — renders each confirmed, clustered finding into the required
   output format (minimal input, repro script, CWE classification,
   reachability note) through pure template rendering — no model or
   free-text generation, since every field is already determined by Stage 5.

### Other pieces

- **Dashboard** (`dash/`) — a separate Rust crate that launches and watches
  the pipeline, streaming its progress and the reports it writes.
  `run.sh`, with no flags, builds this and hands control to it. The
  dashboard re-invokes `run.sh` itself in `--pipeline` mode to do the actual
  work.
- **PatchDiff mode** — a separate, exclusive mode (`./run.sh --pd <old> <new>`)
  that runs the differential pipeline across two firmware versions directly,
  with no dashboard.
- **Baseline comparison scripts** (`scripts/baseline/`) — standalone scripts
  that run AFL++ in QEMU mode against the unmodified candidate binary, with
  no involvement from SVAMI's own harness, so the comparison measures
  AFL++'s own binary-only fuzzing approach rather than a hybrid of the two
  systems. Not invoked automatically by `run.sh`; run manually.

---

## Directory structure

This is the actual on-disk layout. Nothing here is assumed — every file and
directory below is real.

```
svami/                         <- the repo root; run.sh lives here
├── run.sh                     <- the one entrypoint script
├── README.md                  <- this file
├── ARCHITECTURE.md            <- full stage-by-stage design document
├── DEPENDENCIES_REQUIRED.txt  <- what every dependency is for
├── requirements.txt           <- pinned dependency manifest (not an installer)
├── Cargo.toml / Cargo.lock    <- pipeline workspace manifest
│
├── src/                       <- the pipeline's own entrypoint crate
│   ├── main.rs                <- orchestrates stages 1–6 in order
│   ├── baseline.rs            <- dead code, kept only as a historical
│   │                             artifact; no longer called by main.rs
│   └── bin/                   <- any additional standalone binaries
│
├── crates/                    <- one crate per pipeline stage
│   ├── ingest/src/            <- Stage 1: extraction, ELF parsing, scoring
│   │   ├── extract.rs, elf.rs, busybox.rs, initscripts.rs, strings.rs,
│   │       score.rs, catalog.rs, pair.rs, rootfs.rs, reserved.rs, error.rs
│   ├── harness/src/           <- Stage 2: disassembly, CCU, snapshot build
│   │   ├── phase1.rs, roles.rs, ccu.rs, propagate.rs, emulate.rs,
│   │       snapshot.rs, validate.rs, patchdiff.rs, fuzzexec.rs,
│   │       image.rs, output.rs, error.rs
│   ├── generate/src/          <- Stage 3: fuzzing campaign
│   │   ├── lib.rs, scheduler.rs, grammar.rs, http_grammar.rs,
│   │       invariant.rs, diff.rs, output.rs
│   ├── observe/src/           <- Stage 4: oracle evaluation
│   │   ├── lib.rs, diff.rs, output.rs
│   ├── triage/src/            <- Stage 5: dedup, clustering, classification
│   │   ├── lib.rs, diff.rs, output.rs
│   └── report/src/            <- Stage 6: final PDF/report rendering
│       ├── lib.rs, pdf.rs
│
├── dash/                      <- the dashboard, a separate Rust crate
│   ├── Cargo.toml / Cargo.lock
│   └── src/                   <- dashboard source
│
└── scripts/
    └── baseline/              <- standalone AFL++/QEMU comparison scripts
        ├── run_standalone_afl.sh       (one candidate)
        ├── run_standalone_afl_all.sh   (every candidate in Stage 1's list)
        ├── desock.c                    (LD_PRELOAD shim: socket -> stdin,
        │                                 so afl-fuzz's file-argument
        │                                 fuzzing can reach a socket daemon)
        ├── make_baseline_pdf.py        (renders one candidate's result)
        └── make_baseline_pdf_multi.py  (renders all candidates' results)
```

**Two directories that are *not* inside `svami/` at all, and must be created
next to it, as siblings:**

```
<parent-directory>/                     <- whatever parent directory you keep this in
├── svami/                     <- the repo itself (everything above)
├── input/                     <- you create this; put firmware images here
├── output/                    <- the pipeline creates this; reports land here
└── output_afl/                <- created by scripts/baseline/; AFL++'s own
                                   results, kept entirely separate from output/
```

This matters: if you put a firmware image inside `svami/input/` instead of
`../input/` relative to `svami/`, the pipeline will not find it.

### What's inside `output/` after a run

```
output/
└── <firmware-name>/                   <- one directory per input image
    ├── <firmware-name>_report.pdf     <- the actual deliverable
    ├── corpus/                        <- one file per confirmed finding:
    │                                     its minimal reproducing input, raw bytes
    └── repro/                         <- one file per confirmed finding:
                                           its runnable reproduction script
```

A PatchDiff run (`./run.sh --pd old.bin new.bin`) instead produces
`output/<old>__vs__<new>/<old>__vs__<new>_report.pdf`.

---

## How to run this

Assume nothing is installed. Follow these in order.

### 1. Install what `run.sh` cannot install for itself

`run.sh` never uses `sudo`. It will install the Rust toolchain and `unblob`
for you automatically if they're missing, but the following need your
system's own package manager first, and the script will fail with a clear
error if they're absent:

- **A C compiler** (`gcc` or `clang`) — two Rust dependencies (`unicorn-engine`,
  `capstone`) compile a vendored C library from source during the build.
- **`cmake`** — also needed to build `unicorn-engine`.
- **`curl`** — needed by `run.sh` itself, only if `cargo` is not already
  installed, to fetch the `rustup` installer.
- **`python3`** — `run.sh` checks for this but will not install it for you.

If you plan to extract unusual firmware formats, `unblob` itself may shell
out to further tools (`7z`, `debugfs`, `fsck.erofs`, `lz4`, `zstd`, `lzop`,
`lziprecover`, `partclone.restore`, `sasquatch` / `sasquatch-v4be`,
`simg2img`, `unar`). Run `unblob --show-external-dependencies` after
installing `unblob` to see what your specific firmware image actually needs.
`sasquatch` and `sasquatch-v4be` in particular usually have to be built from
source — they're the most common SquashFS variant in router firmware but
aren't in most distros' default repositories.

If you intend to run the AFL++ baseline comparison separately (see below),
you additionally need `arm-linux-gnueabi-gcc` and an AFL++ build with QEMU
mode (`afl-fuzz`, `afl-qemu-trace`) — neither is required for the core
pipeline itself.

See `DEPENDENCIES_REQUIRED.txt` for the full explanation of what each
dependency is for, and `requirements.txt` for exact pinned versions.

### 2. Create the input directory, as a sibling of `svami/`, not inside it

```sh
mkdir ../input
```

### 3. Place the firmware image(s) you want analyzed in `../input/`

Any number of files. Each is processed independently.

### 4. Run it

```sh
cd svami
./run.sh
```

With no flags, this builds the pipeline and the dashboard, then launches the
dashboard, which runs the pipeline for you and streams its output. Reports
appear in `../output/` as each image finishes.

### Other flags

```sh
./run.sh --pd <old-firmware> <new-firmware>
    # PatchDiff mode: differential analysis between two firmware versions.
    # No dashboard. Each argument is taken as-is if it names an existing
    # file, otherwise looked up inside ../input.

./run.sh --no-dash
    # Run the pipeline directly, skipping the dashboard entirely.

./run.sh --force
    # Reprocess inputs that already have a report in ../output.

./run.sh --watch
    # Don't launch the pipeline; only watch ../run and ../output for
    # changes already in progress.

./run.sh --no-install
    # Skip the dependency/build step. The release binary must already exist.

./run.sh --keep-run
    # Keep each run's intermediate working files (./run) instead of
    # deleting them after the report is written. Useful for debugging.
```

### Running the AFL++ baseline comparison (optional, manual, separate)

This is not called by `run.sh` at all. Run it yourself:

```sh
cd scripts/baseline
./run_standalone_afl_all.sh   # every candidate in Stage 1's own list
# or
./run_standalone_afl.sh <candidate>   # just one
```

These scripts extract the firmware with `unblob` on their own, build the
`desock` shim, and run `afl-fuzz -Q` against the unmodified binary — no
involvement from SVAMI's harness or snapshot mechanism. Results land in
`../output_afl/<candidate>/`, entirely separate from `../output/`.

---

## Notes

- Nothing in this pipeline requires network access at analysis time. The
  only network activity in the whole project is a one-time `cargo build`
  fetching pinned crate dependencies.
- The pipeline fixes its own thread usage to one core, regardless of how
  many cores the machine actually has.
- Every finding the pipeline reports is the output of its own internal
  oracle-fusion and clustering logic. It is a self-reported classification —
  reproduce it independently, outside the pipeline, before treating it as a
  confirmed vulnerability.

*We are willing to improve it and make it more robust in future.*
