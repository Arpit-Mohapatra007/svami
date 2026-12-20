# SVAMI — Current Architecture

SVAMI takes a firmware image, finds the network-facing binaries worth
testing, builds an emulated harness for each without any source code or
debug symbols, fuzzes it, decides which crashes are real bugs, groups the
duplicates, and writes one PDF report per firmware image with a raw,
replayable reproduction for every confirmed finding. It also has a second
mode, PatchDiff, that takes two firmware images (an old and a new version)
and reports which binaries changed and whether a bug present in one is still
present, newly introduced, or fixed in the other.

The pipeline is a Cargo workspace: one crate per stage (`ingest`, `harness`,
`generate`, `observe`, `triage`, `report`), chained by a thin top-level
binary (`src/main.rs`). Everything in the ordinary pipeline is offline and
deterministic — no network calls, no machine-learning model, no free-text
generation anywhere in the finding/report path.

```mermaid
flowchart TD
    FW["Firmware Image"] --> S1

    subgraph S1["Stage 1: Ingest and Catalog"]
        direction TB
        I1["unblob extraction"] --> I2["goblin ELF parsing"]
        I2 --> I3["String scan + init-script parsing"]
        I3 --> I4["BusyBox applet resolution"]
        I4 --> I5["Weighted rule scoring"]
        I5 --> I6["Tiered candidate list: HIGH / MID / LOW"]
    end

    S1 --> S2

    subgraph S2["Stage 2: Harness"]
        direction TB
        H1["capstone disassembly: function boundary recovery"] --> H2["ISF / HPF role tagging"]
        H2 --> H3["Call Chain Unit: depth-7 call graph"]
        H3 --> H4["Static + dynamic buffer propagation"]
        H4 --> H5["DDESS: demand-driven poison-tracked entry state"]
        H5 --> H6["4-input harness validation"]
        H6 --> H7["Fuzzable Unicorn snapshot"]
    end

    S2 --> S3

    subgraph S3["Stage 3: Generate"]
        direction TB
        G1["LibAFL custom Unicorn executor"] --> SCHED{"Scheduler mode"}
        SCHED -->|fixed| G2["Dictionary-biased havoc mutation"]
        SCHED -->|learned| BANDIT

        subgraph BANDIT["UCB1 Multi-Armed Bandit Scheduler"]
            direction TB
            B1["Arms: broad havoc, dict havoc, stacked havoc, grammar-aware edit"]
            B2["Select arm: argmax( mean_reward_i + c * sqrt(2 ln t / n_i) )"]
            B3["Run chosen mutation strategy"]
            B4["Live fused-oracle reward: canary / UAF / double-free / format-string + coverage-diversity"]
            B1 --> B2 --> B3 --> B4 --> B2
        end

        G2 --> G3["Coverage-guided execution loop"]
        BANDIT --> G3
        G3 --> G4["Flagged executions: crash / hang / resource outlier"]
    end

    S3 --> S4

    subgraph S4["Stage 4: Observe"]
        direction TB
        O1["Signal 1: loop detection"] --> O7
        O2["Signal 2: resource-use outliers"] --> O7
        O3["Signal 3: canary memory corruption"] --> O7
        O4["Signal 4: long-horizon leaks"] --> O7
        O5["Signal 5: likely-invariant violations"] --> O7
        O6["Signal 6: cross-layout invariance"] --> O7
        O7["Surprisal-weighted signal fusion"] --> O8["Confidence-tiered findings"]
    end

    S4 --> S5

    subgraph S5["Stage 5: Triage"]
        direction TB
        T1["Control-flow path grouping"] --> T2{"Ambiguous, or 20+ sites?"}
        T2 -->|yes| T3["Backward slice + ssdeep fuzzy hash"]
        T2 -->|no| T4["Clustered findings"]
        T3 --> T4
        T4 --> T5["CWE classification + severity"]
    end

    S5 --> S6

    subgraph S6["Stage 6: Report"]
        direction TB
        R1["Template rendering: no LLM"] --> R2["PDF + corpus/ + repro/"]
    end

    S6 --> OUT["output directory, one per firmware"]

    AFL["AFL++ in QEMU mode: separate baseline, no harness involved"] -. "measured against same seeds/budget" .-> G4

    classDef bandit fill:#ffdd57,stroke:#cc9900,stroke-width:2px,color:#000
    class BANDIT,B1,B2,B3,B4 bandit

```

## Stage 1 — Ingest (`crates/ingest`)

Unpacks the firmware image with `unblob`, walks the resulting filesystem
tree, and parses every ELF binary it finds. For each binary it collects:
imported syscalls (particularly the networking receive/accept/bind family),
init-script port bindings, ASCII strings matched against known protocol
keywords, and BusyBox applet identity. A fixed, hand-written weighted rule
table turns those signals into a numeric score and sorts every candidate
into one of three tiers (`HIGH-PRIORITY` / `MID-PRIORITY` / `LOW-PRIORITY`).
A binary matching the generic-coreutil blocklist with no networking signal
at all is dropped from the catalog entirely. Nothing is disassembled yet.

In PatchDiff mode, Stage 1 runs once per firmware image, and the two
resulting catalogs are paired by exact device path first, then by basename
for a relocated binary, each pair tagged `Modified`, `Identical`,
`RemovedOnly`, or `AddedOnly` by byte comparison.

## Stage 2 — Harness (`crates/harness`)

Builds a runnable, fuzzable execution environment for one candidate binary
at a time, using `capstone` for disassembly and `unicorn-engine` for CPU
emulation — no source, no debug symbols, no real device.

1. **Function recovery**: the binary is disassembled, and a function start
   is any address targeted by a `BL`/`BLX` call (identified through
   capstone's CALL instruction group, so conditional branches are never
   mistaken for calls). An uncertain call target that doesn't land on a
   decoded instruction boundary is confirmed by executing a few
   instructions from it and checking it doesn't immediately fault.
2. **Role tagging**: a function that directly calls a networking receive
   import (`recv`/`recvfrom`; plain `read` is excluded since it can't be
   told apart from file I/O statically) is an Input-Stream-Function (ISF).
   A function dominated by an allocator import is a Helper-Function (HPF).
   Everything else reached from an ISF is a Process-Function.
3. **Call Chain Unit (CCU)**: starting from an ISF, the call graph is
   followed outward to a fixed depth (7 call hops) and a fixed breadth (8
   callees per function) — the set of functions the input buffer can
   reach. Only direct calls are followed here; register-indirect/jump-table
   calls are recovered later by dynamic hooking during execution.
4. **Buffer provenance** (static pass): for the ISF's receive call, a
   backward scan recovers where the buffer pointer (r1) and length (r2)
   came from — a stack buffer, a heap pointer, an incoming argument, or
   unresolved (left for dynamic confirmation).
5. **Entry-state synthesis (DDESS)**: rather than fabricating a frame after
   the receive call, the CCU is run forward from its own ISF entry point so
   the real function prologue builds a genuine stack frame, with any memory
   the code reads from before it's written demand-materialised as it goes
   (a lazy-mapping Unicorn hook, capped). If a load needs a value the static
   pass can't supply, a **guard-directed repair** pass scans forward for the
   immediate it's compared against and pins the load to a value that
   satisfies the guard, within a fixed repair budget. If recv is still never
   reached, the harness falls back to the fabricated-frame construction
   (seeding registers directly as they'd stand just after recv returns,
   honestly flagged in the harness JSON as a fallback).
6. **Four-input validation**: the assembled harness is run against four
   synthetic inputs — all-zero, pseudorandom (fixed seed), boundary-sized,
   and a protocol-signature buffer matched from Stage 1's keywords (or an
   oversized buffer if none matched). All four must survive without an
   unresolved fault. If validation fails, a rollback ladder retries at CCU
   depth 6, then depth 8, then shrinks the depth-7 CCU by dropping its
   least-certain function; if every rung fails, the candidate is skipped.

The result (`ConstructedHarness`) carries the snapshot (registers + mapped
memory regions at the injection point), the CCU, the injection point, the
DDESS report, and the validation report, consumed directly by Stage 3.

In PatchDiff mode, Stage 2 also matches the same ISF across both firmware
versions, builds a dual harness, and diffs the two binaries' functions and
basic blocks so a later execution trace can be compared block-for-block
across versions even when code has shifted.

## Stage 3 — Generate (`crates/generate`)

Runs a coverage-guided fuzzing campaign against the Stage 2 harness
snapshot. The execution engine is a custom Unicorn executor
(`harness::FuzzExecutor`): it maps the snapshot once, then per iteration
restores only the pages the previous run dirtied (copy-on-write), restores
the saved register context, writes the mutated bytes into the injection
buffer, and runs to the exit sentinel or an instruction ceiling. Basic-block
hooks scoped to the CCU's address range feed an AFL-style edge-coverage
bitmap; a guard band past the injection buffer and an invalid-instruction
hook turn out-of-bounds writes and control-flow corruption into recorded
faults.

Mutation, corpus, and scheduling are LibAFL components: a havoc+dictionary
mutator over a seeded corpus, with new-coverage inputs promoted into the
corpus. Two scheduler modes exist (`SVAMI_GEN_SCHEDULER`, default `fixed`):

- **Fixed**: every iteration runs the same dictionary-biased havoc
  mutation — no branching, no learning.
- **Learned**: a UCB1 multi-armed bandit chooses, each iteration, which of
  a small fixed action set to run — broad havoc, dictionary-biased havoc,
  a stacked multi-pass dictionary havoc, and, only when the candidate's
  Stage 1 protocol keywords matched a known wire format, a grammar-aware
  action that edits a whole structural field at once instead of flipping
  bytes (a DHCP option-TLV automaton, or an HTTP/SSDP request-line-and-
  headers automaton). The bandit's reward combines new coverage edges, a
  bonus when an unusual result reproduces on re-run, and a bonus when a
  cheap live oracle check (below) fires.

A curated, cheap subset of Observe's own defect detectors also runs live,
on every iteration, not only in Observe's later re-check pass: canary
corruption, use-after-free, double-free, a format-string taint check, a
heap-out-of-bounds-read check, and a dangerous-sink check (a modeled
`system`/`popen`/`exec*`/`open`/`fopen` import reached with input-derived
data), plus a dispatch-target-set check — the set of distinct
register-indirect branch targets reached at each dispatch site, mined from
the calibration seeds and continuously widened during the campaign, flags a
target no seed has reached yet at that site. Only checks cheap enough to
tie to a rare event (a memory write, a malloc/free call, a dangerous-import
call) run unconditionally this way; anything needing per-instruction
inspection stays an Observe-only, post-hoc check.

A short calibration run checks that the blocks Unicorn actually executes
agree with Stage 2's static function recovery, and every flagged execution
is re-run once to confirm it reproduces before being handed to Stage 4.

In PatchDiff mode, Stage 3 fuzzes both the old and new harnesses from the
same mutated input stream, so every execution is a paired old/new
observation.

## Stage 4 — Observe (`crates/observe`)

Re-executes every flagged execution from Stage 3 with the executor's
observe-mode instrumentation and decides, with evidence, whether it is a
real defect and of what kind. With no source to compile, there's no
sanitizer to call, so a set of independent in-emulator signals stands in:

- **Loop detection**: the original timeout-plus-tight-trace heuristic
  (catches a loop that never terminates), plus a per-loop baseline ceiling
  learned from the clean-seed corpus (catches a loop that terminates inside
  the wall-clock budget but runs far more iterations than any clean seed
  ever did at that site).
- **Footprint outlier**: a single execution's touched-page count and
  distinct-block count, each checked against a robust median/MAD baseline
  from the clean-seed corpus on that same CCU — not one flat multiplier.
- **Allocation canary**: each heap chunk is bracketed with a canary; a
  corrupted canary is reported together with the deepest CCU checkpoint
  execution reached before the corruption, localizing where in the call
  chain it happened.
- **Use-after-free / double-free**: freed chunks are poisoned and their
  address range never reclaimed, so a later read/write through that range,
  or a second `free()` on the same pointer, is unambiguous.
- **Format string**: a `printf`-family call whose format-string argument
  itself points into a buffer `recv()` wrote attacker-controlled bytes
  into during this run.
- **Heap out-of-bounds read**: the read-side counterpart of the canary
  check — a read overlapping a live chunk's trailing redzone, with no
  corruption required at all (the read itself can leak adjacent heap data).
- **Dangerous sink**: a modeled dangerous import (`system`/`popen`/`exec*`/
  `open`/`fopen`) reached with an argument overlapping a `recv()`-tainted
  buffer — the strongest non-crash finding this pipeline produces, since it
  needs no fault or corruption at all. Which import fired distinguishes a
  command/exec sink from a filesystem sink.
- **Resource leak**: an immediate check (this input allocated far more net
  memory than any clean seed, even before any cumulative threshold) and a
  cumulative check (slow allocation drift across many executions).
- **Dispatch-target-set anomaly**: the same check Stage 3 also runs live,
  but computed here once, offline, from the full clean-seed corpus — a
  register-indirect branch landing on a target no clean seed ever reached
  at that site, corroborating a protocol state-machine desync or, once
  reachable, an authentication-bypass branch. A dispatch site no clean seed
  ever reached at all is never flagged.

Every signal is weighted by its clean-baseline rarity (`-ln` of how often
it fires on clean input) and fused by total surprisal rather than a raw
signal count: a finding is high-confidence once its surprisal reaches two
maximally-rare signals' worth; a medium-band result is confirmed by two
deterministic re-runs; and a result below the medium bar — signals too
common on clean input to be credible — is discarded. When the two
confirmatory re-runs on a medium-band finding disagree, the result is
classified three ways instead of silently dropped: a fault address that
tracks the harness's own fabricated stack frame is a construction artifact
(dropped by the caller); a disagreement on a timeout is a boundary case;
anything else is kept as real-but-unconfirmed.

A flagged fault is also re-run under a small number of relocated memory
layouts (the emulator's own stand-in for ASLR, since there's no real ASLR
to disable): a fault whose address is identical across layouts, or shifts
only with the heap base at a constant object offset, corroborates a real
defect; a fault that tracks the relocated stack is the harness's own
construction, not a bug, and is classified `harness_artifact` directly.

Each finding's evidence (which checkpoint depth a canary corruption reached,
which loop broke its baseline and by how much, which import a sink hit,
which dispatch site reached an unseen target) is attached directly to the
finding as its explanation — the same evidence produced for detection is
reused for explanation, not a separate free-text step.

In PatchDiff mode, Stage 4 compares the old and new execution of the same
input directly — canonicalized block trace, registers at exit — and assigns
one of four verdicts: `fixed_in_new`, `regression_in_new`,
`both_vulnerable`, or `behavioral_divergence`.

## Stage 5 — Triage (`crates/triage`)

Groups Stage 4's findings so one underlying bug reported from many mutated
inputs is counted once. Two findings are duplicates only when they share
the same earliest faulty operation, not merely the same crash site: a cheap
first pass groups by control-flow path similarity (the executed block
sequence, re-derived deterministically). When that first pass is ambiguous,
or there are more than twenty distinct crash sites, a second pass instead
takes a backward block-level slice from the fault, generalizes it, and
groups by `ssdeep` fuzzy-hash similarity between slices.

For each cluster:

- A representative input is picked (the shortest member) and minimized once
  by repeatedly trying to shrink it while re-running it through the real
  executor and checking the same fault still reproduces.
- A CWE is assigned from a fixed lookup table keyed on defect class and
  fault kind: a near-null-address fault (write or read) maps to CWE-476
  (null-pointer dereference); any other out-of-bounds write, a control-flow
  hijack, or generic memory corruption maps to CWE-787; any other
  out-of-bounds read, or the dedicated heap-OOB-read signal, maps to
  CWE-125; an infinite loop maps to CWE-835; resource exhaustion to
  CWE-400; use-after-free to CWE-416; double-free to CWE-415; a
  format-string finding to CWE-134; a command/exec sink to CWE-78; a
  filesystem sink to CWE-22; a dispatch-target-set anomaly to CWE-662; and
  anything else falls back to CWE-664.
- A severity label (`low`/`medium`/`high`) is derived from the fault kind
  and address — a control-flow hijack or a far-address write is high; a
  near-null write, far-address read, or timeout is medium; a near-null read
  or any other result is low.
- A real, replayable reproduction script is written to `repro/`, and the
  minimized input is written to `corpus/` as raw bytes.

In PatchDiff mode, clusters are first partitioned by patch verdict (a
`fixed_in_new` cluster never merges with a `both_vulnerable` one even if
they share a crash site), and a cluster additionally carries its paired
reachability chain and the register/trace divergence between old and new.

## Stage 6 — Report (`crates/report`)

Renders every confirmed, clustered finding from Stage 5 into the
deliverable. Every field is already determined by Stage 5, so this is a
pure template fill: a fixed per-defect-class reachability sentence, the CWE
copied through unchanged, the minimal input as a hex dump, and a reference
to the reproduction script. No language model, no free-text generation
anywhere in this stage.

The deliverable directory is `output/<firmware-name>/`, containing:

- `<firmware-name>_report.pdf` — the human-readable report.
- `corpus/` — every confirmed finding's minimal reproducing input, as raw
  bytes.
- `repro/` — a runnable reproduction script per finding, so any finding can
  be replayed directly without transcribing anything out of the PDF.

Stage 6 also computes the competition metrics the pipeline can actually
measure directly from numbers an earlier stage already produced:
executions-per-second throughput, distinct-blocks-covered per CPU-hour,
the post-dedup confirmed-cluster count, and peak resident-set-size.

In PatchDiff mode the deliverable directory is named
`<old-name>__vs__<new-name>/` and the report additionally states, per
cluster, whether the underlying bug is fixed, newly introduced, present in
both versions, or merely behaves differently between them.

## Driving the pipeline (`src/main.rs`)

`svami <firmware-image>` runs the six stages above once per candidate, in
priority-tier order (HIGH, then MID, then LOW, exactly as Stage 1 sorted
them), skipping any candidate whose harness can't be built or whose DDESS
falls back without recv ever being reached. `svami <old-image> --diff
<new-image>` runs PatchDiff mode instead, fuzzing only the binaries Stage 1
paired as `Modified`. `SVAMI_TARGET` restricts a run to one catalogued
binary; `SVAMI_MAX_TARGETS` caps how many candidates are fuzzed (default 8);
`SVAMI_GEN_SCHEDULER=learned` switches Stage 3 into the learned scheduler.

Two standalone binaries sit alongside the pipeline but are not part of it:
`probe` is a read-only reconnaissance tool that prints Stage 1's candidate
ranking without fuzzing anything, and `verify_repro` independently rebuilds
the exact harness and replays a raw input through the real executor —
the same mechanism every generated `repro/*.sh` script shells out to, so
running a script is a real replay, never a description of one.

## The AFL++ baseline

A separate, analytically-independent comparison step (`scripts/baseline/`)
runs stock AFL++ against the same extracted candidate binary, desocketed so
it can be fuzzed over stdin instead of a live socket, for a fixed wall-clock
budget. It shares none of SVAMI's own harness, snapshot, or CCU code, reads
only the already-extracted candidate, and writes to its own
`output_afl/<candidate>/` directory — kept wholly separate so it functions
as an honest outside comparison, not a reflection of the pipeline's own
construction.
