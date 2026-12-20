# AFL++ / QEMU user-mode baseline (docs/Saptang_Labs.pdf C2/C3)

`CLAUDE.md` Constraint 2 and `docs/ARCHITECTURE.md` both require this to stay
**completely separate** from the SVAMI pipeline: the unmodified candidate
binary, fuzzed for real by **AFL++ in QEMU user-mode (`qemuafl`)**, with no
involvement from SVAMI's harness, snapshot, or CCU code. None of this is
compiled into the Rust pipeline; it needs host tools (`afl-fuzz` built with
`qemu_mode`, an ARM cross-gcc) the pipeline itself never requires.

## Files

- `desock.c` — a freestanding ARM `LD_PRELOAD` shim that converts a socket
  daemon's `socket`/`accept`/`recv`/`select` calls to read from stdin, so
  AFL++'s normal file-fuzzing mode can drive a network daemon's parser at
  all. See the file's own comment for the three fixes that made this work
  (symbol hash style, a `close()` guard, per-fd `accept()`/scheduling).
- `run_baseline.sh <firmware-image> <per-bin-seconds> <name...>` — the one
  baseline runner. Extracts the image itself (own work directory under
  `../output_afl/comparison`, never touches `svami/run`), builds the desock
  shim and a shared rootfs overlay once, then for each named candidate:
  calibrates and fuzzes it for the given budget, and measures the full
  competition metric set (throughput, coverage/CPU-hour, FPR, confirmed
  findings via crash replay, cost of first finding, peak memory via RSS
  sampling). Bug depth and reachability precision are always `N/A` for this
  tool — a black-box binary under AFL++/QEMU has no instrumented notion of
  call-chain depth into application logic, so there is nothing honest to
  report there. Writes `results.tsv` (one key:value block per candidate, or
  a `name\tskip: <reason>` line).
- `make_baseline_pdf.py <out.pdf> <image_name> <afl_results_tsv>` — builds
  the AFL++/QEMU baseline PDF straight from `run_baseline.sh`'s own
  `results.tsv`: this tool's own measured numbers only, no SVAMI data, no
  other tool's numbers, no recomputation.

## Usage

```sh
# name every candidate SVAMI's own run fuzzed, plus any target the brief
# names even where SVAMI itself could not reach it (e.g. httpd):
scripts/baseline/run_baseline.sh ../input/<image>.bin 180 \
    minidlna miniupnpd smbd 88ip nginx multiWAN l2tpd udhcpd httpd

python3 scripts/baseline/make_baseline_pdf.py \
    ../output_afl/AFL++_baseline_output.pdf \
    <image>.bin \
    ../output_afl/comparison/results.tsv
```
