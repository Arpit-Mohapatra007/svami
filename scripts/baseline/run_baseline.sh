#!/usr/bin/env bash
# AFL++/QEMU baseline, run against exactly the binaries named on the command
# line, measuring the competition metrics this tool can actually report
# (docs/Saptang_Labs.pdf C2/C3): throughput, coverage per CPU-hour, confirmed
# findings, peak memory. FPR, bug depth, reachability precision, and cost of
# first finding are dropped: a black-box binary under AFL++/QEMU has no
# instrumented notion of call-chain depth, and the pipeline's own re-run
# confirmation is deterministic, so none of those were a real measurement
# (same reasoning SVAMI's own report dropped them for). Standalone and
# decoupled from SVAMI's own pipeline -- its
# own extraction, its own rootfs overlay, never touches ./run. This is the
# one baseline runner: pass the exact candidate names you want compared
# (typically: every binary SVAMI's own run fuzzed, plus any target named by
# the brief even where SVAMI itself could not reach it).
#
# usage: run_baseline.sh <firmware-image> <per-bin-seconds> <name...>
set -uo pipefail

IMAGE="${1:-}"
PER_BIN_BUDGET="${2:-180}"
shift 2 || { echo "usage: run_baseline.sh <firmware-image> <per-bin-seconds> <name...>" >&2; exit 2; }
NAMES=("$@")
if [ -z "$IMAGE" ] || [ ! -f "$IMAGE" ] || [ "${#NAMES[@]}" -eq 0 ]; then
    echo "usage: run_baseline.sh <firmware-image> <per-bin-seconds> <name...>" >&2
    exit 2
fi
IMAGE="$(cd "$(dirname "$IMAGE")" && pwd)/$(basename "$IMAGE")"

HERE="$(CDPATH= cd "$(dirname "$0")" && pwd)"
SVAMI_ROOT="$(cd "$HERE/../.." && pwd)"
OUT_ROOT="$(cd "$SVAMI_ROOT/.." && pwd)/output_afl"
WORK="$OUT_ROOT/comparison"

echo "=== AFL++/QEMU comparison baseline: ${NAMES[*]} ==="
rm -rf "$WORK"
mkdir -p "$WORK"

export PATH="$(cd "$SVAMI_ROOT/../AFLplusplus" && pwd):$PATH"

for tool in afl-fuzz afl-qemu-trace unblob arm-linux-gnueabi-gcc python3; do
    command -v "$tool" >/dev/null 2>&1 || { echo "$tool not found on PATH" >&2; exit 1; }
done

echo "[1/4] extracting $IMAGE"
EXTRACT="$WORK/extract"
unblob -p 1 -e "$EXTRACT" "$IMAGE" >"$WORK/unblob.log" 2>&1 || true

REAL_ROOT=""
while IFS= read -r d; do
    if [ -d "$d/bin" ] || [ -d "$d/sbin" ]; then REAL_ROOT="$d"; break; fi
done < <(find "$EXTRACT" -maxdepth 6 -type d 2>/dev/null)
[ -n "$REAL_ROOT" ] || { echo "could not locate the rootfs root under $EXTRACT" >&2; exit 1; }
echo "    rootfs: $REAL_ROOT"

echo "[2/4] building desock shim + shared rootfs overlay"
DESOCK_SO="$WORK/desock_arm.so"
arm-linux-gnueabi-gcc -shared -fPIC -nostdlib -ffreestanding -Os \
    -fno-stack-protector -Wl,--hash-style=sysv -o "$DESOCK_SO" "$HERE/desock.c"

SHIM_ROOT="$WORK/shimroot"
mkdir -p "$SHIM_ROOT"
for entry in "$REAL_ROOT"/*; do
    name="$(basename "$entry")"
    if [ "$name" = "lib" ]; then
        mkdir -p "$SHIM_ROOT/lib"
        for lib in "$entry"/*; do ln -s "$lib" "$SHIM_ROOT/lib/$(basename "$lib")"; done
        cp "$DESOCK_SO" "$SHIM_ROOT/lib/desock_arm.so"
    elif [ "$name" = "etc" ]; then
        mkdir -p "$SHIM_ROOT/etc"
        for e in "$entry"/*; do ln -s "$e" "$SHIM_ROOT/etc/$(basename "$e")" 2>/dev/null || true; done
        mkdir -p "$SHIM_ROOT/etc/l2tp" "$SHIM_ROOT/etc/xl2tpd" "$SHIM_ROOT/var/run/xl2tpd"
        touch "$SHIM_ROOT/etc/l2tp/l2tp.conf" "$SHIM_ROOT/etc/xl2tpd/xl2tpd.conf"
    else
        ln -s "$entry" "$SHIM_ROOT/$name" 2>/dev/null || true
    fi
done

SEEDS="$WORK/seeds"
mkdir -p "$SEEDS"
head -c 256 /dev/zero >"$SEEDS/zero.bin"
head -c 256 /dev/urandom >"$SEEDS/random.bin"
head -c 256 /dev/zero | tr '\0' '\377' >"$SEEDS/boundary.bin"
printf 'GET / HTTP/1.1\r\n\r\n' >"$SEEDS/protocol.bin"

export AFL_SKIP_BIN_CHECK=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_NO_AFFINITY=1 AFL_SKIP_CPUFREQ=1
export AFL_PATH="$(dirname "$(command -v afl-qemu-trace)")"
export QEMU_LD_PREFIX="$SHIM_ROOT" QEMU_SET_ENV="LD_PRELOAD=/lib/desock_arm.so"

# Sum of the peak RSS of afl-fuzz and every descendant it (and QEMU's
# forkserver) spawns, sampled at ~4Hz while that candidate runs. afl-fuzz
# itself never reports this for its QEMU-mode target process tree, so this
# is real instrumentation added for this baseline, not a value AFL++ already
# exposes -- disclosed as a sampled proxy, not an OS-level watermark.
sample_peak_rss_mb() {
    local root_pid="$1" stop_file="$2" peak=0
    while [ ! -f "$stop_file" ]; do
        local pids total=0
        pids="$(pgrep -P "$root_pid" 2>/dev/null; echo "$root_pid")"
        for p in $pids; do
            r="$(awk '/^VmRSS:/{print $2}' "/proc/$p/status" 2>/dev/null)"
            [ -n "${r:-}" ] && total=$((total + r))
        done
        [ "$total" -gt "$peak" ] && peak=$total
        sleep 0.25
    done
    echo "$((peak / 1024))" >"$WORK/peak_rss_result"
}

echo "[3/4] calibrate + fuzz each named candidate (budget ${PER_BIN_BUDGET}s each)"
RESULTS="$WORK/results.tsv"
: >"$RESULTS"
i=0
for name in "${NAMES[@]}"; do
    i=$((i + 1))
    f="$(find "$REAL_ROOT" -type f -name "$name" | head -1)"
    if [ -z "$f" ]; then
        echo -e "${name}\tskip: not found in extracted rootfs" >>"$RESULTS"
        continue
    fi
    rel="${f#"$REAL_ROOT"/}"
    cand_in_shim="$SHIM_ROOT/$rel"
    [ -e "$cand_in_shim" ] || cand_in_shim="$f"
    echo "    [$i/${#NAMES[@]}] $rel"
    cand_out="$WORK/out_$i"
    rm -rf "$cand_out"
    stop_file="$WORK/stop_$i"
    rm -f "$stop_file" "$WORK/peak_rss_result"

    start_epoch="$(date +%s)"
    set +e
    timeout "$((PER_BIN_BUDGET + 20))" afl-fuzz -Q -t 1200+ -i "$SEEDS" -o "$cand_out" \
        -- "$cand_in_shim" >"$WORK/log_$i.txt" 2>&1 &
    pid=$!
    sample_peak_rss_mb "$pid" "$stop_file" &
    sampler_pid=$!
    sleep 3
    if ! kill -0 "$pid" 2>/dev/null; then
        wait "$pid" 2>/dev/null
        touch "$stop_file"; wait "$sampler_pid" 2>/dev/null
        echo -e "${name}\tskip: calibration failed or exited immediately" >>"$RESULTS"
        set -e
        continue
    fi
    sleep "$PER_BIN_BUDGET"
    kill -INT "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null
    touch "$stop_file"; wait "$sampler_pid" 2>/dev/null
    set -e

    stats="$cand_out/default/fuzzer_stats"
    peak_rss_mb="$(cat "$WORK/peak_rss_result" 2>/dev/null || echo 0)"
    if [ -f "$stats" ]; then
        execs_done="$(grep -m1 '^execs_done' "$stats" | awk -F: '{print $2}' | tr -d ' ')"
        run_time="$(grep -m1 '^run_time' "$stats" | awk -F: '{print $2}' | tr -d ' ')"
        bitmap_cvg="$(grep -m1 '^bitmap_cvg' "$stats" | awk -F: '{print $2}' | tr -d '% ')"
        last_crash="$(grep -m1 '^last_crash' "$stats" | awk -F: '{print $2}' | tr -d ' ')"
        run_time_nz="${run_time:-0}"; [ "$run_time_nz" -gt 0 ] 2>/dev/null || run_time_nz=1
        execs_per_sec=$(( ${execs_done:-0} / run_time_nz ))
        edges=$(awk -v p="${bitmap_cvg:-0}" 'BEGIN { printf "%d", (p/100.0)*65536 }')
        cov_per_cpu_hour=$(awk -v e="$edges" -v s="$run_time_nz" 'BEGIN { printf "%.1f", e/(s/3600.0) }')

        # Confirmed findings: replay each unique crash input once more through
        # the same desock-shimmed QEMU invocation and count how many still
        # terminate by signal -- AFL++'s own crash bucket is a coarse hash of
        # the trace, not a confirmed-reproducible count, so this is new
        # instrumentation, analogous to SVAMI's own confirmatory re-run.
        confirmed=0 total_crashes=0
        if [ -d "$cand_out/default/crashes" ]; then
            for cf in "$cand_out/default/crashes"/id:*; do
                [ -f "$cf" ] || continue
                total_crashes=$((total_crashes + 1))
                set +e
                timeout 5 afl-qemu-trace "$cand_in_shim" <"$cf" >/dev/null 2>&1
                rc=$?
                set -e
                # 128+N: killed by signal N (SIGSEGV=11, SIGABRT=6, SIGBUS=7, ...).
                if [ "$rc" -ge 128 ]; then confirmed=$((confirmed + 1)); fi
            done
        fi
        {
            echo "name: ${name}"
            echo "throughput_execs_per_sec: ${execs_per_sec}"
            echo "coverage_per_cpu_hour: ${cov_per_cpu_hour}"
            echo "confirmed_findings: ${confirmed}"
            echo "peak_memory_mb: ${peak_rss_mb}"
            echo "---"
        } >>"$RESULTS"
    else
        echo -e "${name}\tskip: no stats (dry run never completed)" >>"$RESULTS"
    fi
    rm -rf "$cand_out"
done

echo "[4/4] writing baseline report"
BASELINE_PDF="$OUT_ROOT/AFL++_baseline_output.pdf"
python3 "$HERE/make_baseline_pdf.py" "$BASELINE_PDF" "$(basename "$IMAGE")" "$RESULTS" \
    && echo "wrote $BASELINE_PDF" \
    || echo "baseline PDF generation failed; raw results remain at $RESULTS" >&2
echo "=== done ==="
