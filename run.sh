#!/usr/bin/env bash
#
# SVAMI — single entrypoint: toolchain + live dashboard, integrated.
#
# Default (no mode flag): builds the pipeline and the dashboard, then launches
# the dashboard. The dashboard runs the pipeline for you — it re-invokes THIS
# same script in `--pipeline` mode to do the actual six-stage work, streams its
# output, and watches the reports it writes in ../output. So there is exactly
# one run.sh, and it lives here in svami/.
#
# PatchDiff mode (./run.sh --pd <old-firmware> <new-firmware>) is a separate,
# exclusive invocation: it runs the two-firmware differential pipeline
# directly, with no dashboard (the dashboard only understands the single-image
# loop below). Each argument is taken as given if it names an existing file,
# otherwise resolved against ../input (so a bare file name, the common case,
# just works).
#
# Everything is offline and single-core by design. Nothing is written outside
# this directory except the final report in ../output. No sudo is used --
# Rust (via rustup) and unblob (via pipx/pip --user) are bootstrapped
# user-level if missing, in both modes; python3 itself is only checked, never
# installed, since that needs a system package manager this script won't use.
#
# Usage:
#   ./run.sh               build everything, then launch the dashboard + pipeline
#   ./run.sh --pd <old> <new>   PatchDiff mode: fuzz only what changed, no dashboard
#   ./run.sh --force       also reprocess inputs that already have a report
#   ./run.sh --watch       don't launch the pipeline; only watch run/ and output/
#   ./run.sh --no-dash     run the pipeline directly, without the dashboard
#   ./run.sh --no-install  skip the dependency/build step (build must exist)
#   ./run.sh --keep-run    keep each run's ./run intermediates (default: clean)
#   ./run.sh --pipeline    (internal) run ONLY the six-stage pipeline loop; this
#                          is how the dashboard invokes the toolchain itself

set -u

# Always operate from the directory this script lives in (the svami/ root).
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
cd "$SCRIPT_DIR"

log() { printf '\033[1m[svami]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[svami] warning:\033[0m %s\n' "$*" >&2; }
die() { printf '\033[31m[svami] error:\033[0m %s\n' "$*" >&2; exit 1; }

# --- toolchain environment (rustup/cargo under ~/.cargo, user bins in ~/.local)
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
export PATH="$HOME/.local/bin:$PATH"

INPUT_DIR="../input"
OUTPUT_DIR="../output"
OUTPUT_AFL_DIR="../output_afl"
RUN_DIR="run"
BIN="./target/release/svami"
DASH_DIR="dash"

# -------------------------------------------------------------------------
# Toolchain bootstrap -- no sudo, ever (per this script's own offline/C4
# constraint). Each ensure_* function is idempotent (a no-op if its tool is
# already on PATH) and is called from both PatchDiff mode and the ordinary
# build_pipeline() below, so a bare checkout plus this one script is enough
# on a genuinely fresh machine.
# -------------------------------------------------------------------------
ensure_rust() {
    command -v cargo >/dev/null 2>&1 && return 0
    warn "cargo not found -- installing Rust via rustup (user-level, no sudo) ..."
    command -v curl >/dev/null 2>&1 || die "curl not found; cannot bootstrap rustup. Install curl, or install Rust yourself from https://rustup.rs, then re-run."
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable --profile minimal \
        || die "rustup install failed. Install Rust manually from https://rustup.rs and re-run."
    [ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
    command -v cargo >/dev/null 2>&1 || die "cargo still not found after the rustup install."
    log "rust installed: $(cargo --version)"
}

ensure_python() {
    command -v python3 >/dev/null 2>&1 \
        || die "python3 not found. This script never uses sudo, so it cannot install a system interpreter for you -- install python3 with your system's package manager, then re-run."
}

ensure_unblob() {
    command -v unblob >/dev/null 2>&1 && return 0
    warn "unblob not found -- Stage 1 extraction needs it. Installing (user-level, no sudo) ..."
    ensure_python
    if ! command -v pipx >/dev/null 2>&1; then
        warn "pipx not found either -- installing pipx via pip --user first ..."
        python3 -m pip install --user pipx >/dev/null 2>&1 || warn "pip install --user pipx failed."
        python3 -m pipx ensurepath >/dev/null 2>&1 || true
        export PATH="$HOME/.local/bin:$PATH"
    fi
    if command -v pipx >/dev/null 2>&1; then
        pipx install unblob || warn "pipx install unblob failed."
    fi
    export PATH="$HOME/.local/bin:$PATH"
    if ! command -v unblob >/dev/null 2>&1; then
        python3 -m pip install --user unblob || warn "pip install --user unblob failed."
    fi
    export PATH="$HOME/.local/bin:$PATH"
    if ! command -v unblob >/dev/null 2>&1; then
        die "unblob still unavailable after an automatic install attempt. It may need system libraries that require a privileged install (this script never uses sudo). Install unblob manually, then re-run."
    fi
    log "unblob: $(command -v unblob)"
}

# PatchDiff mode: an exclusive, early check -- the dashboard and every flag
# below are for the single-image loop only, and don't apply here.
if [ "${1:-}" = "--pd" ]; then
    [ -n "${2:-}" ] && [ -n "${3:-}" ] || {
        printf '\033[31m[svami] error:\033[0m usage: %s --pd <old-firmware> <new-firmware>\n' "$0" >&2
        exit 1
    }
    resolve_input() {
        if [ -f "$1" ]; then
            printf '%s\n' "$1"
        elif [ -f "$INPUT_DIR/$1" ]; then
            printf '%s\n' "$INPUT_DIR/$1"
        else
            printf '%s\n' "$1"
        fi
    }
    PD_OLD="$(resolve_input "$2")"
    PD_NEW="$(resolve_input "$3")"

    log "checking the toolchain ..."
    ensure_rust
    log "cargo: $(cargo --version)"
    ensure_unblob
    log "building the pipeline (svami/) in release mode (fetches + compiles dependencies) ..."
    cargo build --release || die "pipeline build failed."
    [ -x "$BIN" ] || die "pipeline binary not built at $BIN."

    [ -f "$PD_OLD" ] || die "PatchDiff old firmware not found: $PD_OLD"
    [ -f "$PD_NEW" ] || die "PatchDiff new firmware not found: $PD_NEW"
    mkdir -p "$OUTPUT_DIR" || die "cannot create output directory $OUTPUT_DIR."
    old_stem="$(basename -- "$PD_OLD")"; old_stem="${old_stem%.*}"
    new_stem="$(basename -- "$PD_NEW")"; new_stem="${new_stem%.*}"
    deliverable_dir="$OUTPUT_DIR/${old_stem}__vs__${new_stem}"
    report="$deliverable_dir/${old_stem}__vs__${new_stem}_report.pdf"

    echo
    log "=== PatchDiff: $(basename -- "$PD_OLD") vs $(basename -- "$PD_NEW") ==="
    rm -rf "$RUN_DIR"
    rm -rf "$deliverable_dir"

    if "$BIN" "$PD_OLD" --diff "$PD_NEW" && [ -f "$report" ]; then
        log "output achieved: $report ($(wc -c <"$report") bytes)"
        rm -rf "$RUN_DIR"
        exit 0
    else
        warn "PatchDiff run failed, or no report was produced."
        rm -rf "$RUN_DIR"
        exit 1
    fi
fi

PIPELINE=0
NO_DASH=0
DO_INSTALL=1
FORCE=0
KEEP_RUN=0
WATCH=0
for arg in "$@"; do
    case "$arg" in
        --pipeline) PIPELINE=1 ;;
        --no-dash) NO_DASH=1 ;;
        --no-install) DO_INSTALL=0 ;;
        --force) FORCE=1 ;;
        --keep-run) KEEP_RUN=1 ;;
        --watch) WATCH=1 ;;
        -h|--help)
            sed -n '2,32p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *) echo "unknown option: $arg" >&2; exit 2 ;;
    esac
done

# -------------------------------------------------------------------------
# Build the pipeline workspace. Fetches and compiles every pinned dependency;
# also checks for unblob, which Stage 1 extraction needs.
# -------------------------------------------------------------------------
build_pipeline() {
    log "checking the toolchain ..."
    ensure_rust
    log "cargo: $(cargo --version)"
    ensure_unblob

    log "building the pipeline (svami/) in release mode (fetches + compiles dependencies) ..."
    cargo build --release || die "pipeline build failed."
}

# -------------------------------------------------------------------------
# The six-stage pipeline loop: process every input in ../input one at a time,
# writing exactly one deliverable directory per input in ../output.
# -------------------------------------------------------------------------
run_pipeline() {
    [ -x "$BIN" ] || die "pipeline binary not built at $BIN (run without --no-install)."
    [ -d "$INPUT_DIR" ] || die "input directory $INPUT_DIR does not exist."
    mkdir -p "$OUTPUT_DIR" || die "cannot create output directory $OUTPUT_DIR."

    shopt -s nullglob
    local inputs=()
    local f
    for f in "$INPUT_DIR"/*; do
        [ -f "$f" ] && inputs+=("$f")
    done
    shopt -u nullglob

    if [ "${#inputs[@]}" -eq 0 ]; then
        log "no input files in $INPUT_DIR — nothing to do."
        return 0
    fi
    log "found ${#inputs[@]} input file(s) to process."

    local total=0 succeeded=0 skipped=0 failed=0
    local input fname stem deliverable_dir report
    for input in "${inputs[@]}"; do
        total=$((total + 1))
        fname="$(basename -- "$input")"
        stem="${fname%.*}"
        deliverable_dir="$OUTPUT_DIR/${stem}"
        report="$deliverable_dir/${stem}_report.pdf"

        echo
        log "=== [$total/${#inputs[@]}] $fname ==="

        if [ "$FORCE" -eq 0 ] && [ -f "$report" ]; then
            log "report already present ($report) — skipping (use --force to redo)."
            skipped=$((skipped + 1))
            continue
        fi

        # Each run starts from the raw input with a clean working directory, so
        # no intermediate state carries between images.
        rm -rf "$RUN_DIR"
        rm -rf "$deliverable_dir"

        if "$BIN" "$input"; then
            if [ -f "$report" ]; then
                log "output achieved: $report ($(wc -c <"$report") bytes)"
                succeeded=$((succeeded + 1))
            else
                warn "pipeline exited 0 but no report was produced for $fname."
                failed=$((failed + 1))
            fi
        else
            warn "pipeline failed on $fname."
            failed=$((failed + 1))
        fi

        # Clean this run's intermediates; only the report in ../output persists.
        [ "$KEEP_RUN" -eq 0 ] && rm -rf "$RUN_DIR"
    done

    echo
    log "done. processed $total: $succeeded succeeded, $skipped skipped, $failed failed."
    log "reports are in $OUTPUT_DIR/"
    [ "$failed" -eq 0 ]
}

# =========================================================================
# PIPELINE MODE — run only the toolchain. This is how the dashboard invokes
# the real work (it passes --pipeline --keep-run --no-install [--force]), and
# also the path taken by --no-dash. No dashboard is launched here, so there
# is no recursion.
# =========================================================================
if [ "$PIPELINE" -eq 1 ]; then
    [ "$DO_INSTALL" -eq 1 ] && build_pipeline
    run_pipeline
    exit $?
fi

# =========================================================================
# LAUNCHER MODE (default) — build everything, then hand off to the dashboard,
# which runs the pipeline via this same script in --pipeline mode.
# =========================================================================
[ "$DO_INSTALL" -eq 1 ] && build_pipeline

if [ "$NO_DASH" -eq 1 ]; then
    log "running the pipeline directly (no dashboard) ..."
    run_pipeline
    exit $?
fi

log "building the dashboard (svami/dash/, isolated crate) ..."
( cd "$DASH_DIR" && cargo build --release ) || die "dashboard build failed."

# Tell the dashboard exactly where the pipeline and its data dirs are, so it
# resolves them regardless of the directory it ends up running from.
export SVAMI_DIR="$SCRIPT_DIR"
export SVAMI_OUTPUT_DIR="$SCRIPT_DIR/$OUTPUT_DIR"
export SVAMI_OUTPUT_AFL_DIR="$SCRIPT_DIR/$OUTPUT_AFL_DIR"

dash_args=()
[ "$FORCE" -eq 1 ] && dash_args+=("--force")
[ "$WATCH" -eq 1 ] && dash_args+=("--watch")

log "launching the dashboard (it runs the pipeline for you) ..."
cd "$DASH_DIR" || die "cannot enter $DASH_DIR."
exec ./target/release/svami-dash "${dash_args[@]}"
