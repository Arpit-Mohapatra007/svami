//! svami-dash — a read-only, isolated live dashboard for the SVAMI pipeline.
//!
//! This binary never edits, builds, or depends on anything under ../svami.
//! It launches ../svami/run.sh as a child process, reads its stdout/stderr,
//! and separately polls ../svami/run/ and ../output/ for the JSON files the
//! pipeline already writes. If this crate panics or fails to build, the
//! pipeline itself is completely unaffected — run ../svami/run.sh directly.
//!
//! Usage:
//!   ./run.sh              launch run.sh and show the live dashboard
//!   ./run.sh --force      same, but forward --force to run.sh so inputs
//!                         that already have a report get reprocessed too
//!                         (run.sh itself only redoes an input with
//!                         --force; without it, it just logs "skipping")
//!   ./run.sh --watch      don't launch anything; only read an
//!                         already-running (or already-finished) pipeline's
//!                         run/ and output/ — --force has no effect here

mod app;
mod baseline_ref;
mod parse;
mod process;
mod ui;
mod watch;

// `schemas` deliberately mirrors every field of the real pipeline's stage
// JSON (so a future pipeline-side field addition is still parseable, not a
// parse error) even though the UI only displays a subset today — hence the
// otherwise-noisy unused-field warnings across the whole module.
#[allow(dead_code)]
mod schemas;

use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crossterm::event::{self, Event as CEvent, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;

use app::App;
use process::{PipelineProcess, Stream};

const POLL_TICK: Duration = Duration::from_millis(150);
const DISK_SCAN_INTERVAL: Duration = Duration::from_millis(500);

fn main() -> io::Result<()> {
    // This dashboard lives at <...>/svami/dash/, nested inside the pipeline
    // folder. The pipeline itself is the parent (../), and its data dirs
    // (input/output/Output_afl) are the pipeline's siblings (../../), which
    // is where ../run.sh writes its reports. The top-level run.sh launches
    // this binary from svami/dash/, so these relatives resolve correctly.
    // Env overrides are honored first for anyone running it from elsewhere.
    let dash_dir = std::env::current_dir()?;
    let svami_dir = std::env::var_os("SVAMI_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| dash_dir.join(".."));
    let output_dir = std::env::var_os("SVAMI_OUTPUT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| dash_dir.join("../../output"));
    let output_afl_dir = std::env::var_os("SVAMI_OUTPUT_AFL_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| dash_dir.join("../../output_afl"));
    let run_sh = svami_dir.join("run.sh");

    if !run_sh.is_file() {
        eprintln!(
            "svami-dash: {} not found. Run this from svami-dash/ (its own run.sh \
             keeps you there), with ../svami holding the real pipeline.",
            run_sh.display()
        );
        return Ok(());
    }

    let watch_only = std::env::args().any(|a| a == "--watch");
    // run.sh itself only reprocesses an input whose report already exists in
    // ../output when given --force (otherwise it logs "skipping" and does
    // nothing visible) — so the dashboard needs the same flag, forwarded
    // straight through, or a rerun against already-reported input looks
    // like the dashboard is just doing nothing.
    let force = std::env::args().any(|a| a == "--force");

    let mut app = App::new();
    let mut proc = if watch_only {
        None
    } else {
        // `--pipeline` tells the single svami/run.sh to run only the six-stage
        // toolchain loop (not re-launch this dashboard), so there is no
        // recursion; `--keep-run` leaves run/ readable, `--no-install` skips
        // the rebuild the launcher already did.
        let mut extra_args: Vec<&str> = vec!["--pipeline", "--keep-run", "--no-install"];
        if force {
            extra_args.push("--force");
        }
        match PipelineProcess::launch(&run_sh, &extra_args) {
            Ok((p, mode)) => {
                app.push_log(format!("launched run.sh via {mode}."));
                Some(p)
            }
            Err(err) => {
                app.push_log(format!("failed to launch run.sh: {err}"));
                // No child was ever started, so there is nothing to wait on
                // and `is_running()` would otherwise default to `Running`
                // forever — the same "is it still going?" dilemma this
                // dashboard exists to avoid, just at the other end of the
                // run instead of at exit.
                app.set_process_stopped(false, format!("never launched: {err}"));
                None
            }
        }
    };
    if watch_only {
        app.set_watch_only();
        app.push_log("--watch mode: not launching run.sh, only reading run/ and output/.".into());
        app.push_log("Run ./run.sh yourself with --keep-run so run/ stays readable.".into());
    } else if force {
        app.push_log("--force: forwarding --force to run.sh, so already-reported inputs are reprocessed too.".into());
    }

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let result = run_loop(
        &mut terminal,
        &mut app,
        &mut proc,
        &svami_dir,
        &output_dir,
        &output_afl_dir,
    );

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    if let Some(p) = proc.as_mut() {
        if app.quit {
            p.kill();
        }
    }

    result
}

fn run_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut App,
    proc: &mut Option<PipelineProcess>,
    svami_dir: &Path,
    output_dir: &Path,
    output_afl_dir: &Path,
) -> io::Result<()> {
    let mut last_scan = Instant::now() - DISK_SCAN_INTERVAL;

    loop {
        // Drain every pending log line from the child process, if any.
        if let Some(p) = proc.as_mut() {
            while let Ok((stream, line)) = p.rx.try_recv() {
                let ev = parse::parse_line(&line);
                app.apply(ev);
                if stream == Stream::Err {
                    app.push_log(format!("[stderr] {line}"));
                }
            }
            if app.is_running() {
                if let Ok(Some(status)) = p.try_wait() {
                    app.set_process_stopped(status.success(), format!("{status}"));
                }
            }
        }

        if last_scan.elapsed() >= DISK_SCAN_INTERVAL {
            app.disk = watch::scan(svami_dir, output_dir, output_afl_dir);
            app.enrich_from_disk();
            last_scan = Instant::now();
        }

        terminal.draw(|f| ui::draw(f, app))?;

        if event::poll(POLL_TICK)? {
            if let CEvent::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press {
                    match key.code {
                        KeyCode::Char('q') | KeyCode::Esc => {
                            app.quit = true;
                        }
                        KeyCode::Up => app.scroll_back = app.scroll_back.saturating_add(1),
                        KeyCode::Down => app.scroll_back = app.scroll_back.saturating_sub(1),
                        KeyCode::PageUp => app.scroll_back = app.scroll_back.saturating_add(10),
                        KeyCode::PageDown => app.scroll_back = app.scroll_back.saturating_sub(10),
                        KeyCode::End => app.scroll_back = 0,
                        _ => {}
                    }
                }
            }
        }

        if app.quit {
            break;
        }
    }
    Ok(())
}
