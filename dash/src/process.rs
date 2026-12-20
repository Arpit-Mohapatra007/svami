//! Spawns the real pipeline (`../svami/run.sh --keep-run --no-install`) as a
//! child process and streams its stdout/stderr lines back without ever
//! touching the pipeline's own code. `--keep-run` is the one existing,
//! documented run.sh flag that keeps `run/` around after each image so this
//! dashboard can keep reading it; `--no-install` skips rebuilding, since the
//! bootstrap/first `cargo build --release` is assumed already done.
//!
//! Launched through `script(1)` rather than a plain pipe. A program's
//! stdout is only line-buffered when it's a real terminal; piped straight
//! into a Rust `Stdio::piped()`, Rust (like most languages/libc) switches it
//! to full block buffering, so every `println!` the pipeline does sits
//! unflushed until the process exits — the dashboard would then see the
//! entire run appear at once at the end, looking frozen the whole time it
//! was actually working. `script` allocates the child a real pseudo-TTY, so
//! its own `isatty()` check is true and it line-buffers normally, exactly
//! as if run directly in a terminal. Confirmed empirically on 2026-12-05: a
//! real campaign (unblob extraction, 192 candidates, two Stage 2-5 attempts)
//! that completed in ~29s was entirely invisible until process exit without
//! this, and streamed live with it.
//!
//! The child's stdin is always `/dev/null`, never inherited. `script`'s
//! whole purpose is proxying bytes between the controlling terminal and the
//! pty it allocates — left to inherit our real stdin, it reads the same
//! terminal our own raw-mode `crossterm` event loop is reading, and the
//! pty's local echo bounces stray bytes (e.g. mouse-motion escape sequences
//! a terminal emits even without mouse capture enabled) straight back out
//! onto its stdout, which lands in our feed as literal garbage text. The
//! pipeline is a one-shot batch run and never needs real interactive input,
//! so cutting stdin off entirely is free.
//!
//! If `script` isn't installed, this falls back to `stdbuf -oL -eL` (forces
//! line-buffered stdio without a pty) and, failing that, to a direct pipe —
//! live streaming is lost in that last case, but the pipeline still runs
//! rather than the dashboard refusing to start it at all. `launch` reports
//! which of the three it actually used.

use std::io::{self, BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    Out,
    Err,
}

/// One streamed line from the child, tagged by which stream it came from.
type Msg = (Stream, String);

pub struct PipelineProcess {
    child: Child,
    pub rx: Receiver<Msg>,
}

impl PipelineProcess {
    /// Returns the running process together with a short, human-readable
    /// description of which launch method actually worked — surfaced by
    /// the caller so a degraded (non-live) fallback is reported, not silent.
    pub fn launch(run_sh: &Path, extra_args: &[&str]) -> io::Result<(Self, &'static str)> {
        let (mut child, mode) = match spawn_via_script(run_sh, extra_args) {
            Ok(c) => (c, "script (live, line-buffered output)"),
            Err(e) if e.kind() == io::ErrorKind::NotFound => match spawn_via_stdbuf(run_sh, extra_args) {
                Ok(c) => (c, "stdbuf -oL -eL (live, line-buffered output, no pty — script(1) not found)"),
                Err(e2) if e2.kind() == io::ErrorKind::NotFound => (
                    spawn_direct(run_sh, extra_args)?,
                    "direct pipe (no line-buffering wrapper found — output may arrive in bursts, not live)",
                ),
                Err(e2) => return Err(e2),
            },
            Err(e) => return Err(e),
        };

        let (tx, rx): (Sender<Msg>, Receiver<Msg>) = mpsc::channel();

        if let Some(out) = child.stdout.take() {
            spawn_reader(out, Stream::Out, tx.clone());
        }
        if let Some(err) = child.stderr.take() {
            spawn_reader(err, Stream::Err, tx);
        }

        Ok((PipelineProcess { child, rx }, mode))
    }

    pub fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        self.child.try_wait()
    }

    pub fn kill(&mut self) {
        let _ = self.child.kill();
    }
}

fn spawn_via_script(run_sh: &Path, extra_args: &[&str]) -> io::Result<Child> {
    // The child's real stdout and stderr both land on the one pty `script`
    // allocates, so they arrive merged and indistinguishable on script's
    // own stdout; everything from it is tagged Stream::Out. script's own
    // stderr (rare: e.g. "command not found") stays Err.
    let mut full_cmd = shell_quote(&run_sh.to_string_lossy());
    for a in extra_args {
        full_cmd.push(' ');
        full_cmd.push_str(&shell_quote(a));
    }
    Command::new("script")
        .args(["-qefc", &full_cmd, "/dev/null"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
}

fn spawn_via_stdbuf(run_sh: &Path, extra_args: &[&str]) -> io::Result<Child> {
    Command::new("stdbuf")
        .arg("-oL")
        .arg("-eL")
        .arg(run_sh)
        .args(extra_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
}

fn spawn_direct(run_sh: &Path, extra_args: &[&str]) -> io::Result<Child> {
    Command::new(run_sh)
        .args(extra_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
}

/// Single-quote for a POSIX shell command string, escaping any embedded
/// single quote. Good enough for our own fixed paths/flags; not a general
/// shell-injection-safe parser, but nothing here comes from untrusted input.
fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn spawn_reader<R: std::io::Read + Send + 'static>(pipe: R, stream: Stream, tx: Sender<Msg>) {
    thread::spawn(move || {
        let reader = BufReader::new(pipe);
        for line in reader.lines() {
            match line {
                Ok(l) => {
                    if tx.send((stream, l)).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
}
