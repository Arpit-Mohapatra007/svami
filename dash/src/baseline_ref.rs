//! Hard-coded AFL++/qemuafl reference figures — read-only, used only when
//! this session has no live ../output_afl/<candidate>/out/default/
//! fuzzer_stats of its own (i.e. the baseline script was never run on this
//! machine). Taken from the updated qemuafl baseline in
//! svami_vs_afl_full_comparison.pdf, measured on a *different* machine (13th
//! Gen Intel i5-1340P, per docs/CONSTRAINTS_DECLARATION.md) than whatever
//! runs this dashboard
//! session. Every scorecard row that falls back to this table says so
//! explicitly in its Source column (`SOURCE_NOTE`) — never silently mixed
//! in as if it were this run's own hardware. A live fuzzer_stats file under
//! ../output_afl/ (same machine as this session) always takes priority; see
//! app::push_metrics_scorecard.

pub struct RefBaseline {
    pub execs_per_sec: f64,
    pub finds: u32,
}

/// `None` means the recorded baseline has no usable number for that
/// candidate (its AFL++ dry run never completed — `multiWAN`, `httpd`),
/// not a zero.
pub fn lookup(basename: &str) -> Option<RefBaseline> {
    // AFL++ QEMU-mode (qemuafl) throughput (execs/sec) and confirmed findings
    // per candidate, from the updated baseline in
    // svami_vs_afl_full_comparison.pdf (AFL++ "throughput=… execs/sec",
    // "confirmed=…"). multiWAN and httpd have no stats (AFL++ dry run never
    // completed), so they are intentionally absent — lookup returns None.
    const TABLE: &[(&str, f64, u32)] = &[
        ("minidlna", 2.0, 0),
        ("miniupnpd", 552.0, 0),
        ("smbd", 22.0, 0),
        ("88ip", 662.0, 0),
        ("nginx", 286.0, 0),
        ("l2tpd", 1.0, 0),
        ("udhcpd", 508.0, 0),
    ];
    TABLE
        .iter()
        .find(|(name, ..)| *name == basename)
        .map(|&(_, execs_per_sec, finds)| RefBaseline {
            execs_per_sec,
            finds,
        })
}

#[allow(dead_code)]
pub const SOURCE_NOTE: &str = "recorded, i5-1340P, docs/TECHNICAL_NOTE.md §4 (different machine)";
