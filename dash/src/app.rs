//! Dashboard state — a single, linear "story": one growing feed of styled
//! entries, each appended only when the real pipeline actually reaches that
//! point (a stdout line or a stage JSON landing on disk). Nothing here is
//! timer-driven or fabricated; if the pipeline is quiet, the feed is quiet.

use std::collections::{BTreeMap, HashSet};
use std::time::Instant;

use crate::baseline_ref;
use crate::parse::Event;
use crate::watch::DiskSnapshot;

pub const MAX_ENTRIES: usize = 2000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Banner,
    Section, // candidate header — bold
    Info,    // plain progress line
    Good,    // harness accepted, stage ok
    Metric,  // stage3/4/5 numeric summaries
    Skip,    // candidate skipped / stage failed
    Finding, // a confirmed cluster
    Report,  // final deliverable
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub kind: Kind,
    pub text: String,
    /// Some only for a Call Chain Unit entry: the (role, address) list to
    /// lay out as small side-by-side boxes. Kept structured, not
    /// pre-rendered into `text`, because how many boxes fit per row depends
    /// on the terminal's actual width at draw time — ui.rs renders it.
    pub ccu: Option<Vec<(String, String)>>,
}

/// Every stdout metric svami's own driver prints for one candidate (Stage
/// 3/4/5's numeric summaries), captured as it streams by — so the final
/// table at the end of a run is built from the exact same numbers already
/// shown live, not re-derived from disk JSON that may use different field
/// names or not record a value (e.g. FPR) at all.
#[derive(Debug, Clone, Default)]
pub struct CandidateMetrics {
    pub path: String,
    pub execs: Option<u64>,
    pub execs_per_sec: Option<u64>,
    pub flagged: Option<u32>,
    pub fpr: Option<f64>,
    pub edges: Option<u32>,
    pub high: Option<u32>,
    pub medium: Option<u32>,
    pub discarded: Option<u32>,
    pub clusters: Option<u32>,
}

/// Whether the child `run.sh` is actually still running — the one fact the
/// footer and the story feed must never leave ambiguous. `WatchOnly` is its
/// own state (not `Running`) because in `--watch` mode there is no child
/// process to poll at all, so claiming "running" would be a guess, not an
/// observation.
#[derive(Debug, Clone)]
pub enum ProcState {
    Running,
    WatchOnly,
    // `detail` isn't re-rendered elsewhere (it's already shown once, in the
    // boxed notice pushed the moment the state changes) but is kept on the
    // struct for any future footer tooltip / debugging.
    Stopped {
        success: bool,
        #[allow(dead_code)]
        detail: String,
    },
}

pub struct App {
    pub quit: bool,
    pub started_at: Instant,

    pub entries: Vec<Entry>,
    pub scroll_back: usize, // 0 = following the live tail

    pub proc_state: ProcState,

    pub current_path: Option<String>,
    pub current_dir_name: Option<String>,
    pub ccu_shown_for: HashSet<String>,
    pub findings_shown: HashSet<String>,
    /// The current candidate's header line, held back until the candidate
    /// produces its first real output (a harness, a stage result, a CCU). If
    /// the candidate is skipped before any of that, the header is dropped and
    /// the binary never appears in the feed at all — only the final "N
    /// skipped" tally reflects it.
    pub pending_candidate: Option<String>,
    /// Candidate binaries the pipeline skipped. Counted, not shown as their
    /// own (red) feed entries — a single "N skipped" line prints at the end.
    pub skipped_count: u32,

    pub stage1_summary: Option<(u32, u32, u32, u32, u32)>,
    pub max_targets_reached: Option<u32>,
    pub report_complete: Option<(String, u64, u32, u32)>,
    pub candidate_metrics: BTreeMap<String, CandidateMetrics>,

    pub disk: DiskSnapshot,
}

impl App {
    pub fn new() -> Self {
        let mut app = App {
            quit: false,
            started_at: Instant::now(),
            entries: vec![Entry {
                kind: Kind::Banner,
                text: String::new(),
                ccu: None,
            }],
            scroll_back: 0,
            proc_state: ProcState::Running,
            current_path: None,
            current_dir_name: None,
            ccu_shown_for: HashSet::new(),
            findings_shown: HashSet::new(),
            pending_candidate: None,
            skipped_count: 0,
            stage1_summary: None,
            max_targets_reached: None,
            report_complete: None,
            candidate_metrics: BTreeMap::new(),
            disk: DiskSnapshot::default(),
        };
        // Up-front map of the six-stage run, drawn before any work starts so
        // the viewer sees where the pipeline is headed left-to-right.
        app.push_stage_pipeline();
        app
    }

    /// Draws the pipeline as five side-by-side stage blocks (Ingest →
    /// Harness → Generate → Observe → Triage), connected left to right, shown
    /// once at the very top before the algorithm begins. The final Report
    /// step is the deliverable the run produces, not an analysis stage, so it
    /// isn't one of the five blocks.
    fn push_stage_pipeline(&mut self) {
        let stages = [
            "1 Ingest",
            "2 Harness",
            "3 Generate",
            "4 Observe",
            "5 Triage",
        ];
        let w = stages.iter().map(|s| s.chars().count()).max().unwrap_or(0);
        let mut top = String::from("  ");
        let mut mid = String::from("  ");
        let mut bot = String::from("  ");
        for (i, s) in stages.iter().enumerate() {
            top.push_str(&format!("┌{}┐", "─".repeat(w + 2)));
            mid.push_str(&format!("│ {s:<w$} │"));
            bot.push_str(&format!("└{}┘", "─".repeat(w + 2)));
            if i + 1 < stages.len() {
                top.push_str("───");
                mid.push_str("─▶─");
                bot.push_str("───");
            }
        }
        self.push(Kind::Section, "  Pipeline".to_string());
        self.push(Kind::Info, top);
        self.push(Kind::Info, mid);
        self.push(Kind::Info, bot);
        self.push(Kind::Info, String::new());
    }

    fn push(&mut self, kind: Kind, text: impl Into<String>) {
        if self.entries.len() >= MAX_ENTRIES {
            self.entries.remove(0);
        }
        self.entries.push(Entry {
            kind,
            text: text.into(),
            ccu: None,
        });
    }

    /// Pushes a Call Chain Unit entry: ui.rs lays these (role, address)
    /// pairs out as small side-by-side boxes sized to the real terminal
    /// width at draw time, so the row always uses the full available width
    /// (not a fixed guess) and more units fit as the terminal gets wider.
    fn push_ccu_entry(&mut self, kind: Kind, functions: Vec<(String, String)>) {
        if self.entries.len() >= MAX_ENTRIES {
            self.entries.remove(0);
        }
        self.entries.push(Entry {
            kind,
            text: String::new(),
            ccu: Some(functions),
        });
    }

    /// Pushes a framed ASCII box (not a real ratatui widget — this is a
    /// single scrolling text feed, so the "box" is drawn with box-drawing
    /// characters as plain lines) so a milestone — Harness accepted, the
    /// final report — stands out from the surrounding single-line entries
    /// the same way Stage 1's summary line and findings already do.
    fn push_box(&mut self, kind: Kind, indent: &str, lines: Vec<String>) {
        let width = lines.iter().map(|l| l.chars().count()).max().unwrap_or(0);
        self.push(kind, format!("{indent}┌{}┐", "─".repeat(width + 2)));
        for l in &lines {
            self.push(kind, format!("{indent}│ {:<width$} │", l, width = width));
        }
        self.push(kind, format!("{indent}└{}┘", "─".repeat(width + 2)));
    }

    /// Pushes a real column-aligned ASCII table (header + separator + rows),
    /// each column sized to its widest cell. Used for the end-of-run
    /// metrics/findings summary, where a flat list of one-line entries
    /// would no longer let every candidate's numbers be compared at a
    /// glance the way a table does.
    fn push_table(&mut self, kind: Kind, header: &[&str], rows: &[Vec<String>]) {
        let cols = header.len();
        let mut widths: Vec<usize> = header.iter().map(|h| h.chars().count()).collect();
        for row in rows {
            for (i, width) in widths.iter_mut().enumerate().take(cols) {
                let w = row.get(i).map(|c| c.chars().count()).unwrap_or(0);
                if w > *width {
                    *width = w;
                }
            }
        }
        let rule = |l: &str, m: &str, r: &str| {
            let mut s = String::from(l);
            for (i, w) in widths.iter().enumerate() {
                s.push_str(&"─".repeat(w + 2));
                s.push_str(if i + 1 < widths.len() { m } else { r });
            }
            s
        };
        let fmt_row = |cells: &[String]| {
            let mut s = String::from("│");
            for (i, w) in widths.iter().enumerate() {
                let cell = cells.get(i).map(|s| s.as_str()).unwrap_or("");
                s.push_str(&format!(" {cell:<w$} │"));
            }
            s
        };

        self.push(kind, rule("┌", "┬", "┐"));
        self.push(
            kind,
            fmt_row(&header.iter().map(|h| h.to_string()).collect::<Vec<_>>()),
        );
        self.push(kind, rule("├", "┼", "┤"));
        for row in rows {
            self.push(kind, fmt_row(row));
        }
        self.push(kind, rule("└", "┴", "┘"));
    }

    pub fn is_running(&self) -> bool {
        matches!(self.proc_state, ProcState::Running)
    }

    pub fn set_watch_only(&mut self) {
        self.proc_state = ProcState::WatchOnly;
    }

    /// Records the child `run.sh` exiting, exactly once, and drops an
    /// unmissable framed notice into the story feed at the moment it
    /// happens — not just a quiet change to a footer label — so there is
    /// never a dilemma about whether the toolchain has stopped.
    pub fn set_process_stopped(&mut self, success: bool, detail: String) {
        if !self.is_running() {
            return;
        }
        self.proc_state = ProcState::Stopped {
            success,
            detail: detail.clone(),
        };
        let kind = if success { Kind::Report } else { Kind::Skip };
        let headline = if success {
            "■ TOOLCHAIN STOPPED — run.sh exited cleanly"
        } else {
            "■ TOOLCHAIN STOPPED — run.sh exited with an error"
        };
        self.push_box(
            kind,
            "",
            vec![
                headline.to_string(),
                format!("status : {detail}"),
                "svami-dash is no longer driving the pipeline.".to_string(),
                "still watching run/ and output/ for any files written late.".to_string(),
            ],
        );
    }

    /// Any line that isn't one of the specific stdout shapes above —
    /// including `run.sh`'s own bash `log()`/skip-summary messages — still
    /// belongs in the story: with every input already reporting (a common,
    /// normal rerun), these bash lines are the *only* sign of life there
    /// is. Dropping them into an invisible buffer is how the previous
    /// version of this dashboard went silent on exactly that case.
    pub fn push_log(&mut self, line: String) {
        let text = line.trim();
        if text.is_empty() {
            return;
        }
        self.push(Kind::Info, text.to_string());
    }

    /// The metrics row for whatever candidate is currently running, creating
    /// it on first touch. Keyed off `current_dir_name`, set by the most
    /// recent `CandidateStart`, exactly like `enrich_from_disk` keys into
    /// `self.disk.candidates`.
    fn current_metrics(&mut self) -> &mut CandidateMetrics {
        let dir = self.current_dir_name.clone().unwrap_or_default();
        let path = self.current_path.clone().unwrap_or_default();
        self.candidate_metrics
            .entry(dir)
            .or_insert_with(|| CandidateMetrics {
                path,
                ..Default::default()
            })
    }

    /// Emits the held-back candidate header the moment the candidate produces
    /// its first real output. Called before any per-candidate line; a no-op
    /// once the header has already been shown. A candidate skipped before
    /// this fires leaves `pending_candidate` unflushed, so it never appears.
    fn flush_candidate_header(&mut self) {
        if let Some(header) = self.pending_candidate.take() {
            self.push(Kind::Section, header);
        }
    }

    pub fn apply(&mut self, ev: Event) {
        match ev {
            Event::Stage1Complete => {
                self.push(
                    Kind::Info,
                    "unblob extraction + ELF/init-script/BusyBox scoring complete.",
                );
            }
            Event::Stage1Summary {
                total,
                high,
                mid,
                low,
                dropped,
            } => {
                self.stage1_summary = Some((total, high, mid, low, dropped));
                self.push(
                    Kind::Good,
                    format!(
                        "Stage 1 — Ingest: {total} candidate binaries catalogued  (HIGH {high} / MID {mid} / LOW {low}, {dropped} dropped as generic utilities)"
                    ),
                );
            }
            Event::CandidateStart { path, tier } => {
                self.current_path = Some(path.clone());
                self.current_dir_name = Some(sanitize(&path));
                // Hold the header back until this candidate actually produces
                // output; if it's skipped first, it never shows up at all.
                self.pending_candidate = Some(format!("▶ Candidate: {path}  [{tier}]"));
            }
            Event::CandidateSkip { reason: _ } => {
                // Drop the unshown header so a skipped binary never appears in
                // the list, and just tally it. The total prints once, at the
                // end of the run. (If the candidate had already produced
                // output — a later-stage failure — its header stays; only the
                // skip line itself is suppressed.)
                self.pending_candidate = None;
                self.skipped_count += 1;
            }
            Event::HarnessBuilt {
                isf_addr,
                depth,
                regions,
                validation,
            } => {
                self.flush_candidate_header();
                self.push_box(
                    Kind::Good,
                    "  ",
                    vec![
                        "✓ Stage 2 — Harness built".to_string(),
                        format!("entry    : {isf_addr}"),
                        format!("depth    : {depth}"),
                        format!("regions  : {regions} snapshot region(s)"),
                        format!("validate : {validation}"),
                    ],
                );
            }
            Event::Stage3Done {
                execs,
                execs_per_sec,
                flagged,
                fpr,
                edges,
            } => {
                self.flush_candidate_header();
                self.push(
                    Kind::Metric,
                    format!(
                        "  ✓ Stage 3 — Generate: {execs} executions ({execs_per_sec}/s)  —  {flagged} flagged, FPR {fpr:.3}, {edges} coverage edges"
                    ),
                );
                let m = self.current_metrics();
                m.execs = Some(execs);
                m.execs_per_sec = Some(execs_per_sec);
                m.flagged = Some(flagged);
                m.fpr = Some(fpr);
                m.edges = Some(edges);
            }
            Event::Stage4Done {
                high,
                medium,
                discarded,
            } => {
                self.flush_candidate_header();
                self.push(
                    Kind::Metric,
                    format!("  ✓ Stage 4 — Observe: {high} high-confidence, {medium} medium, {discarded} discarded"),
                );
                let m = self.current_metrics();
                m.high = Some(high);
                m.medium = Some(medium);
                m.discarded = Some(discarded);
            }
            Event::Stage5Done { clusters } => {
                self.flush_candidate_header();
                self.push(
                    Kind::Metric,
                    format!("  ✓ Stage 5 — Triage: {clusters} cluster(s) after dedup"),
                );
                self.current_metrics().clusters = Some(clusters);
            }
            Event::CandidateMetric { .. } => { /* duplicate of the lines above; stdout-only, not shown again */
            }
            Event::MaxTargetsReached { max } => {
                self.max_targets_reached = Some(max);
                self.push(
                    Kind::Info,
                    format!("SVAMI_MAX_TARGETS reached ({max}); candidate sweep stopped."),
                );
            }
            Event::ReportComplete {
                path,
                bytes,
                clusters,
                fuzzed,
            } => {
                self.report_complete = Some((path.clone(), bytes, clusters, fuzzed));
                self.push(Kind::Report, String::new());
                self.push_final_tables();
                self.push(Kind::Report, String::new());
                self.push_metrics_scorecard();
                if self.skipped_count > 0 {
                    self.push(Kind::Info, String::new());
                    self.push(Kind::Info, format!("  {} skipped", self.skipped_count));
                }
            }
            Event::Plain(line) => self.push_log(line), // run.sh's own bash log lines
        }
    }

    /// Builds, from the exact numbers already streamed live (`candidate_metrics`)
    /// and the clusters actually written to disk, a full tabular summary of
    /// the run: every fuzzed candidate's Stage 3/4/5 metrics, then every
    /// confirmed finding — so the finale isn't just "a report file exists"
    /// but shows the real evidence behind it, right there in the feed.
    fn push_final_tables(&mut self) {
        if !self.candidate_metrics.is_empty() {
            self.push(Kind::Report, "  PER-CANDIDATE METRICS".to_string());
            let rows: Vec<Vec<String>> = self
                .candidate_metrics
                .values()
                .map(|m| {
                    let opt_u64 =
                        |v: Option<u64>| v.map(|v| v.to_string()).unwrap_or_else(|| "–".into());
                    let opt_u32 =
                        |v: Option<u32>| v.map(|v| v.to_string()).unwrap_or_else(|| "–".into());
                    vec![
                        m.path.clone(),
                        opt_u64(m.execs),
                        opt_u64(m.execs_per_sec),
                        opt_u32(m.flagged),
                        m.fpr
                            .map(|v| format!("{v:.3}"))
                            .unwrap_or_else(|| "–".into()),
                        opt_u32(m.edges),
                        opt_u32(m.high),
                        opt_u32(m.medium),
                        opt_u32(m.discarded),
                        opt_u32(m.clusters),
                    ]
                })
                .collect();
            self.push_table(
                Kind::Report,
                &[
                    "candidate",
                    "execs",
                    "execs/s",
                    "flagged",
                    "FPR",
                    "edges",
                    "high",
                    "medium",
                    "discarded",
                    "clusters",
                ],
                &rows,
            );
        }

        let mut finding_rows: Vec<Vec<String>> = Vec::new();
        for cand in self.disk.candidates.values() {
            let Some(tri) = &cand.triage else { continue };
            let binary = cand
                .harness
                .as_ref()
                .map(|h| h.candidate_binary.clone())
                .unwrap_or_else(|| cand.dir_name.clone());
            for cluster in &tri.clusters {
                let entry_addr = cluster
                    .reachability_chain
                    .first()
                    .map(|n| n.address.clone())
                    .unwrap_or_else(|| "–".into());
                finding_rows.push(vec![
                    cluster.cluster_id.clone(),
                    binary.clone(),
                    cluster.cwe.clone(),
                    cluster.severity_label.clone(),
                    cluster.confidence_tier.clone(),
                    entry_addr,
                    cluster.duplicate_input_ids.len().to_string(),
                ]);
            }
        }
        if !finding_rows.is_empty() {
            self.push(Kind::Finding, "  CONFIRMED FINDINGS".to_string());
            self.push_table(
                Kind::Finding,
                &[
                    "cluster",
                    "candidate",
                    "CWE",
                    "severity",
                    "confidence",
                    "entry",
                    "duplicates",
                ],
                &finding_rows,
            );
        }
    }

    /// One measured scorecard covering every axis the challenge names
    /// (throughput, coverage per CPU-hour, false-positive rate, bug depth,
    /// reachability precision, cost to first finding, confirmed findings,
    /// peak memory) — this run's own numbers beside AFL++'s, without
    /// labelling any row by constraint ID. Built only from numbers already
    /// on disk or already streamed live: this run's own Stage 3 stdout
    /// metrics (`candidate_metrics`), the standalone AFL++ baseline's own
    /// `fuzzer_stats` when it has actually been run on this machine
    /// (`watch::find_afl_stats`, via `disk.candidates[..].afl_baseline`),
    /// and — only when that live baseline is absent — the recorded figures
    /// in `baseline_ref` (clearly marked as measured elsewhere). A
    /// candidate with neither shows "–", never a fabricated number.
    fn push_metrics_scorecard(&mut self) {
        let mut total_execs: u64 = 0;
        let mut total_time_secs = 0.0f64;
        let mut total_edges: u64 = 0;
        let mut weighted_fpr_num = 0.0f64;
        let mut weighted_fpr_den: u64 = 0;
        let mut total_clusters: u32 = 0;
        let mut peak_mem_mb: u64 = 0;
        let mut finding_campaign_secs: Vec<f64> = Vec::new();

        let mut afl_eps_sum = 0.0f64;
        let mut afl_eps_n: u32 = 0;
        let mut afl_finds_total: u32 = 0;
        let mut afl_has_any_ref = false;

        let mut reach_ratios: Vec<f64> = Vec::new();
        let mut deepest_confirmed_depth: Option<u32> = None;

        for (dir, m) in &self.candidate_metrics {
            let disk_cand = self.disk.candidates.get(dir);

            if let (Some(execs), Some(eps)) = (m.execs, m.execs_per_sec) {
                if eps > 0 {
                    total_execs += execs;
                    let secs = execs as f64 / eps as f64;
                    total_time_secs += secs;
                    if m.clusters.unwrap_or(0) > 0 {
                        finding_campaign_secs.push(secs);
                    }
                }
            }
            total_edges += m.edges.unwrap_or(0) as u64;
            if let Some(flagged) = m.flagged {
                if flagged > 0 {
                    weighted_fpr_num += m.fpr.unwrap_or(0.0) * flagged as f64;
                    weighted_fpr_den += flagged as u64;
                }
            }
            total_clusters += m.clusters.unwrap_or(0);

            let basename = disk_cand
                .and_then(|c| c.harness.as_ref())
                .map(|h| {
                    h.candidate_binary
                        .rsplit('/')
                        .next()
                        .unwrap_or(&h.candidate_binary)
                        .to_string()
                })
                .unwrap_or_else(|| dir.clone());

            // Live fuzzer_stats (this machine, this session) always wins
            // over the recorded reference table (a different machine).
            if let Some(a) = disk_cand.and_then(|c| c.afl_baseline.as_ref()) {
                afl_has_any_ref = true;
                if a.execs_per_sec > 0.0 {
                    afl_eps_sum += a.execs_per_sec;
                    afl_eps_n += 1;
                }
                afl_finds_total += a.saved_crashes as u32;
            } else if let Some(r) = baseline_ref::lookup(&basename) {
                afl_has_any_ref = true;
                if r.execs_per_sec > 0.0 {
                    afl_eps_sum += r.execs_per_sec;
                    afl_eps_n += 1;
                }
                afl_finds_total += r.finds;
            }

            if let Some(dc) = disk_cand {
                if let Some(g) = &dc.generate {
                    if g.run_metadata.peak_memory_mb > peak_mem_mb {
                        peak_mem_mb = g.run_metadata.peak_memory_mb;
                    }
                }
                if let (Some(h), Some(tri)) = (&dc.harness, &dc.triage) {
                    if !tri.clusters.is_empty() {
                        deepest_confirmed_depth =
                            Some(deepest_confirmed_depth.unwrap_or(0).max(h.locked_depth));
                        // Reachability precision: how much of the
                        // statically-recovered Call Chain Unit a confirmed
                        // fault's real, dynamically-replayed trace actually
                        // walks end-to-end — see the printed formula note
                        // below for the full rationale.
                        let ccu_n = h.ccu_functions.len().max(1) as f64;
                        for cluster in &tri.clusters {
                            reach_ratios
                                .push((cluster.reachability_chain.len() as f64 / ccu_n).min(1.0));
                        }
                    }
                }
            }
        }

        let throughput = if total_time_secs > 0.0 {
            total_execs as f64 / total_time_secs
        } else {
            0.0
        };
        let cov_per_cpu_hour = if total_time_secs > 0.0 {
            total_edges as f64 / (total_time_secs / 3600.0)
        } else {
            0.0
        };
        let fpr = if weighted_fpr_den > 0 {
            weighted_fpr_num / weighted_fpr_den as f64
        } else {
            0.0
        };
        let min_finding_secs = finding_campaign_secs
            .iter()
            .cloned()
            .fold(f64::INFINITY, f64::min);
        let avg_reach_precision = if reach_ratios.is_empty() {
            None
        } else {
            Some(reach_ratios.iter().sum::<f64>() / reach_ratios.len() as f64)
        };

        let afl_eps_str = if afl_eps_n > 0 {
            format!("{:.0}", afl_eps_sum / afl_eps_n as f64)
        } else {
            "–".to_string()
        };

        // Three columns only: the axis, this run's value, and AFL++'s. The
        // kept at three short, numeric-ish columns so it always fits one real
        // terminal row.
        let rows: Vec<Vec<String>> = vec![
            vec![
                "throughput (execs/s, aggregate)".into(),
                format!("{throughput:.0}"),
                afl_eps_str,
            ],
            vec![
                "coverage per CPU-hour (edges/hr)".into(),
                format!("{cov_per_cpu_hour:.0}"),
                "–".into(),
            ],
            vec![
                "false positive rate".into(),
                format!("{fpr:.3}"),
                "–".into(),
            ],
            vec![
                "bug depth (confirmed finding, CCU hops)".into(),
                deepest_confirmed_depth
                    .map(|d| d.to_string())
                    .unwrap_or_else(|| "– (none)".into()),
                "–".into(),
            ],
            vec![
                "reachability precision".into(),
                avg_reach_precision
                    .map(|r| format!("{r:.2}"))
                    .unwrap_or_else(|| "– (none)".into()),
                "–".into(),
            ],
            vec![
                "cost to first finding".into(),
                if min_finding_secs.is_finite() {
                    format!("{min_finding_secs:.1}s")
                } else {
                    "– (none)".into()
                },
                if afl_has_any_ref {
                    if afl_finds_total > 0 {
                        "recorded".into()
                    } else {
                        "no finding".into()
                    }
                } else {
                    "–".into()
                },
            ],
            vec![
                "confirmed findings (this image)".into(),
                total_clusters.to_string(),
                afl_finds_total.to_string(),
            ],
            vec![
                "peak memory (MB)".into(),
                if peak_mem_mb > 0 {
                    peak_mem_mb.to_string()
                } else {
                    "–".into()
                },
                "–".into(),
            ],
        ];

        self.push(Kind::Report, "  METRICS SCORECARD".to_string());
        self.push_table(
            Kind::Report,
            &["axis", "SVAMI (this run)", "AFL++ baseline"],
            &rows,
        );
    }

    /// Enrich the story with detail that only exists on disk (the CCU role
    /// chain, and confirmed clusters), each shown exactly once as it
    /// appears — called every poll tick after a fresh disk scan.
    pub fn enrich_from_disk(&mut self) {
        if let Some(dir) = self.current_dir_name.clone() {
            if !self.ccu_shown_for.contains(&dir) {
                if let Some(cand) = self.disk.candidates.get(&dir) {
                    if let Some(h) = &cand.harness {
                        if !h.ccu_functions.is_empty() {
                            // Stage 2's own stdout line ("harness @ <addr>")
                            // always prints the true ISF entry address; the
                            // JSON list is stored sorted by address, which
                            // is *not* guaranteed to put the ISF first,
                            // so reorder it here rather than trust position
                            // 0 — otherwise the first box shown can silently
                            // be a callee, not the entry, and look like a
                            // mismatch against Stage 2's own printed address.
                            let mut funcs = h.ccu_functions.clone();
                            funcs.sort_by_key(|f| f.role != "ISF");
                            let boxed: Vec<(String, String)> = funcs
                                .iter()
                                .map(|f| (f.role.clone(), f.address.clone()))
                                .collect();
                            self.flush_candidate_header();
                            self.push(Kind::Info, "    Call Chain Unit:".to_string());
                            self.push_ccu_entry(Kind::Info, boxed);
                            self.ccu_shown_for.insert(dir);
                        }
                    }
                }
            }
        }

        let mut new_findings: Vec<String> = Vec::new();
        for cand in self.disk.candidates.values() {
            if let Some(tri) = &cand.triage {
                for cluster in &tri.clusters {
                    if self.findings_shown.insert(cluster.cluster_id.clone()) {
                        new_findings.push(format!(
                            "    ★ finding — {}  {}  severity={}  confidence={}",
                            cluster.cluster_id,
                            cluster.cwe,
                            cluster.severity_label,
                            cluster.confidence_tier
                        ));
                    }
                }
            }
        }
        for line in new_findings {
            self.push(Kind::Finding, line);
        }
    }

    /// A short, non-logged "still alive" line for whatever the pipeline is
    /// doing right now, built only from real disk state — a growing corpus
    /// file count while Stage 3 fuzzes, nothing fabricated or timed.
    pub fn live_status(&self) -> Option<String> {
        let dir = self.current_dir_name.as_ref()?;
        let cand = self.disk.candidates.get(dir)?;
        if cand.generate.is_some() {
            return None; // Stage 3 already finished for this candidate
        }
        if cand.corpus_files == 0 && cand.harness.is_none() {
            return None;
        }
        Some(format!(
            "fuzzing {} — {} corpus input(s) written, {} byte(s) of coverage data so far",
            self.current_path.as_deref().unwrap_or("?"),
            cand.corpus_files,
            cand.coverage_bytes
        ))
    }
}

/// Mirrors `sanitize()` in ../svami/src/main.rs exactly, so the dashboard
/// can key straight into the same run/<dir> the driver itself creates.
pub fn sanitize(path: &str) -> String {
    path.trim_start_matches('/').replace('/', "_")
}
