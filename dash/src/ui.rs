//! Single-pane "story" rendering — no tabs. One growing, auto-scrolling feed
//! of real pipeline milestones, oldest at top, newest at bottom, so it reads
//! like a log of work actually happening rather than a dashboard you have to
//! navigate.

use std::time::Instant;

use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};
use ratatui::Frame;

use crate::app::{App, Kind, ProcState};

const BANNER: &str = r#"███████╗██╗   ██╗ █████╗ ███╗   ███╗██╗
██╔════╝██║   ██║██╔══██╗████╗ ████║██║
███████╗██║   ██║███████║██╔████╔██║██║
╚════██║╚██╗ ██╔╝██╔══██║██║╚██╔╝██║██║
███████║ ╚████╔╝ ██║  ██║██║ ╚═╝ ██║██║
╚══════╝  ╚═══╝  ╚═╝  ╚═╝╚═╝     ╚═╝╚═╝"#;

const SPINNER: [char; 8] = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧'];

pub fn draw(f: &mut Frame, app: &App) {
    let area = f.area();
    let live = live_box_content(app);
    let live_h: u16 = live
        .as_ref()
        .map(|(_, lines)| lines.len() as u16 + 2)
        .unwrap_or(0);
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(5),
            Constraint::Length(live_h),
            Constraint::Length(1),
        ])
        .split(area);

    draw_story(f, chunks[0], app);
    if let Some((title, lines)) = live {
        draw_live_box(f, chunks[1], &title, &lines);
    }
    draw_footer(f, chunks[2], app);
}

/// What, if anything, is live right now and deserves its own small bordered
/// box above the footer: files pouring in while Stage 1 extracts (the only
/// sign of life Stage 1 has, long before its own summary line prints), or
/// else the existing fuzzing corpus-growth status. Real content only —
/// never shown when the pipeline has nothing new to report.
fn live_box_content(app: &App) -> Option<(String, Vec<String>)> {
    if app.stage1_summary.is_none() {
        if let Some(ep) = &app.disk.extracting {
            if ep.file_count > 0 {
                let mut lines = vec![format!(
                    "files extracted so far: {}{}",
                    ep.file_count,
                    if ep.capped { "+" } else { "" }
                )];
                for name in &ep.recent {
                    lines.push(format!("  ⇣ {name}"));
                }
                return Some((" ⇣ Stage 1 — extracting firmware ⇣ ".to_string(), lines));
            }
        }
    }
    app.live_status()
        .map(|status| (" ⟳ live ".to_string(), vec![status]))
}

fn draw_live_box(f: &mut Frame, area: Rect, title: &str, lines: &[String]) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Yellow))
        .title(title.to_string())
        .title_alignment(Alignment::Center);
    let inner = block.inner(area);
    f.render_widget(block, area);

    let elapsed = Instant::now().duration_since(app_epoch()).as_secs();
    let spin = SPINNER[(elapsed as usize) % SPINNER.len()];
    let mut text: Vec<Line> = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        let prefix = if i == 0 {
            format!("{spin} ")
        } else {
            String::new()
        };
        text.push(Line::from(Span::styled(
            format!("{prefix}{l}"),
            Style::default().fg(Color::Yellow),
        )));
    }
    f.render_widget(Paragraph::new(text), inner);
}

// A process-wide fixed instant so the live box's spinner animates without
// needing `App` to hand down its own clock here — any monotonic start point
// works since only the elapsed delta modulo the spinner length is used.
fn app_epoch() -> Instant {
    use std::sync::OnceLock;
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    *EPOCH.get_or_init(Instant::now)
}

fn render_line(kind: Kind, text: &str) -> Line<'static> {
    let style = match kind {
        Kind::Banner => Style::default().fg(Color::Green),
        Kind::Section => Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
        Kind::Info => Style::default().fg(Color::Gray),
        Kind::Good => Style::default().fg(Color::Cyan),
        Kind::Metric => Style::default().fg(Color::White),
        Kind::Skip => Style::default().fg(Color::Red),
        Kind::Finding => Style::default()
            .fg(Color::Magenta)
            .add_modifier(Modifier::BOLD),
        Kind::Report => Style::default()
            .fg(Color::Green)
            .add_modifier(Modifier::BOLD),
    };
    Line::from(Span::styled(text.to_string(), style))
}

/// Lays out a Call Chain Unit as small side-by-side boxes — content kept to
/// a single-letter role plus the bare hex address so more units fit per
/// row — packing as many as actually fit the real terminal width (`avail`),
/// recomputed fresh every frame, so a wide terminal fills its full width
/// (including the right half) instead of a fixed small guess. Boxes are
/// joined by a full arrow (`──▶──`) centered on the middle, content line,
/// with matching plain dashes above and below so the border reads as one
/// continuous connected line with the arrowhead sitting in its middle.
fn render_ccu_lines(functions: &[(String, String)], avail: u16) -> Vec<Line<'static>> {
    const INDENT: &str = "    ";
    const CONNECTOR: usize = 3; // "───" / "─▶─"

    if functions.is_empty() {
        return Vec::new();
    }

    let content_width = functions
        .iter()
        .map(|(role, addr)| cell_text(role, addr).chars().count())
        .max()
        .unwrap_or(0);
    let box_width = content_width + 4; // "│ " + content + " │"
                                       // The packing budget below must leave room for `INDENT`, which every
                                       // produced row is prefixed with — omitting it let a packed row run
                                       // `INDENT`'s width past `avail`, triggering Paragraph's own `Wrap`
                                       // fallback on that single row (one real terminal row became two),
                                       // which the scroll math in `draw_story` never counted, undershooting
                                       // the true tail on any run with wide Call Chain Unit boxes.
    let avail = (avail as usize).saturating_sub(INDENT.chars().count());

    let mut per_row = 0usize;
    let mut used = 0usize;
    for _ in functions {
        let add = if per_row == 0 {
            box_width
        } else {
            box_width + CONNECTOR
        };
        if per_row > 0 && used + add > avail {
            break;
        }
        used += add;
        per_row += 1;
    }
    let per_row = per_row.max(1);

    let mut lines = Vec::new();
    for row in functions.chunks(per_row) {
        let mut top = String::from(INDENT);
        let mut mid = String::from(INDENT);
        let mut bot = String::from(INDENT);
        for (i, (role, addr)) in row.iter().enumerate() {
            let content = cell_text(role, addr);
            top.push_str(&format!("┌{}┐", "─".repeat(content_width + 2)));
            mid.push_str(&format!("│ {content:<content_width$} │"));
            bot.push_str(&format!("└{}┘", "─".repeat(content_width + 2)));
            if i + 1 < row.len() {
                top.push_str("───");
                mid.push_str("─▶─");
                bot.push_str("───");
            }
        }
        lines.push(render_line(Kind::Info, &top));
        lines.push(render_line(Kind::Info, &mid));
        lines.push(render_line(Kind::Info, &bot));
    }
    lines
}

fn cell_text(role: &str, addr: &str) -> String {
    let role_char = role.chars().next().unwrap_or('?');
    format!("{role_char}:{}", addr.trim_start_matches("0x"))
}

fn draw_story(f: &mut Frame, area: Rect, app: &App) {
    let block = Block::default()
        .borders(Borders::ALL)
        .title(" SVAMI — live pipeline ")
        .title_alignment(Alignment::Center);
    let inner = block.inner(area);
    f.render_widget(block, area);

    // Pre-wrapped ourselves (`wrap_line`, below) rather than left to
    // Paragraph's own `Wrap`: the scroll math right after this loop needs
    // `lines.len()` to equal the actual number of rendered terminal rows,
    // and a wide row (the metrics scorecard's "note" column, a CCU row on
    // a narrow terminal) wrapping *inside* Paragraph would silently make
    // `lines.len()` an undercount — follow-live (`scroll_back == 0`) would
    // then stop short of the real tail, hiding exactly the newest entries
    // (confirmed this: the scorecard table's wide rows pushed the visible
    // tail back to mid-run content on a 220-column terminal). Wrapping
    // here first means what we count is what gets drawn.
    let width = (inner.width as usize).max(1);
    let mut lines: Vec<Line> = Vec::new();
    for entry in &app.entries {
        if entry.kind == Kind::Banner {
            for bl in BANNER.lines() {
                lines.extend(wrap_line(Kind::Banner, bl, width));
            }
            lines.extend(wrap_line(
                Kind::Info,
                "Sovereign Vulnerability Automated Monitoring Intelligence — observe-only dashboard",
                width,
            ));
            lines.push(Line::from(""));
            continue;
        }
        if let Some(functions) = &entry.ccu {
            // render_ccu_lines sizes its boxes to `inner.width` itself, so
            // its output should already be one terminal row per Line — but
            // re-wrap its text through wrap_line too (a no-op when it
            // already fits) as a safety net against any future packing
            // mismatch, same reasoning as every other entry below.
            // render_ccu_lines always renders with Kind::Info — see its
            // body — so that's the only style to preserve here.
            for l in render_ccu_lines(functions, inner.width) {
                let text: String = l.spans.iter().map(|s| s.content.as_ref()).collect();
                lines.extend(wrap_line(Kind::Info, &text, width));
            }
            continue;
        }
        lines.extend(wrap_line(entry.kind, &entry.text, width));
    }

    let height = inner.height as usize;
    let total = lines.len();
    let max_scroll = total.saturating_sub(height);
    let scroll_from_top = max_scroll.saturating_sub(app.scroll_back.min(max_scroll));

    // `Wrap` is kept as a safety net only (e.g. a terminal resize between
    // the wrap above and this draw) — in the normal case every line
    // already fits `width`, so it is a no-op.
    let p = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .scroll((scroll_from_top as u16, 0));
    f.render_widget(p, inner);
}

/// Splits `text` into `width`-wide chunks, breaking on the last space
/// within the budget when one exists (so prose, e.g. the scorecard's note
/// column, wraps on word boundaries) and hard-breaking otherwise (so a
/// box-drawing row with no spaces, e.g. a table's `├──┼──┤` rule, still
/// gets cut at exactly `width` rather than overflowing). Every piece keeps
/// the original line's `Kind` styling.
fn wrap_line(kind: Kind, text: &str, width: usize) -> Vec<Line<'static>> {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= width {
        return vec![render_line(kind, text)];
    }
    let mut out = Vec::new();
    let mut start = 0usize;
    while start < chars.len() {
        let mut end = (start + width).min(chars.len());
        if end < chars.len() {
            if let Some(space_rel) = chars[start..end].iter().rposition(|&c| c == ' ') {
                if space_rel > 0 {
                    end = start + space_rel;
                }
            }
        }
        let piece: String = chars[start..end].iter().collect();
        out.push(render_line(kind, &piece));
        start = end;
        while start < chars.len() && chars[start] == ' ' {
            start += 1;
        }
    }
    if out.is_empty() {
        out.push(render_line(kind, ""));
    }
    out
}

/// Never leave it ambiguous whether the toolchain is still driving the
/// pipeline: a short label plus a color, matched one-to-one with ProcState
/// (not derived from a free-text status string), so "is it still going?"
/// always has one unambiguous on-screen answer.
fn proc_label(app: &App) -> (&'static str, Color) {
    match &app.proc_state {
        ProcState::Running => ("● RUNNING", Color::Green),
        ProcState::WatchOnly => ("◐ WATCH-ONLY (no child process)", Color::Cyan),
        ProcState::Stopped { success: true, .. } => ("■ STOPPED (ok)", Color::Yellow),
        ProcState::Stopped { success: false, .. } => ("■ STOPPED (error)", Color::Red),
    }
}

fn draw_footer(f: &mut Frame, area: Rect, app: &App) {
    let elapsed = app.started_at.elapsed().as_secs();
    let (label, color) = proc_label(app);

    let scroll_hint = if app.scroll_back > 0 {
        " [scrolled up — End: jump to live]"
    } else {
        ""
    };
    let line = Line::from(vec![
        Span::styled(
            " ↑/↓ or PgUp/PgDn: scroll   End: follow live   q: quit   |  toolchain: ",
            Style::default().fg(Color::DarkGray),
        ),
        Span::styled(
            label,
            Style::default().fg(color).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("   |  elapsed: {elapsed}s{scroll_hint}"),
            Style::default().fg(Color::DarkGray),
        ),
    ]);

    f.render_widget(Paragraph::new(vec![line]), area);
}
