//! Turns the pipeline's own stdout/stderr lines (src/main.rs in ../svami)
//! into typed events. Matched against the exact `println!`/`eprintln!`
//! formats in that file as of this writing; anything that doesn't match a
//! known shape is kept verbatim as a plain log line, so a future wording
//! change in the pipeline never breaks parsing, it just loses that one
//! event's structure.

#[derive(Debug, Clone)]
pub enum Event {
    Stage1Complete,
    Stage1Summary {
        total: u32,
        high: u32,
        mid: u32,
        low: u32,
        dropped: u32,
    },
    CandidateStart {
        path: String,
        tier: String,
    },
    CandidateSkip {
        #[allow(dead_code)]
        reason: String,
    },
    HarnessBuilt {
        isf_addr: String,
        depth: String,
        regions: String,
        validation: String,
    },
    Stage3Done {
        execs: u64,
        execs_per_sec: u64,
        flagged: u32,
        fpr: f64,
        edges: u32,
    },
    Stage4Done {
        high: u32,
        medium: u32,
        discarded: u32,
    },
    Stage5Done {
        clusters: u32,
    },
    #[allow(dead_code)]
    CandidateMetric {
        name: String,
        edges: String,
        execs_per_sec: String,
        finds: String,
    },
    MaxTargetsReached {
        max: u32,
    },
    ReportComplete {
        path: String,
        bytes: u64,
        clusters: u32,
        fuzzed: u32,
    },
    Plain(String),
}

pub fn parse_line(line: &str) -> Event {
    let t = line.trim_end();

    if t == "stage 1 complete: run/01_ingest.json" {
        return Event::Stage1Complete;
    }
    if let Some(rest) = t.trim_start().strip_prefix("candidates: ") {
        // "N (high H, mid M, low L), dropped D"
        if let Some(ev) = parse_stage1_summary(rest) {
            return ev;
        }
    }
    if let Some(rest) = t.trim_start().strip_prefix("=== candidate ") {
        if let Some(rest) = rest.strip_suffix(" ===") {
            if let Some(idx) = rest.rfind(" (") {
                let path = rest[..idx].to_string();
                let tier = rest[idx + 2..].trim_end_matches(')').to_string();
                return Event::CandidateStart { path, tier };
            }
        }
    }
    if let Some(rest) = t.trim_start().strip_prefix("skip: ") {
        return Event::CandidateSkip {
            reason: rest.to_string(),
        };
    }
    if let Some(rest) = t.trim_start().strip_prefix("harness @ ") {
        if let Some(ev) = parse_harness_line(rest) {
            return ev;
        }
    }
    if let Some(rest) = t.trim_start().strip_prefix("stage 3: ") {
        if let Some(ev) = parse_stage3(rest) {
            return ev;
        }
    }
    if let Some(rest) = t.trim_start().strip_prefix("stage 4: findings ") {
        if let Some(ev) = parse_stage4(rest) {
            return ev;
        }
    }
    if let Some(rest) = t.trim_start().strip_prefix("stage 5: ") {
        if let Some(n) = rest.split_whitespace().next().and_then(|s| s.parse().ok()) {
            return Event::Stage5Done { clusters: n };
        }
    }
    if let Some(rest) = t.trim_start().strip_prefix("reached SVAMI_MAX_TARGETS (") {
        if let Some(end) = rest.find(')') {
            if let Ok(max) = rest[..end].parse() {
                return Event::MaxTargetsReached { max };
            }
        }
    }
    if let Some(rest) = t.trim_start().strip_prefix("report complete: ") {
        if let Some(ev) = parse_report_complete(rest) {
            return ev;
        }
    }
    // "<name>  Edges: E   Execs/sec: S   Finds: F"
    if t.contains("Edges:") && t.contains("Execs/sec:") && t.contains("Finds:") {
        if let Some(ev) = parse_candidate_metric(t.trim()) {
            return ev;
        }
    }

    Event::Plain(t.to_string())
}

fn parse_stage1_summary(rest: &str) -> Option<Event> {
    // "N (high H, mid M, low L), dropped D"
    let (count_part, tail) = rest.split_once(" (")?;
    let total: u32 = count_part.trim().parse().ok()?;
    let (tiers, tail2) = tail.split_once("), dropped ")?;
    let dropped: u32 = tail2.trim().parse().ok()?;
    let mut high = 0;
    let mut mid = 0;
    let mut low = 0;
    for part in tiers.split(", ") {
        let (name, num) = part.trim().split_once(' ')?;
        let num: u32 = num.parse().ok()?;
        match name {
            "high" => high = num,
            "mid" => mid = num,
            "low" => low = num,
            _ => {}
        }
    }
    Some(Event::Stage1Summary {
        total,
        high,
        mid,
        low,
        dropped,
    })
}

fn parse_harness_line(rest: &str) -> Option<Event> {
    // "0x... (depth N): DDESS reached recv; R snapshot regions, validation ok/weak"
    let (addr, tail) = rest.split_once(" (depth ")?;
    let (depth, tail) = tail.split_once("): DDESS reached recv; ")?;
    let (regions, tail) = tail.split_once(" snapshot regions, validation ")?;
    Some(Event::HarnessBuilt {
        isf_addr: addr.to_string(),
        depth: depth.to_string(),
        regions: regions.to_string(),
        validation: tail.trim().to_string(),
    })
}

fn parse_stage3(rest: &str) -> Option<Event> {
    // "E execs, S execs/s, F flagged, FPR X.XXX, coverage C edges"
    let mut execs = 0u64;
    let mut eps = 0u64;
    let mut flagged = 0u32;
    let mut fpr = 0.0f64;
    let mut edges = 0u32;
    for part in rest.split(", ") {
        let part = part.trim();
        if let Some(v) = part.strip_suffix(" execs") {
            execs = v.parse().ok()?;
        } else if let Some(v) = part.strip_suffix(" execs/s") {
            eps = v.parse().ok()?;
        } else if let Some(v) = part.strip_suffix(" flagged") {
            flagged = v.parse().ok()?;
        } else if let Some(v) = part.strip_prefix("FPR ") {
            fpr = v.parse().ok()?;
        } else if let Some(v) = part
            .strip_prefix("coverage ")
            .and_then(|s| s.strip_suffix(" edges"))
        {
            edges = v.parse().ok()?;
        }
    }
    Some(Event::Stage3Done {
        execs,
        execs_per_sec: eps,
        flagged,
        fpr,
        edges,
    })
}

fn parse_stage4(rest: &str) -> Option<Event> {
    // "H high, M medium, D discarded"
    let mut high = 0;
    let mut medium = 0;
    let mut discarded = 0;
    for part in rest.split(", ") {
        let part = part.trim();
        if let Some(v) = part.strip_suffix(" high") {
            high = v.parse().ok()?;
        } else if let Some(v) = part.strip_suffix(" medium") {
            medium = v.parse().ok()?;
        } else if let Some(v) = part.strip_suffix(" discarded") {
            discarded = v.parse().ok()?;
        }
    }
    Some(Event::Stage4Done {
        high,
        medium,
        discarded,
    })
}

fn parse_candidate_metric(line: &str) -> Option<Event> {
    let (name, rest) = line.split_once("  Edges: ")?;
    let (edges, rest) = rest.split_once("   Execs/sec: ")?;
    let (eps, finds) = rest.split_once("   Finds: ")?;
    Some(Event::CandidateMetric {
        name: name.trim().to_string(),
        edges: edges.trim().to_string(),
        execs_per_sec: eps.trim().to_string(),
        finds: finds.trim().to_string(),
    })
}

fn parse_report_complete(rest: &str) -> Option<Event> {
    // "<path> (B bytes, N cluster(s) from F fuzzed candidate(s))"
    let (path, tail) = rest.rsplit_once(" (")?;
    let tail = tail.strip_suffix(")")?;
    let (bytes_part, tail) = tail.split_once(" bytes, ")?;
    let bytes: u64 = bytes_part.parse().ok()?;
    let (clusters_part, tail) = tail.split_once(" cluster(s) from ")?;
    let clusters: u32 = clusters_part.parse().ok()?;
    let fuzzed_part = tail.strip_suffix(" fuzzed candidate(s)")?;
    let fuzzed: u32 = fuzzed_part.parse().ok()?;
    Some(Event::ReportComplete {
        path: path.to_string(),
        bytes,
        clusters,
        fuzzed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidate_start() {
        match parse_line("=== candidate /usr/sbin/snmpd (High) ===") {
            Event::CandidateStart { path, tier } => {
                assert_eq!(path, "/usr/sbin/snmpd");
                assert_eq!(tier, "High");
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn stage3_line() {
        match parse_line(
            "  stage 3: 184302 execs, 1120 execs/s, 4 flagged, FPR 0.050, coverage 312 edges",
        ) {
            Event::Stage3Done {
                execs,
                execs_per_sec,
                flagged,
                fpr,
                edges,
            } => {
                assert_eq!(execs, 184302);
                assert_eq!(execs_per_sec, 1120);
                assert_eq!(flagged, 4);
                assert!((fpr - 0.05).abs() < 1e-9);
                assert_eq!(edges, 312);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn report_line() {
        match parse_line(
            "report complete: ../output/foo/foo_report.pdf (12345 bytes, 3 cluster(s) from 2 fuzzed candidate(s))",
        ) {
            Event::ReportComplete { path, bytes, clusters, fuzzed } => {
                assert_eq!(path, "../output/foo/foo_report.pdf");
                assert_eq!(bytes, 12345);
                assert_eq!(clusters, 3);
                assert_eq!(fuzzed, 2);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }
}
