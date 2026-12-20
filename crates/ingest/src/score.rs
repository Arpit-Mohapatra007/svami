//! The fixed, hand-written weighted rule table that turns matched signals
//! into a numeric score and a priority tier. There is no machine-learning
//! classifier here: every weight and threshold is a named constant, so the
//! outcome for any binary can be explained by pointing at the rules it hit.

use crate::catalog::{Signals, Tier};

/// The networking receive/accept/bind syscalls whose import is a positive
/// signal, exactly as named in the design.
pub const NETWORK_SYSCALLS: [&str; 4] = ["bind", "recv", "accept", "recvfrom"];

/// Generic coreutil / BusyBox-applet names that carry no attack surface on
/// their own. A binary matching this list with no networking signal at all is
/// the only kind dropped from the catalog.
pub const GENERIC_BLOCKLIST: [&str; 40] = [
    "ls",
    "cp",
    "mv",
    "rm",
    "cat",
    "echo",
    "mkdir",
    "rmdir",
    "chmod",
    "chown",
    "ln",
    "pwd",
    "true",
    "false",
    "sleep",
    "sync",
    "kill",
    "ps",
    "mount",
    "umount",
    "dmesg",
    "insmod",
    "rmmod",
    "lsmod",
    "depmod",
    "modprobe",
    "reboot",
    "halt",
    "poweroff",
    "init",
    "mdev",
    "vconfig",
    "route",
    "sysctl",
    "klogd",
    "getty",
    "eject",
    "pivot_root",
    "slattach",
    "date",
];

// Weights for the rule table.
const W_PER_NET_SYSCALL: f64 = 2.0;
const W_INIT_PORT_BINDING: f64 = 4.0;
const W_INIT_INVOKE_NO_PORT: f64 = 2.0;
const W_PER_PROTOCOL_KEYWORD: f64 = 0.5;
const W_PROTOCOL_KEYWORD_CAP: f64 = 3.0;
const W_NETWORK_APPLET: f64 = 3.0;
const W_BLOCKLIST_PENALTY: f64 = -5.0;

// Score thresholds for tiering.
const HIGH_THRESHOLD: f64 = 6.0;
const MID_THRESHOLD: f64 = 2.0;

pub struct ScoreInput<'a> {
    pub base_name: &'a str,
    pub imports: &'a [String],
    pub protocol_keywords: &'a [String],
    /// Init binding evidence line and whether it carried an explicit port.
    pub init_evidence: Option<&'a str>,
    pub init_has_port: bool,
    pub is_network_applet: bool,
    pub is_stripped: bool,
}

pub struct Scored {
    pub score: f64,
    pub tier: Tier,
    pub signals: Signals,
    /// True when this binary should be dropped rather than catalogued.
    pub dropped: bool,
}

/// Apply the rule table to one binary.
pub fn score(input: &ScoreInput) -> Scored {
    let matched_syscalls: Vec<String> = NETWORK_SYSCALLS
        .iter()
        .filter(|s| input.imports.iter().any(|imp| imp == *s))
        .map(|s| s.to_string())
        .collect();

    let has_networking_signal = !matched_syscalls.is_empty()
        || input.init_evidence.is_some()
        || !input.protocol_keywords.is_empty()
        || input.is_network_applet;

    let in_blocklist = GENERIC_BLOCKLIST.contains(&input.base_name);
    let dropped = in_blocklist && !has_networking_signal;

    let mut score = 0.0;
    score += matched_syscalls.len() as f64 * W_PER_NET_SYSCALL;
    if input.init_evidence.is_some() {
        score += if input.init_has_port {
            W_INIT_PORT_BINDING
        } else {
            W_INIT_INVOKE_NO_PORT
        };
    }
    let keyword_score =
        (input.protocol_keywords.len() as f64 * W_PER_PROTOCOL_KEYWORD).min(W_PROTOCOL_KEYWORD_CAP);
    score += keyword_score;
    if input.is_network_applet {
        score += W_NETWORK_APPLET;
    }
    if in_blocklist {
        score += W_BLOCKLIST_PENALTY;
    }

    let tier = if score >= HIGH_THRESHOLD {
        Tier::High
    } else if score >= MID_THRESHOLD {
        Tier::Mid
    } else {
        Tier::Low
    };

    let signals = Signals {
        imported_syscalls: matched_syscalls,
        init_script_port_binding: input.init_evidence.map(|e| e.to_string()),
        protocol_keywords_matched: input.protocol_keywords.to_vec(),
        stripped: input.is_stripped,
    };

    Scored {
        score,
        tier,
        signals,
        dropped,
    }
}
