//! Stage 1 — Ingest and Catalog.
//!
//! Takes the raw firmware image, extracts it with unblob, walks the resulting
//! filesystem tree to find and parse every ELF binary, gathers networking
//! signals (imported syscalls, init-script port bindings, protocol-keyword
//! strings, BusyBox applet roles), and scores each binary through a fixed
//! weighted rule table into a tiered candidate catalog. No binary is
//! disassembled here; that begins in Stage 2.

mod busybox;
mod catalog;
mod elf;
mod error;
mod extract;
mod initscripts;
mod pair;
mod reserved;
mod rootfs;
mod score;
mod strings;

use std::collections::HashMap;
use std::path::PathBuf;

pub use catalog::{Candidate, Catalog, Signals, Tier};
pub use error::{IngestError, Result};
pub use pair::{pair_catalogs, pairs_to_json, BinaryPair, PairStatus};
pub use reserved::{Architecture, ReservedFields};

use score::ScoreInput;

pub struct Config {
    /// Path to the raw firmware image.
    pub image_path: PathBuf,
    /// Working directory for extraction output and intermediates.
    pub workdir: PathBuf,
}

/// Run Stage 1 end to end and return the tiered candidate catalog.
pub fn run(config: &Config) -> Result<Catalog> {
    let input_file_name = config
        .image_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| config.image_path.to_string_lossy().into_owned());

    let extraction = extract::run_unblob(&config.image_path, &config.workdir)?;
    let tree = rootfs::enumerate(&extraction.root);
    let init_bindings = initscripts::parse(&tree);
    let busybox_applets = busybox::resolve(&tree);

    // Parse every real ELF file once; remember BusyBox's own imports so we can
    // attribute them to its network applets.
    let mut candidates = Vec::new();
    let mut dropped = Vec::new();
    let mut arch_votes: HashMap<u16, usize> = HashMap::new();
    let mut busybox_imports: Vec<String> = Vec::new();
    let mut busybox_path: Option<PathBuf> = None;

    for entry in &tree.entries {
        if entry.is_symlink {
            continue;
        }
        let Ok(bytes) = std::fs::read(&entry.abs_path) else {
            continue;
        };
        let Some(info) = elf::parse(&bytes) else {
            continue;
        };

        *arch_votes.entry(info.e_machine).or_insert(0) += 1;

        let base = base_name(&entry.device_path);
        if base == "busybox" {
            busybox_imports = info.imports.clone();
            busybox_path = Some(entry.abs_path.clone());
        }

        let found_strings = strings::scan_ascii_strings(&bytes);
        let protocol_keywords = strings::match_protocol_keywords(&found_strings);
        let init = init_bindings.get(base);

        let scored = score::score(&ScoreInput {
            base_name: base,
            imports: &info.imports,
            protocol_keywords: &protocol_keywords,
            init_evidence: init.map(|b| b.evidence.as_str()),
            init_has_port: init.map(|b| b.port.is_some()).unwrap_or(false),
            is_network_applet: false,
            is_stripped: info.is_stripped,
        });

        if scored.dropped {
            dropped.push(entry.device_path.clone());
        } else {
            candidates.push(Candidate {
                path: entry.device_path.clone(),
                tier: scored.tier,
                score: round2(scored.score),
                signals: scored.signals,
                busybox_applet: None,
                source_path: entry.abs_path.clone(),
            });
        }
    }

    // Turn BusyBox applet symlinks into their own catalog entries: network
    // applets become scored candidates; generic applets are dropped.
    for applet in &busybox_applets {
        if applet.is_network {
            let scored = score::score(&ScoreInput {
                base_name: &applet.applet,
                imports: &busybox_imports,
                protocol_keywords: &[],
                init_evidence: init_bindings
                    .get(applet.applet.as_str())
                    .map(|b| b.evidence.as_str()),
                init_has_port: init_bindings
                    .get(applet.applet.as_str())
                    .map(|b| b.port.is_some())
                    .unwrap_or(false),
                is_network_applet: true,
                is_stripped: true,
            });
            candidates.push(Candidate {
                path: applet.device_path.clone(),
                tier: scored.tier,
                score: round2(scored.score),
                signals: scored.signals,
                busybox_applet: Some(applet.applet.clone()),
                source_path: busybox_path.clone().unwrap_or_default(),
            });
        } else {
            dropped.push(applet.device_path.clone());
        }
    }

    if candidates.is_empty() && dropped.is_empty() {
        return Err(IngestError::NoBinariesFound);
    }

    // Order candidates: highest-priority tier first, then by score within a
    // tier, then by path for a stable, deterministic result.
    candidates.sort_by(|a, b| {
        a.tier
            .rank()
            .cmp(&b.tier.rank())
            .then(
                b.score
                    .partial_cmp(&a.score)
                    .unwrap_or(std::cmp::Ordering::Equal),
            )
            .then(a.path.cmp(&b.path))
    });
    dropped.sort();
    dropped.dedup();

    let architecture = majority_architecture(&arch_votes);
    let reserved = ReservedFields::new(input_file_name, architecture);

    Ok(Catalog {
        reserved,
        candidates,
        dropped,
    })
}

/// Pick the architecture of the most common ELF machine type seen.
fn majority_architecture(votes: &HashMap<u16, usize>) -> Architecture {
    votes
        .iter()
        .max_by_key(|(_, count)| **count)
        .map(|(machine, _)| Architecture::from_e_machine(*machine))
        .unwrap_or(Architecture::Unknown)
}

fn base_name(device_path: &str) -> &str {
    device_path
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or(device_path)
}

fn round2(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}
