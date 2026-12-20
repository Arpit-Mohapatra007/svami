//! Parses init scripts and inetd-style configuration extracted from the
//! firmware as plain text. These tell us directly which binary the device
//! itself starts at boot, with which arguments, and on which port — the
//! strongest available signal that a binary is network-facing.

use std::collections::HashMap;

use crate::rootfs::Tree;

/// File names (or path fragments) that identify an init or service-config
/// file worth parsing.
const INIT_FILE_HINTS: [&str; 6] = [
    "inittab",
    "/init.d/",
    "/rc",
    "rcs",
    "inetd.conf",
    "/etc/init",
];

/// Tokens that start an init line but are shell machinery, not a daemon.
const SHELL_NOISE: [&str; 24] = [
    "mount", "umount", "mkdir", "rm", "cp", "mv", "echo", "export", "cd", "ln", "chmod", "chown",
    "insmod", "rmmod", "modprobe", "sleep", "cat", "touch", "sync", "if", "then", "else", "fi",
    "source",
];

#[derive(Clone)]
pub struct InitBinding {
    /// The init line that started the program, kept as evidence.
    pub evidence: String,
    /// Port parsed from that line, when one was present.
    pub port: Option<u32>,
}

/// Maps a program's base name (e.g. `httpd`) to how the device boots it.
pub type InitBindings = HashMap<String, InitBinding>;

/// Parse all init-like files in the tree and return per-program bindings.
pub fn parse(tree: &Tree) -> InitBindings {
    let mut bindings = InitBindings::new();
    for entry in &tree.entries {
        if entry.is_symlink || !is_init_file(&entry.device_path) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&entry.abs_path) else {
            continue;
        };
        for line in text.lines() {
            parse_line(line, &mut bindings);
        }
    }
    bindings
}

fn is_init_file(device_path: &str) -> bool {
    let lower = device_path.to_ascii_lowercase();
    INIT_FILE_HINTS.iter().any(|h| lower.contains(h))
}

/// Record the one program this line actually launches, with the line's port.
/// Only the command token is considered, so arguments such as the module in
/// `insmod /lib/modules/x.ko` are never mistaken for a booted daemon.
fn parse_line(line: &str, bindings: &mut InitBindings) {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return;
    }
    // inittab lines look like `id:runlevels:action:process`; keep only the
    // process field. Plain shell lines have no such prefix and are unchanged.
    let command = trimmed.rsplit(':').next().unwrap_or(trimmed);
    let tokens: Vec<&str> = command.split_whitespace().collect();
    if tokens.is_empty() {
        return;
    }

    let port = scan_port(&tokens);

    if let Some(program) = command_program(&tokens) {
        bindings.entry(program).or_insert_with(|| InitBinding {
            evidence: trimmed.to_string(),
            port,
        });
    }
}

/// Resolve the program a command line launches: the first token (or the token
/// after `exec`), reduced to its base name. Returns `None` for shell builtins,
/// environment assignments, and anything that is not a program invocation.
fn command_program(tokens: &[&str]) -> Option<String> {
    let mut cmd = *tokens.first()?;
    if cmd == "exec" {
        cmd = tokens.get(1).copied()?;
    }
    if cmd.contains('=') {
        return None;
    }
    let name = cmd.trim_end_matches('/').rsplit('/').next()?;
    if name.is_empty() || SHELL_NOISE.contains(&name) {
        return None;
    }
    Some(name.to_string())
}

/// Find a port on a line: `-p N`, `--port N`, `--port=N`, or a bare `:N`.
fn scan_port(tokens: &[&str]) -> Option<u32> {
    for (i, token) in tokens.iter().enumerate() {
        if (*token == "-p" || *token == "--port") && i + 1 < tokens.len() {
            if let Ok(p) = tokens[i + 1].parse::<u32>() {
                return Some(p);
            }
        }
        if let Some(rest) = token.strip_prefix("--port=") {
            if let Ok(p) = rest.parse::<u32>() {
                return Some(p);
            }
        }
        if let Some(rest) = token.strip_prefix(':') {
            if let Ok(p) = rest.parse::<u32>() {
                if (1..=65535).contains(&p) {
                    return Some(p);
                }
            }
        }
    }
    None
}
