//! BusyBox resolution. BusyBox is one binary that behaves as many different
//! utilities ("applets") depending on the name it is invoked by, which is the
//! name of the symlink pointing at it. Some applets are harmless utilities;
//! others are full network daemons. For every symlink that resolves to
//! BusyBox we record the applet name, so scoring judges the invocation rather
//! than the file.

use crate::rootfs::{FsEntry, Tree};

/// Applet names that are network daemons, so a BusyBox invocation under one
/// of these names is network-facing attack surface.
const NETWORK_APPLETS: [&str; 12] = [
    "httpd", "telnetd", "telnet", "udhcpd", "udhcpc", "dnsd", "ntpd", "ftpd", "tftp", "tftpd",
    "inetd", "nc",
];

pub struct BusyboxApplet {
    /// Device path of the symlink, e.g. `/usr/sbin/telnetd`.
    pub device_path: String,
    /// Applet name (the symlink's own file name).
    pub applet: String,
    pub is_network: bool,
}

/// Find every symlink in the tree that points at a BusyBox binary and read off
/// the applet name it selects.
pub fn resolve(tree: &Tree) -> Vec<BusyboxApplet> {
    tree.entries.iter().filter_map(applet_for_entry).collect()
}

fn applet_for_entry(entry: &FsEntry) -> Option<BusyboxApplet> {
    if !entry.is_symlink {
        return None;
    }
    let target = entry.symlink_target.as_deref()?;
    if base_name(target) != "busybox" {
        return None;
    }
    let applet = base_name(&entry.device_path).to_string();
    let is_network = NETWORK_APPLETS.contains(&applet.as_str());
    Some(BusyboxApplet {
        device_path: entry.device_path.clone(),
        applet,
        is_network,
    })
}

/// Final path component of a `/`-separated path or a symlink target.
fn base_name(path: &str) -> &str {
    path.trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or(path)
}
