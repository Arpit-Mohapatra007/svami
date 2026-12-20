//! Walks the extracted filesystem tree, recognises the embedded root
//! filesystem(s) by their standard top-level directories, and records every
//! regular file and symlink together with the path it would have inside the
//! device's own filesystem (for example `/bin/httpd`), which is what later
//! stages and the report want to see rather than the deep extraction path.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use walkdir::WalkDir;

/// Directory names that, when several occur together, mark a root filesystem.
const FHS_MARKERS: [&str; 9] = [
    "bin", "sbin", "etc", "etc_ro", "usr", "lib", "var", "www", "webroot",
];

/// How many markers a directory needs before we treat it as a rootfs root.
const ROOTFS_MARKER_THRESHOLD: usize = 3;

pub struct FsEntry {
    /// Absolute path on the analysis machine.
    pub abs_path: PathBuf,
    /// Path inside the device filesystem, e.g. `/usr/sbin/snmpd`.
    pub device_path: String,
    pub is_symlink: bool,
    /// Raw symlink target text, when this entry is a symlink.
    pub symlink_target: Option<String>,
}

pub struct Tree {
    pub entries: Vec<FsEntry>,
}

/// Enumerate the extracted tree. Symlinks are never followed, both to avoid
/// loops and because resolving BusyBox symlinks is done deliberately later.
pub fn enumerate(extraction_root: &Path) -> Tree {
    let all: Vec<walkdir::DirEntry> = WalkDir::new(extraction_root)
        .follow_links(false)
        .into_iter()
        .filter_map(|e| e.ok())
        .collect();

    let rootfs_roots = find_rootfs_roots(&all);

    let mut entries = Vec::new();
    for entry in &all {
        let file_type = entry.file_type();
        if !file_type.is_file() && !file_type.is_symlink() {
            continue;
        }
        let abs_path = entry.path().to_path_buf();
        let device_path = device_path_for(&abs_path, &rootfs_roots, extraction_root);
        let symlink_target = if file_type.is_symlink() {
            std::fs::read_link(&abs_path)
                .ok()
                .map(|t| t.to_string_lossy().into_owned())
        } else {
            None
        };
        entries.push(FsEntry {
            abs_path,
            device_path,
            is_symlink: file_type.is_symlink(),
            symlink_target,
        });
    }

    Tree { entries }
}

/// A directory is a rootfs root when enough FHS marker subdirectories sit
/// directly inside it.
fn find_rootfs_roots(all: &[walkdir::DirEntry]) -> Vec<PathBuf> {
    let dirs: HashSet<&Path> = all
        .iter()
        .filter(|e| e.file_type().is_dir())
        .map(|e| e.path())
        .collect();

    let mut roots = Vec::new();
    for dir in &dirs {
        let marker_count = FHS_MARKERS
            .iter()
            .filter(|m| dirs.contains(dir.join(m).as_path()))
            .count();
        if marker_count >= ROOTFS_MARKER_THRESHOLD {
            roots.push(dir.to_path_buf());
        }
    }
    // Shortest paths first. When a rootfs root is nested inside another (a
    // rootfs whose own /usr also looks like a rootfs), the outermost one wins,
    // so a file keeps its true device path such as /usr/sbin/telnetd.
    roots.sort_by_key(|a| a.as_os_str().len());
    roots
}

/// Compute the device-side path for a file: relative to its closest rootfs
/// root when there is one, otherwise relative to the extraction root. Either
/// way it is returned with a single leading slash.
fn device_path_for(abs: &Path, rootfs_roots: &[PathBuf], extraction_root: &Path) -> String {
    for root in rootfs_roots {
        if let Ok(rel) = abs.strip_prefix(root) {
            return with_leading_slash(&rel.to_string_lossy());
        }
    }
    match abs.strip_prefix(extraction_root) {
        Ok(rel) => with_leading_slash(&rel.to_string_lossy()),
        Err(_) => abs.to_string_lossy().into_owned(),
    }
}

fn with_leading_slash(rel: &str) -> String {
    let trimmed = rel.trim_start_matches('/');
    format!("/{trimmed}")
}
