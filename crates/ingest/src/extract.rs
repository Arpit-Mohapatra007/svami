//! Runs `unblob` as an external process against the raw firmware image.
//! unblob recursively identifies and unpacks nested container and filesystem
//! formats, leaving a plain filesystem tree on disk plus a JSON metadata
//! report. unblob is always invoked with a single worker, because the whole
//! pipeline is fixed to one core.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::{io_err, IngestError, Result};

pub struct Extraction {
    /// Directory unblob wrote the extracted tree into.
    pub root: PathBuf,
}

/// Extract `image` into a fresh `extract/` directory under `workdir`, removing
/// any previous extraction first so each run starts from the raw image.
pub fn run_unblob(image: &Path, workdir: &Path) -> Result<Extraction> {
    let extract_dir = workdir.join("extract");
    let report = workdir.join("unblob_report.json");
    let log = workdir.join("unblob.log");

    std::fs::create_dir_all(workdir)
        .map_err(|e| io_err(format!("creating workdir {}", workdir.display()), e))?;
    if extract_dir.exists() {
        std::fs::remove_dir_all(&extract_dir)
            .map_err(|e| io_err(format!("clearing {}", extract_dir.display()), e))?;
    }

    let output = Command::new("unblob")
        .arg("-p")
        .arg("1") // single worker: the pipeline runs on one core
        .arg("-e")
        .arg(&extract_dir)
        .arg("--report")
        .arg(&report)
        .arg("--log")
        .arg(&log)
        .arg(image)
        .output()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                IngestError::UnblobMissing
            } else {
                io_err("launching unblob", e)
            }
        })?;

    if !output.status.success() {
        return Err(IngestError::UnblobFailed {
            code: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr)
                .lines()
                .rev()
                .take(5)
                .collect::<Vec<_>>()
                .join(" | "),
        });
    }

    if !extract_dir.exists() {
        return Err(IngestError::ExtractionEmpty { root: extract_dir });
    }

    Ok(Extraction { root: extract_dir })
}
