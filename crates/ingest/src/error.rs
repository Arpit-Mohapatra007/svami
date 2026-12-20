//! Error type for Stage 1. Hand-written so the crate pulls in no extra
//! error-handling dependency, while still giving callers a typed, matchable
//! failure rather than an opaque string.

use std::fmt;
use std::path::PathBuf;

#[derive(Debug)]
pub enum IngestError {
    /// The `unblob` executable was not found on PATH.
    UnblobMissing,
    /// `unblob` ran but exited non-zero.
    UnblobFailed { code: Option<i32>, stderr: String },
    /// Extraction produced no directory tree to walk.
    ExtractionEmpty { root: PathBuf },
    /// No ELF binaries were found anywhere in the extracted tree.
    NoBinariesFound,
    /// Underlying I/O failure, with the path it concerned where known.
    Io {
        context: String,
        source: std::io::Error,
    },
}

impl fmt::Display for IngestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IngestError::UnblobMissing => write!(
                f,
                "unblob executable not found on PATH; Stage 1 cannot extract firmware"
            ),
            IngestError::UnblobFailed { code, stderr } => {
                write!(f, "unblob exited with {code:?}: {stderr}")
            }
            IngestError::ExtractionEmpty { root } => {
                write!(f, "unblob produced no files under {}", root.display())
            }
            IngestError::NoBinariesFound => {
                write!(f, "no ELF binaries found in the extracted firmware tree")
            }
            IngestError::Io { context, source } => write!(f, "{context}: {source}"),
        }
    }
}

impl std::error::Error for IngestError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            IngestError::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

pub type Result<T> = std::result::Result<T, IngestError>;

/// Attach a human-readable context string to an I/O error.
pub(crate) fn io_err(context: impl Into<String>, source: std::io::Error) -> IngestError {
    IngestError::Io {
        context: context.into(),
        source,
    }
}
