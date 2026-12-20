//! Error type for Stage 2, hand-written to avoid an extra dependency while
//! keeping failures typed and matchable.

use std::fmt;
use std::path::PathBuf;

#[derive(Debug)]
pub enum HarnessError {
    Io {
        context: String,
        source: std::io::Error,
    },
    /// The candidate file could not be parsed as an ELF.
    NotAnElf { path: PathBuf },
    /// The ELF has no executable region to disassemble.
    NoExecutableRegion,
    /// A capstone operation failed.
    Capstone(String),
    /// A Unicorn operation failed.
    Unicorn(String),
}

impl fmt::Display for HarnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HarnessError::Io { context, source } => write!(f, "{context}: {source}"),
            HarnessError::NotAnElf { path } => {
                write!(f, "not a parseable ELF: {}", path.display())
            }
            HarnessError::NoExecutableRegion => {
                write!(f, "ELF has no executable PT_LOAD segment to disassemble")
            }
            HarnessError::Capstone(msg) => write!(f, "capstone: {msg}"),
            HarnessError::Unicorn(msg) => write!(f, "unicorn: {msg}"),
        }
    }
}

impl std::error::Error for HarnessError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            HarnessError::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

pub type Result<T> = std::result::Result<T, HarnessError>;

pub(crate) fn io_err(context: impl Into<String>, source: std::io::Error) -> HarnessError {
    HarnessError::Io {
        context: context.into(),
        source,
    }
}
