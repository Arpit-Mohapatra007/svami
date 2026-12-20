//! The three reserved fields fixed in Stage 1 and carried unchanged by every
//! later stage: input filename, confirmed architecture, and the machine's
//! real core count. The pipeline pins itself to one thread regardless of the
//! reported core count.

use serde::{Deserialize, Serialize};

/// Fallback core count used only if the runtime query fails.
const DEFAULT_CORES: usize = 1;

// ELF `e_machine` values we distinguish. From the ELF specification.
const EM_386: u16 = 3;
const EM_ARM: u16 = 40;
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Architecture {
    #[serde(rename = "ARM")]
    Arm,
    #[serde(rename = "x86")]
    X86,
    #[serde(rename = "unknown")]
    Unknown,
}

impl Architecture {
    /// Map an ELF `e_machine` value onto the architectures this pipeline
    /// recognises. ARM is the target; x86 is recognised for the later phase.
    pub fn from_e_machine(e_machine: u16) -> Architecture {
        match e_machine {
            EM_ARM | EM_AARCH64 => Architecture::Arm,
            EM_386 | EM_X86_64 => Architecture::X86,
            _ => Architecture::Unknown,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReservedFields {
    pub input_file_name: String,
    pub architecture: Architecture,
    pub available_cores: usize,
}

impl ReservedFields {
    /// Read the real core count once here; every stage reuses this value and
    /// none of them actually spawn more than one worker thread.
    pub fn new(input_file_name: String, architecture: Architecture) -> ReservedFields {
        let available_cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(DEFAULT_CORES);
        ReservedFields {
            input_file_name,
            architecture,
            available_cores,
        }
    }
}
