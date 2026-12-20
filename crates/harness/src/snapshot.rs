//! The harness snapshot handed to Stage 3: the CPU register file and the full
//! set of mapped memory regions captured at the injection point, plus the
//! injection buffer and the exit condition. Serialization is a fixed
//! little-endian layout with regions in address order, so the bytes — and
//! therefore the sha256 checksum — are identical across runs of the same
//! input. Stage 3 restores registers and re-maps these regions, overwrites the
//! injection buffer with each mutated input, and runs to the exit condition.

use sha2::{Digest, Sha256};

const SNAPSHOT_MAGIC: &[u8] = b"SVAMISNAP";
const SNAPSHOT_VERSION: u8 = 1;

/// The ARM core registers captured at the injection point.
#[derive(Clone)]
pub struct RegisterFile {
    pub core: [u64; 13],
    pub sp: u64,
    pub lr: u64,
    pub pc: u64,
    pub cpsr: u64,
}

/// One mapped memory region and its contents at capture time.
#[derive(Clone)]
pub struct MemoryRegion {
    pub address: u64,
    pub bytes: Vec<u8>,
}

#[derive(Clone)]
pub struct Snapshot {
    pub registers: RegisterFile,
    /// Regions in ascending address order.
    pub regions: Vec<MemoryRegion>,
    pub injection_buffer: u64,
    pub injection_max_length: u64,
    pub exit_condition: u64,
}

impl Snapshot {
    /// Fixed little-endian encoding; identical bytes for identical state.
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(SNAPSHOT_MAGIC);
        out.push(SNAPSHOT_VERSION);
        for r in &self.registers.core {
            out.extend_from_slice(&r.to_le_bytes());
        }
        out.extend_from_slice(&self.registers.sp.to_le_bytes());
        out.extend_from_slice(&self.registers.lr.to_le_bytes());
        out.extend_from_slice(&self.registers.pc.to_le_bytes());
        out.extend_from_slice(&self.registers.cpsr.to_le_bytes());
        out.extend_from_slice(&self.injection_buffer.to_le_bytes());
        out.extend_from_slice(&self.injection_max_length.to_le_bytes());
        out.extend_from_slice(&self.exit_condition.to_le_bytes());
        out.extend_from_slice(&(self.regions.len() as u64).to_le_bytes());
        for region in &self.regions {
            out.extend_from_slice(&region.address.to_le_bytes());
            out.extend_from_slice(&(region.bytes.len() as u64).to_le_bytes());
            out.extend_from_slice(&region.bytes);
        }
        out
    }

    /// `sha256:<hex>` over the serialized snapshot, for the Stage 2 output.
    pub fn checksum(&self) -> String {
        let digest = Sha256::digest(self.serialize());
        let mut hex = String::with_capacity(7 + 64);
        hex.push_str("sha256:");
        for byte in digest {
            use std::fmt::Write;
            let _ = write!(hex, "{byte:02x}");
        }
        hex
    }

    pub fn total_bytes(&self) -> usize {
        self.regions.iter().map(|r| r.bytes.len()).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Snapshot {
        Snapshot {
            registers: RegisterFile {
                core: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13],
                sp: 0x7000_0000,
                lr: 0x5555_0000,
                pc: 0x0001_db44,
                cpsr: 0x10,
            },
            regions: vec![
                MemoryRegion {
                    address: 0x1000,
                    bytes: vec![0xaa; 16],
                },
                MemoryRegion {
                    address: 0x2000,
                    bytes: vec![0xbb; 8],
                },
            ],
            injection_buffer: 0x4000_0000,
            injection_max_length: 256,
            exit_condition: 0x5555_0000,
        }
    }

    #[test]
    fn serialization_is_stable() {
        let s = sample();
        assert_eq!(s.serialize(), s.serialize());
        assert_eq!(s.checksum(), s.checksum());
    }

    #[test]
    fn checksum_has_expected_shape() {
        let s = sample();
        let c = s.checksum();
        assert!(c.starts_with("sha256:"));
        assert_eq!(c.len(), "sha256:".len() + 64);
    }

    #[test]
    fn distinct_state_distinct_checksum() {
        let a = sample();
        let mut b = sample();
        b.registers.core[0] = 99;
        assert_ne!(a.checksum(), b.checksum());
    }
}
