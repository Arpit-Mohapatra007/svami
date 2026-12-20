//! Stage 2 — Harness.
//!
//! Takes one candidate binary (consumed from Stage 1's list, highest tier
//! first) and builds a runnable, fuzzable execution environment for it, with
//! no source, debug symbols, or device. Built on capstone (disassembly) and
//! Unicorn (CPU emulation).
//!
//! Implemented so far: Phase 1, recovering function boundaries from the
//! stripped binary. Later phases (role tagging, Call Chain Unit, buffer
//! propagation, harness build + validate) are layered on top.

mod ccu;
mod emulate;
mod error;
mod fuzzexec;
mod image;
mod output;
mod patchdiff;
mod phase1;
mod propagate;
mod roles;
mod snapshot;
mod validate;

pub use fuzzexec::{
    ExecOutcome, ExecResult, FaultInfo, FaultKind, FuzzExecutor, LayoutShift, ObserveOutcome,
    CHECKPOINT_REGS, EXIT_REGS, MAP_SIZE,
};
pub use output::{HarnessOutput, PatchdiffPairing};
pub use patchdiff::{
    diff_fingerprints, diff_versions, fingerprint_all, match_versions, BinaryDiff, BlockSig,
    CanonicalBlock, Fingerprint, FunctionDiff, FunctionMatch, TraceCanonicalizer, CATEGORY_COUNT,
};

pub use emulate::{
    build_entry_snapshot, build_snapshot, entry_forward, run_injection_forward, DdessReport,
    ForwardStatus, SnapshotBuild, WeakSpot,
};
pub use snapshot::{MemoryRegion, RegisterFile, Snapshot};
pub use validate::{
    construct_harness, construct_harness_for_isf, construct_paired_harness, synthetic_inputs,
    validate as validate_harness, ConstructedHarness, InputCase, PairedHarness, RollbackPath,
    ValidationReport,
};

pub use ccu::{CallChainUnit, CcuFunction, BREADTH_CAP, LOCKED_DEPTH};
pub use error::{HarnessError, Result};
pub use image::{CpuMode, ExecRegion, Image, LoadSegment};
pub use phase1::{recover_from_image, FunctionBoundaries};
pub use propagate::{
    analyze as analyze_injection_point, BufferProvenance, InjectionPoint, LengthSource,
};
pub use roles::{build as build_function_model, Function, FunctionModel, Role};

#[cfg(test)]
mod toolchain_smoke {
    //! Confirms the two native tools link and run; a regression guard on the
    //! build environment rather than on Stage 2 logic.

    #[test]
    fn capstone_decodes_arm() {
        use capstone::prelude::*;
        let code = [0x01, 0x00, 0xa0, 0xe3]; // mov r0, #1
        let cs = Capstone::new()
            .arm()
            .mode(capstone::arch::arm::ArchMode::Arm)
            .build()
            .expect("capstone build");
        let insns = cs.disasm_all(&code, 0x1000).expect("disasm");
        let first = insns.iter().next().expect("one instruction");
        assert_eq!(first.mnemonic(), Some("mov"));
    }

    #[test]
    fn unicorn_executes_arm() {
        use unicorn_engine::unicorn_const::{Arch, Mode, Prot};
        use unicorn_engine::{RegisterARM, Unicorn};
        let code = [0x01, 0x00, 0xa0, 0xe3]; // mov r0, #1
        let base = 0x1000u64;
        let mut uc = Unicorn::new(Arch::ARM, Mode::ARM).expect("unicorn new");
        uc.mem_map(base, 0x1000, Prot::ALL).expect("mem_map");
        uc.mem_write(base, &code).expect("mem_write");
        uc.reg_write(RegisterARM::R0, 0).expect("reg_write");
        uc.emu_start(base, base + code.len() as u64, 0, 1)
            .expect("emu_start");
        assert_eq!(uc.reg_read(RegisterARM::R0).expect("reg_read"), 1);
    }
}
