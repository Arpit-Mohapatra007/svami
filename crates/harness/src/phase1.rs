//! Phase 1 — recovering function boundaries from a stripped binary.
//!
//! The binary is disassembled with capstone. A function start is taken to be
//! any address that is the target of a call (`BL`/`BLX` with an immediate
//! target), identified semantically through capstone's CALL instruction group
//! so that conditional branches such as `blt`/`ble` are never mistaken for
//! calls. A call target that does not land on a decoded instruction boundary
//! is uncertain; each such target is confirmed one at a time by executing a
//! few instructions from it inside Unicorn and checking that it does not
//! immediately fault.

use std::collections::{BTreeMap, BTreeSet};

use capstone::arch::arm::ArmOperandType;
use capstone::prelude::*;
use capstone::{Capstone, InsnGroupType};

use unicorn_engine::unicorn_const::{Arch, Mode, Prot};
use unicorn_engine::Unicorn;

use crate::error::{HarnessError, Result};
use crate::image::{CpuMode, Image};

/// Instructions to execute when probing an uncertain call target.
const PROBE_INSNS: usize = 8;
const PAGE: u64 = 0x1000;

pub struct FunctionBoundaries {
    /// Confirmed function entry virtual addresses, sorted and deduplicated.
    pub entries: BTreeSet<u64>,
    pub mode: CpuMode,
    pub decoded_instructions: usize,
    pub exec_regions: usize,
    pub total_call_targets: usize,
    pub certain: usize,
    pub probed: usize,
    pub probe_confirmed: usize,
    /// Call targets that fell outside every executable region.
    pub out_of_range: usize,
    /// Every direct call: call-instruction address -> immediate target. Used
    /// by role tagging and the call graph to attribute calls to functions.
    pub call_sites: BTreeMap<u64, u64>,
}

/// Recover function boundaries for an already-loaded image.
pub fn recover_from_image(image: &Image) -> Result<FunctionBoundaries> {
    let mode = image.entry_mode;
    let cs = build_capstone(mode)?;

    let mut instruction_starts: BTreeSet<u64> = BTreeSet::new();
    let mut call_targets: BTreeSet<u64> = BTreeSet::new();
    let mut call_sites: BTreeMap<u64, u64> = BTreeMap::new();

    // ARM instructions are 4 bytes, Thumb 2; this is the amount to skip when
    // the sweep hits a byte it cannot decode (an embedded literal pool or
    // jump table) before resuming.
    let step = match mode {
        CpuMode::Arm => 4usize,
        CpuMode::Thumb => 2usize,
    };
    for region in &image.exec_regions {
        sweep_region(
            &cs,
            region,
            step,
            &mut instruction_starts,
            &mut call_targets,
            &mut call_sites,
        )?;
    }

    let mut entries: BTreeSet<u64> = BTreeSet::new();
    let mut certain = 0usize;
    let mut probed = 0usize;
    let mut probe_confirmed = 0usize;
    let mut out_of_range = 0usize;

    for &target in &call_targets {
        if image.region_of(target).is_none() {
            out_of_range += 1;
            continue;
        }
        if instruction_starts.contains(&target) {
            entries.insert(target);
            certain += 1;
        } else {
            probed += 1;
            if probe_plausible(image, target, mode) {
                entries.insert(target);
                probe_confirmed += 1;
            }
        }
    }

    Ok(FunctionBoundaries {
        entries,
        mode,
        decoded_instructions: instruction_starts.len(),
        exec_regions: image.exec_regions.len(),
        total_call_targets: call_targets.len(),
        certain,
        probed,
        probe_confirmed,
        out_of_range,
        call_sites,
    })
}

/// Linearly disassemble one region, resynchronising past any bytes that do
/// not decode (literal pools, jump tables) rather than stopping at the first
/// one. Records every decoded instruction address and every call target.
fn sweep_region(
    cs: &Capstone,
    region: &crate::image::ExecRegion,
    step: usize,
    instruction_starts: &mut BTreeSet<u64>,
    call_targets: &mut BTreeSet<u64>,
    call_sites: &mut BTreeMap<u64, u64>,
) -> Result<()> {
    let len = region.bytes.len();
    let mut offset = 0usize;
    while offset < len {
        let addr = region.vaddr + offset as u64;
        let insns = cs
            .disasm_all(&region.bytes[offset..], addr)
            .map_err(|e| HarnessError::Capstone(format!("disasm: {e}")))?;
        if insns.is_empty() {
            offset += step;
            continue;
        }
        let mut last_end = offset;
        for insn in insns.iter() {
            instruction_starts.insert(insn.address());
            if let Some(target) = call_target(cs, insn)? {
                call_targets.insert(target);
                call_sites.insert(insn.address(), target);
            }
            last_end = (insn.address() - region.vaddr) as usize + insn.bytes().len();
        }
        // Resume after the decoded run; if nothing advanced, skip one unit.
        offset = if last_end > offset {
            last_end
        } else {
            offset + step
        };
    }
    Ok(())
}

fn build_capstone(mode: CpuMode) -> Result<Capstone> {
    let arch_mode = match mode {
        CpuMode::Arm => arch::arm::ArchMode::Arm,
        CpuMode::Thumb => arch::arm::ArchMode::Thumb,
    };
    Capstone::new()
        .arm()
        .mode(arch_mode)
        .detail(true)
        .build()
        .map_err(|e| HarnessError::Capstone(format!("build: {e}")))
}

/// Return the immediate target of `insn` if it is a call instruction
/// (`BL`/`BLX` with an immediate operand). Indirect calls through a register
/// have no immediate and return `None`; they are recovered dynamically later.
fn call_target(cs: &Capstone, insn: &capstone::Insn) -> Result<Option<u64>> {
    let detail = cs
        .insn_detail(insn)
        .map_err(|e| HarnessError::Capstone(format!("detail: {e}")))?;

    let is_call = detail
        .groups()
        .iter()
        .any(|g| g.0 as u32 == InsnGroupType::CS_GRP_CALL);
    if !is_call {
        return Ok(None);
    }

    let arch_detail = detail.arch_detail();
    let Some(arm) = arch_detail.arm() else {
        return Ok(None);
    };
    for op in arm.operands() {
        if let ArmOperandType::Imm(value) = op.op_type {
            return Ok(Some(value as u32 as u64));
        }
    }
    Ok(None)
}

/// Execute a handful of instructions from `target` inside Unicorn and report
/// whether execution began plausibly (mapped, decoded, no immediate fault).
fn probe_plausible(image: &Image, target: u64, mode: CpuMode) -> bool {
    try_probe(image, target, mode).unwrap_or(false)
}

fn try_probe(image: &Image, target: u64, mode: CpuMode) -> Result<bool> {
    let uc_mode = match mode {
        CpuMode::Arm => Mode::ARM,
        CpuMode::Thumb => Mode::THUMB,
    };
    let mut uc = Unicorn::new(Arch::ARM, uc_mode)
        .map_err(|e| HarnessError::Unicorn(format!("new: {e:?}")))?;

    // Map one span covering every executable region, then write their bytes.
    let lo = align_down(
        image
            .exec_regions
            .iter()
            .map(|r| r.vaddr)
            .min()
            .unwrap_or(0),
        PAGE,
    );
    let hi = align_up(
        image
            .exec_regions
            .iter()
            .map(|r| r.end())
            .max()
            .unwrap_or(PAGE),
        PAGE,
    );
    uc.mem_map(lo, hi - lo, Prot::ALL)
        .map_err(|e| HarnessError::Unicorn(format!("map code: {e:?}")))?;
    for region in &image.exec_regions {
        uc.mem_write(region.vaddr, &region.bytes)
            .map_err(|e| HarnessError::Unicorn(format!("write code: {e:?}")))?;
    }

    // A small stack, so instructions touching SP do not fault immediately.
    let stack_base = 0x9000_0000u64;
    let stack_size = 0x10000u64;
    uc.mem_map(stack_base, stack_size, Prot::ALL)
        .map_err(|e| HarnessError::Unicorn(format!("map stack: {e:?}")))?;
    let _ = uc.reg_write(unicorn_engine::RegisterARM::SP, stack_base + stack_size / 2);

    // Thumb entry points carry bit 0 set.
    let start = match mode {
        CpuMode::Thumb => target | 1,
        CpuMode::Arm => target,
    };
    let ran = uc.emu_start(start, hi, 0, PROBE_INSNS).is_ok();
    Ok(ran)
}

fn align_down(x: u64, a: u64) -> u64 {
    x & !(a - 1)
}

fn align_up(x: u64, a: u64) -> u64 {
    (x + a - 1) & !(a - 1)
}
