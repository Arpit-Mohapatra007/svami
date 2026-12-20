//! Phase 3 (static pass) — tracking where the network input buffer comes from.
//!
//! A network service receives input through `recv`/`recvfrom`, whose ARM
//! calling convention puts the buffer pointer in r1 and the length in r2. For
//! the ISF of a Call Chain Unit we locate that receive call and scan backward
//! over the function to recover how r1 and r2 were set: a stack buffer, a heap
//! pointer, an incoming argument, or something the static pass cannot resolve.
//! Points it cannot resolve are recorded as uncertain, to be confirmed by the
//! dynamic canary pass once a runnable context exists (Phase 4).

use capstone::arch::arm::ArmOperandType;
use capstone::prelude::*;
use capstone::{Capstone, Insn};

use crate::ccu::CallChainUnit;
use crate::image::{CpuMode, Image};
use crate::phase1::FunctionBoundaries;
use crate::roles::FunctionModel;

/// Where the receive buffer pointer (r1) came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BufferProvenance {
    /// A stack buffer at `sp + offset`.
    StackOffset(i64),
    /// Copied from another register (named).
    FromRegister(String),
    /// Loaded from memory (e.g. a pointer variable or heap pointer).
    FromMemory,
    /// Still live from the function's own argument (never redefined).
    Argument,
    /// The static pass could not determine it.
    Unknown,
}

/// How the length argument (r2) was recovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LengthSource {
    MoveImmediate,
    LiteralPool,
    Unresolved,
}

pub struct InjectionPoint {
    pub isf: u64,
    pub recv_site: u64,
    pub recv_import: String,
    pub buffer_provenance: BufferProvenance,
    pub static_max_length: Option<u32>,
    pub length_source: LengthSource,
    /// Instruction addresses the static pass was not confident about.
    pub uncertain: Vec<u64>,
}

/// A minimal owned form of one decoded instruction, enough for the backward
/// register-definition scan.
struct Decoded {
    addr: u64,
    mnemonic: String,
    operands: Vec<Operand>,
}

enum Operand {
    Reg(String),
    Imm(i64),
    Mem { base: Option<String>, disp: i64 },
    Other,
}

/// Recover the injection point for a Call Chain Unit, or `None` if its ISF has
/// no resolvable receive call site.
pub fn analyze(
    image: &Image,
    model: &FunctionModel,
    boundaries: &FunctionBoundaries,
    ccu: &CallChainUnit,
) -> Option<InjectionPoint> {
    let isf = ccu.isf;
    let func = model.functions.iter().find(|f| f.entry == isf)?;

    // The receive call site: a call inside the ISF whose target is a recv/
    // recvfrom import stub.
    let (recv_site, recv_import) = find_recv_site(image, boundaries, isf, func.end)?;

    let cs = build_capstone(image.entry_mode).ok()?;
    let decoded = decode_range(&cs, image, isf, func.end);
    let recv_index = decoded.iter().position(|d| d.addr == recv_site)?;

    let mut uncertain = Vec::new();
    let (static_max_length, length_source) =
        recover_length(&decoded, recv_index, image, &mut uncertain);
    let buffer_provenance = recover_buffer(&decoded, recv_index, &mut uncertain);

    Some(InjectionPoint {
        isf,
        recv_site,
        recv_import,
        buffer_provenance,
        static_max_length,
        length_source,
        uncertain,
    })
}

/// The lowest-address call site inside `[start, end)` whose target is a
/// recv/recvfrom import stub.
fn find_recv_site(
    image: &Image,
    boundaries: &FunctionBoundaries,
    start: u64,
    end: u64,
) -> Option<(u64, String)> {
    for (&site, &target) in boundaries.call_sites.range(start..end) {
        if let Some(name) = image.imports.get(&target) {
            if name == "recv" || name == "recvfrom" {
                return Some((site, name.clone()));
            }
        }
    }
    None
}

fn build_capstone(mode: CpuMode) -> std::result::Result<Capstone, capstone::Error> {
    let arch_mode = match mode {
        CpuMode::Arm => arch::arm::ArchMode::Arm,
        CpuMode::Thumb => arch::arm::ArchMode::Thumb,
    };
    Capstone::new().arm().mode(arch_mode).detail(true).build()
}

/// Decode `[start, end)` of the function, resynchronising past data words.
fn decode_range(cs: &Capstone, image: &Image, start: u64, end: u64) -> Vec<Decoded> {
    let mut out = Vec::new();
    let Some(region) = image.region_of(start) else {
        return out;
    };
    let step = match image.entry_mode {
        CpuMode::Arm => 4u64,
        CpuMode::Thumb => 2u64,
    };
    let region_start = region.vaddr;
    let mut addr = start;
    let cap = end.min(region.end());
    while addr < cap {
        let file_off = (addr - region_start) as usize;
        let slice = &region.bytes[file_off..(cap - region_start) as usize];
        let Ok(insns) = cs.disasm_all(slice, addr) else {
            break;
        };
        if insns.is_empty() {
            addr += step;
            continue;
        }
        let mut last_end = addr;
        for insn in insns.iter() {
            out.push(decode_one(cs, insn));
            last_end = insn.address() + insn.bytes().len() as u64;
        }
        addr = if last_end > addr {
            last_end
        } else {
            addr + step
        };
    }
    out
}

fn decode_one(cs: &Capstone, insn: &Insn) -> Decoded {
    let mut operands = Vec::new();
    if let Ok(detail) = cs.insn_detail(insn) {
        if let Some(arm) = detail.arch_detail().arm() {
            for op in arm.operands() {
                operands.push(match op.op_type {
                    ArmOperandType::Reg(id) => Operand::Reg(cs.reg_name(id).unwrap_or_default()),
                    ArmOperandType::Imm(v) => Operand::Imm(v as i64),
                    ArmOperandType::Mem(m) => Operand::Mem {
                        base: cs.reg_name(m.base()).filter(|s| !s.is_empty()),
                        disp: m.disp() as i64,
                    },
                    _ => Operand::Other,
                });
            }
        }
    }
    Decoded {
        addr: insn.address(),
        mnemonic: insn.mnemonic().unwrap_or("").to_string(),
        operands,
    }
}

/// The destination register of a data-processing or load instruction is its
/// first operand.
fn dest_reg(d: &Decoded) -> Option<&str> {
    match d.operands.first() {
        Some(Operand::Reg(r)) => Some(r.as_str()),
        _ => None,
    }
}

/// Scan backward from the receive call for the instruction that set r2.
fn recover_length(
    decoded: &[Decoded],
    recv_index: usize,
    image: &Image,
    uncertain: &mut Vec<u64>,
) -> (Option<u32>, LengthSource) {
    for d in decoded[..recv_index].iter().rev() {
        if dest_reg(d) != Some("r2") {
            continue;
        }
        if d.mnemonic.starts_with("mov") {
            if let Some(Operand::Imm(v)) = d.operands.get(1) {
                return (Some(*v as u32), LengthSource::MoveImmediate);
            }
        }
        if d.mnemonic.starts_with("ldr") {
            if let Some(Operand::Mem {
                base: Some(b),
                disp,
            }) = d.operands.get(1)
            {
                if b == "pc" {
                    if let Some(word) = read_literal(image, d.addr, *disp) {
                        return (Some(word), LengthSource::LiteralPool);
                    }
                }
            }
        }
        // r2 was set in a way we cannot resolve statically.
        uncertain.push(d.addr);
        return (None, LengthSource::Unresolved);
    }
    (None, LengthSource::Unresolved)
}

/// Follow the buffer register (r1) backward from the receive call to its
/// origin, chasing register-to-register moves up to a small hop limit so a
/// `mov r1, rN` resolves to the stack slot or argument rN ultimately came
/// from, rather than stopping at the first move.
fn recover_buffer(
    decoded: &[Decoded],
    recv_index: usize,
    uncertain: &mut Vec<u64>,
) -> BufferProvenance {
    const MAX_HOPS: usize = 8;
    let mut target = "r1".to_string();
    let mut hops = 0usize;

    for d in decoded[..recv_index].iter().rev() {
        if dest_reg(d) != Some(target.as_str()) {
            continue;
        }
        if (d.mnemonic.starts_with("add") || d.mnemonic.starts_with("sub"))
            && matches!(d.operands.get(1), Some(Operand::Reg(r)) if r == "sp")
        {
            if let Some(Operand::Imm(off)) = d.operands.get(2) {
                let signed = if d.mnemonic.starts_with("sub") {
                    -off
                } else {
                    *off
                };
                return BufferProvenance::StackOffset(signed);
            }
        }
        if d.mnemonic.starts_with("mov") {
            if let Some(Operand::Reg(src)) = d.operands.get(1) {
                if hops < MAX_HOPS {
                    target = src.clone();
                    hops += 1;
                    continue;
                }
                return BufferProvenance::FromRegister(src.clone());
            }
        }
        if d.mnemonic.starts_with("ldr") {
            return BufferProvenance::FromMemory;
        }
        // The register holding the buffer was computed in a way the static
        // pass does not model; keep the register as a hint and flag it for the
        // dynamic canary pass to resolve concretely.
        uncertain.push(d.addr);
        return BufferProvenance::FromRegister(target);
    }
    // The register was never redefined: it reaches the call live from the
    // function's own argument (r0-r3) or an unknown source.
    if matches!(target.as_str(), "r0" | "r1" | "r2" | "r3") {
        BufferProvenance::Argument
    } else {
        BufferProvenance::Unknown
    }
}

/// Read a 32-bit little-endian literal that an ARM `ldr rX, [pc, #disp]`
/// references: the literal lies at (aligned instruction address + 8) + disp.
fn read_literal(image: &Image, insn_addr: u64, disp: i64) -> Option<u32> {
    let lit_addr = (insn_addr & !3).wrapping_add(8).wrapping_add(disp as u64);
    let region = image.region_of(lit_addr)?;
    let off = (lit_addr - region.vaddr) as usize;
    let bytes = region.bytes.get(off..off + 4)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}
