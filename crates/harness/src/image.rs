//! Loads the executable parts of a candidate ELF into memory for
//! disassembly and emulation. We read executable PT_LOAD segments directly
//! from the program headers, which survive stripping (section headers may not),
//! so each segment gives us a virtual address and the raw bytes mapped there.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use goblin::elf::program_header::{PF_W, PF_X, PT_LOAD};
use goblin::elf::section_header::{SHF_EXECINSTR, SHT_PROGBITS};
use goblin::elf::Elf;

use crate::error::{io_err, HarnessError, Result};

// Standard GNU ARM PLT geometry: a 20-byte PLT0 header followed by one
// 12-byte stub per lazily-bound import, in the same order as the PLT
// relocations.
const ARM_PLT0_SIZE: u64 = 20;
const ARM_PLT_ENTRY_SIZE: u64 = 12;

/// Instruction set a region is decoded and executed as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuMode {
    Arm,
    Thumb,
}

/// One executable segment: the bytes loaded at `vaddr`.
pub struct ExecRegion {
    pub vaddr: u64,
    pub bytes: Vec<u8>,
}

/// One loadable segment as mapped at run time. `memsz` may exceed the file
/// bytes (the tail is zero-filled .bss).
pub struct LoadSegment {
    pub vaddr: u64,
    pub memsz: u64,
    pub bytes: Vec<u8>,
    pub writable: bool,
    pub executable: bool,
}

impl ExecRegion {
    pub fn end(&self) -> u64 {
        self.vaddr + self.bytes.len() as u64
    }

    pub fn contains(&self, addr: u64) -> bool {
        addr >= self.vaddr && addr < self.end()
    }
}

pub struct Image {
    pub path: PathBuf,
    pub entry: u64,
    /// The mode implied by the ELF entry point's low bit: ARM binaries flag a
    /// Thumb entry by setting bit 0 of e_entry.
    pub entry_mode: CpuMode,
    pub exec_regions: Vec<ExecRegion>,
    /// Every loadable segment, for mapping the full process image into the
    /// emulator (code, data, and zero-filled bss).
    pub load_segments: Vec<LoadSegment>,
    /// PLT stub address -> imported function name. A call whose target is one
    /// of these is a call into the dynamic library (recv, malloc, ...), which
    /// Unicorn will not load and the harness must hook.
    pub imports: BTreeMap<u64, String>,
}

impl Image {
    /// Read and parse the ELF at `path`, keeping its executable segments.
    pub fn load(path: &Path) -> Result<Image> {
        let bytes = std::fs::read(path).map_err(|e| io_err(format!("reading {path:?}"), e))?;
        let elf = Elf::parse(&bytes).map_err(|_| HarnessError::NotAnElf {
            path: path.to_path_buf(),
        })?;

        // Prefer executable sections (.text/.plt/.init): a bare executable
        // segment starts at the ELF header, whose bytes are not code and stop
        // the disassembler immediately. Section headers survive ordinary
        // stripping. Fall back to executable segments only if there are none.
        let mut exec_regions = exec_sections(&elf, &bytes);
        if exec_regions.is_empty() {
            exec_regions = exec_segments(&elf, &bytes);
        }
        if exec_regions.is_empty() {
            return Err(HarnessError::NoExecutableRegion);
        }

        let entry = elf.header.e_entry;
        let entry_mode = if entry & 1 == 1 {
            CpuMode::Thumb
        } else {
            CpuMode::Arm
        };

        let imports = resolve_plt_imports(&elf);
        let load_segments = load_segments(&elf, &bytes);

        Ok(Image {
            path: path.to_path_buf(),
            entry: entry & !1,
            entry_mode,
            exec_regions,
            load_segments,
            imports,
        })
    }

    /// The executable region containing `addr`, if any.
    pub fn region_of(&self, addr: u64) -> Option<&ExecRegion> {
        self.exec_regions.iter().find(|r| r.contains(addr))
    }
}

/// Map each PLT stub address to the import it resolves. The PLT relocations
/// are in the same order as the PLT stubs, so stub i sits at
/// `.plt + PLT0 + i * entry_size` and resolves relocation i's symbol.
fn resolve_plt_imports(elf: &Elf) -> BTreeMap<u64, String> {
    let mut imports = BTreeMap::new();
    let Some(plt) = elf
        .section_headers
        .iter()
        .find(|sh| elf.shdr_strtab.get_at(sh.sh_name) == Some(".plt"))
    else {
        return imports;
    };
    let plt_addr = plt.sh_addr;

    // Consistency check on the assumed PLT geometry: the number of stubs the
    // section can hold should match the number of PLT relocations.
    let reloc_count = elf.pltrelocs.len();
    let stub_capacity = plt.sh_size.saturating_sub(ARM_PLT0_SIZE) / ARM_PLT_ENTRY_SIZE;
    if reloc_count as u64 != stub_capacity {
        eprintln!(
            "warning: PLT geometry mismatch (.plt holds {stub_capacity} stubs, \
             {reloc_count} relocations); import names may be misaligned"
        );
    }

    for (i, reloc) in elf.pltrelocs.iter().enumerate() {
        let Some(sym) = elf.dynsyms.get(reloc.r_sym) else {
            continue;
        };
        let Some(name) = elf.dynstrtab.get_at(sym.st_name) else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        let stub = plt_addr + ARM_PLT0_SIZE + (i as u64) * ARM_PLT_ENTRY_SIZE;
        imports.insert(stub, name.to_string());
    }
    imports
}

/// All loadable segments, carrying their full in-memory size so the emulator
/// can map data and zero-filled bss as well as code.
fn load_segments(elf: &Elf, bytes: &[u8]) -> Vec<LoadSegment> {
    let mut segments = Vec::new();
    for ph in &elf.program_headers {
        if ph.p_type != PT_LOAD || ph.p_memsz == 0 {
            continue;
        }
        let start = ph.p_offset as usize;
        let filesz = ph.p_filesz as usize;
        let end = start.saturating_add(filesz);
        let data = if end <= bytes.len() {
            bytes[start..end].to_vec()
        } else {
            Vec::new()
        };
        segments.push(LoadSegment {
            vaddr: ph.p_vaddr,
            memsz: ph.p_memsz,
            bytes: data,
            writable: (ph.p_flags & PF_W) != 0,
            executable: (ph.p_flags & PF_X) != 0,
        });
    }
    segments
}

/// Executable PROGBITS sections, each mapped at its section address.
fn exec_sections(elf: &Elf, bytes: &[u8]) -> Vec<ExecRegion> {
    let mut regions = Vec::new();
    for sh in &elf.section_headers {
        if sh.sh_type == SHT_PROGBITS && (sh.sh_flags & u64::from(SHF_EXECINSTR)) != 0 {
            let start = sh.sh_offset as usize;
            let size = sh.sh_size as usize;
            let end = start.saturating_add(size);
            if size > 0 && end <= bytes.len() {
                regions.push(ExecRegion {
                    vaddr: sh.sh_addr,
                    bytes: bytes[start..end].to_vec(),
                });
            }
        }
    }
    regions
}

/// Executable PT_LOAD segments, used only when section headers are absent.
fn exec_segments(elf: &Elf, bytes: &[u8]) -> Vec<ExecRegion> {
    let mut regions = Vec::new();
    for ph in &elf.program_headers {
        if ph.p_type == PT_LOAD && (ph.p_flags & PF_X) != 0 {
            let start = ph.p_offset as usize;
            let size = ph.p_filesz as usize;
            let end = start.saturating_add(size);
            if size > 0 && end <= bytes.len() {
                regions.push(ExecRegion {
                    vaddr: ph.p_vaddr,
                    bytes: bytes[start..end].to_vec(),
                });
            }
        }
    }
    regions
}
