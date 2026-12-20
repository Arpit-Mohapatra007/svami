//! Parses one ELF binary with goblin to read the facts Stage 1 scores on:
//! its architecture, whether it was stripped of its symbol table, and the
//! external functions it imports (its dynamic undefined symbols).

use goblin::elf::Elf;

/// ELF magic: 0x7F 'E' 'L' 'F'.
const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];

/// `st_shndx` value marking an undefined (imported) symbol.
const SHN_UNDEF: usize = 0;

pub struct ElfInfo {
    pub e_machine: u16,
    pub is_stripped: bool,
    /// Names of imported (dynamic, undefined) functions and objects.
    pub imports: Vec<String>,
}

/// Cheap check used before reading a whole file: does it start with ELF magic?
pub fn has_elf_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[0..4] == ELF_MAGIC
}

/// Parse an in-memory ELF. Returns `None` when the bytes are not a valid ELF
/// so the caller can simply skip the file.
pub fn parse(bytes: &[u8]) -> Option<ElfInfo> {
    if !has_elf_magic(bytes) {
        return None;
    }
    let elf = Elf::parse(bytes).ok()?;

    let imports = elf
        .dynsyms
        .iter()
        .filter(|sym| sym.st_shndx == SHN_UNDEF && sym.st_name != 0)
        .filter_map(|sym| elf.dynstrtab.get_at(sym.st_name))
        .filter(|name| !name.is_empty())
        .map(|name| name.to_string())
        .collect();

    // A stripped binary has no .symtab, so goblin parses an empty `syms`.
    let is_stripped = elf.syms.is_empty();

    Some(ElfInfo {
        e_machine: elf.header.e_machine,
        is_stripped,
        imports,
    })
}
