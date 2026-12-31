use std::ops::Range;

use backtrace::{Machine, Text};

use crate::names::function_name;

const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
const ELF_CLASS_64: u8 = 2;
const ELF_DATA_LE: u8 = 1;
const ET_EXEC: u16 = 2;
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;
const SHT_SYMTAB: u32 = 2;
const PT_LOAD: u32 = 1;
const PF_X: u32 = 1;
const STT_NOTYPE: u8 = 0;
const STT_OBJECT: u8 = 1;
const STT_FUNC: u8 = 2;
const ELF_HEADER_SIZE: usize = 64;
/// Where the header says where the section headers are, or 0 without any.
const SECTIONS_AT: usize = 40;
const SECTION_HEADER_SIZE: usize = 64;
const SYMBOL_SIZE: usize = 24;

/// The address of the function or variable `name` in the kernel's symbols.
pub(crate) fn resolve_kernel_symbol(data: &[u8], name: &str) -> Result<u64, String> {
    let mut found = None;
    symbols(data, |symbol| {
        let is_sized = matches!(symbol.kind, STT_FUNC | STT_OBJECT) && symbol.size != 0;
        if is_sized && symbol.name == name {
            found.get_or_insert(symbol.address);
        }
    })?;
    found.ok_or_else(|| format!("kernel ELF symbol not found: {name}"))
}

struct Symbol<'a> {
    name: &'a str,
    kind: u8,
    address: u64,
    size: u64,
}

/// Shows `each` every symbol that a kernel's file has.
fn symbols<'a>(data: &'a [u8], mut each: impl FnMut(Symbol<'a>)) -> Result<(), String> {
    validate_kernel_elf(data)?;

    let shoff = to_usize(read_u64(data, SECTIONS_AT)?)?;
    let shentsize = usize::from(read_u16(data, 58)?);
    let shnum = usize::from(read_u16(data, 60)?);

    if shentsize != SECTION_HEADER_SIZE {
        return Err("kernel ELF has unexpected section header size".to_string());
    }

    let section_table_size = shentsize
        .checked_mul(shnum)
        .ok_or_else(|| "kernel ELF section header table overflow".to_string())?;
    checked_range(data.len(), shoff, section_table_size)?;

    for index in 0..shnum {
        let section_offset = shoff + index * shentsize;
        let section = &data[section_offset..section_offset + shentsize];
        let section_type = read_u32(section, 4)?;
        if section_type != SHT_SYMTAB {
            continue;
        }

        let symtab_offset = to_usize(read_u64(section, 24)?)?;
        let symtab_size = to_usize(read_u64(section, 32)?)?;
        let link = usize::try_from(read_u32(section, 40)?)
            .map_err(|_| "kernel ELF string table index does not fit usize".to_string())?;
        let entry_size = to_usize(read_u64(section, 56)?)?;

        if entry_size != SYMBOL_SIZE {
            return Err("kernel ELF has unexpected symbol size".to_string());
        }
        if symtab_size % entry_size != 0 {
            return Err("kernel ELF symbol table is misaligned".to_string());
        }
        checked_range(data.len(), symtab_offset, symtab_size)?;

        let strtab = section_data(data, shoff, shentsize, shnum, link)?;
        for symbol in data[symtab_offset..][..symtab_size].chunks(entry_size) {
            let name_offset = usize::try_from(read_u32(symbol, 0)?)
                .map_err(|_| "kernel ELF symbol name offset does not fit usize".to_string())?;
            each(Symbol {
                name: read_c_string(strtab, name_offset)?,
                kind: read_u8(symbol, 4)? & 0x0f,
                address: read_u64(symbol, 8)?,
                size: read_u64(symbol, 16)?,
            });
        }
    }
    Ok(())
}

/// The kernel's code, its one executable segment, and the address it runs
/// at.
pub(crate) fn kernel_text(data: &[u8]) -> Result<Text<'_>, String> {
    let machine = match read_u16(data, 18)? {
        EM_X86_64 => Machine::X86_64,
        _ => Machine::Aarch64,
    };
    let segments = load_segments(data)?;
    let text = segments
        .into_iter()
        .find(|segment| segment.flags & PF_X != 0)
        .ok_or_else(|| "kernel ELF has no executable segment".to_string())?;
    Ok(Text {
        machine,
        base: text.address,
        bytes: &data[text.file],
    })
}

/// What a loader needs of the kernel: the file without its sections, whose
/// symbols and debug information take more than the kernel itself. The names of
/// its functions are where the linker script has room for them.
///
/// A file without sections, such as that of a package, is one that this made, and
/// stays as it is.
pub(crate) fn loadable_kernel(data: &[u8]) -> Result<Vec<u8>, String> {
    let segments = load_segments(data)?;
    let end = segments.iter().map(|segment| segment.file.end).max();
    let end = end.ok_or_else(|| "kernel ELF loads nothing".to_string())?;
    if read_u64(data, SECTIONS_AT)? == 0 {
        return Ok(data.to_vec());
    }
    let mut room = None;
    symbols(data, |symbol| {
        if symbol.name == "__names_start" {
            room = Some(symbol.address);
        }
    })?;
    let room = segments.iter().find(|it| Some(it.address) == room);
    let room = room.ok_or_else(|| "kernel ELF has no room for names".to_string())?;
    if room.file.end != end {
        return Err("kernel ELF has something behind the names".to_string());
    }
    let mut file = data[..room.file.start].to_vec();
    let names = function_names(data)?;
    // How much there is in the file, and in memory.
    let len = (names.len() as u64).to_le_bytes();
    file[room.header + 32..][..16].copy_from_slice([len, len].as_flattened());
    file.extend(names);
    // The offset of the section headers, then their number and which of them
    // has the names.
    file[SECTIONS_AT..][..8].fill(0);
    file[60..64].fill(0);
    Ok(file)
}

/// The table of the names that code has in the kernel's symbols, also code that
/// is written in assembly.
fn function_names(data: &[u8]) -> Result<Vec<u8>, String> {
    let text = kernel_text(data)?;
    let mut functions = Vec::new();
    symbols(data, |symbol| {
        let is_code = match symbol.kind {
            STT_FUNC => true,
            // Not what the linker script sets, nor what an assembler marks code
            // and data with.
            STT_NOTYPE => {
                let is_mark = symbol.name.starts_with('$') || symbol.name.starts_with("__text_");
                !symbol.name.is_empty() && !is_mark
            }
            _ => false,
        };
        if is_code && text.contains(symbol.address) {
            functions.push((symbol.address, function_name(symbol.name)));
        }
    })?;
    Ok(::names::table(text.base, functions))
}

/// Makes another kernel of the one in `data`, which does the same: the build ID
/// is all that tells them apart.
pub(crate) fn change_build_id(data: &mut [u8]) -> Result<(), String> {
    // The sizes of the note's name and of the ID, the type and the name.
    let note = [4u32, 20, 3].map(u32::to_le_bytes).concat();
    let note = [&note[..], b"GNU\0"].concat();
    let start = data.windows(note.len()).position(|bytes| bytes == note);
    let id = start.ok_or("kernel ELF has no build ID")? + note.len();
    let first = data.get_mut(id).ok_or("kernel ELF has no build ID")?;
    *first ^= 1;
    Ok(())
}

struct Segment {
    /// Where its header is in the file.
    header: usize,
    flags: u32,
    address: u64,
    /// Where its bytes are in the file.
    file: Range<usize>,
}

fn load_segments(data: &[u8]) -> Result<Vec<Segment>, String> {
    validate_kernel_elf(data)?;
    let phoff = to_usize(read_u64(data, 32)?)?;
    let phentsize = usize::from(read_u16(data, 54)?);
    let phnum = usize::from(read_u16(data, 56)?);
    let mut segments = Vec::new();
    for index in 0..phnum {
        let header = phoff + index * phentsize;
        if read_u32(data, header)? != PT_LOAD {
            continue;
        }
        let offset = to_usize(read_u64(data, header + 8)?)?;
        let size = to_usize(read_u64(data, header + 32)?)?;
        checked_range(data.len(), offset, size)?;
        segments.push(Segment {
            header,
            flags: read_u32(data, header + 4)?,
            address: read_u64(data, header + 16)?,
            file: offset..offset + size,
        });
    }
    Ok(segments)
}

fn section_data(
    data: &[u8],
    shoff: usize,
    shentsize: usize,
    shnum: usize,
    index: usize,
) -> Result<&[u8], String> {
    if index >= shnum {
        return Err("kernel ELF string table index is out of range".to_string());
    }
    let section_offset = shoff + index * shentsize;
    let section = &data[section_offset..section_offset + shentsize];
    let offset = to_usize(read_u64(section, 24)?)?;
    let size = to_usize(read_u64(section, 32)?)?;
    checked_range(data.len(), offset, size)?;
    Ok(&data[offset..offset + size])
}

fn read_c_string(data: &[u8], offset: usize) -> Result<&str, String> {
    let bytes = data
        .get(offset..)
        .ok_or_else(|| "kernel ELF string offset exceeds file size".to_string())?;
    let len = bytes
        .iter()
        .position(|byte| *byte == 0)
        .ok_or_else(|| "kernel ELF string is not null-terminated".to_string())?;
    std::str::from_utf8(&bytes[..len])
        .map_err(|err| format!("kernel ELF symbol name is not utf-8: {err}"))
}

fn validate_kernel_elf(data: &[u8]) -> Result<(), String> {
    if data.len() < ELF_HEADER_SIZE {
        return Err("kernel ELF too small".to_string());
    }
    if &data[0..4] != ELF_MAGIC {
        return Err("kernel ELF has invalid magic".to_string());
    }
    if data[4] != ELF_CLASS_64 {
        return Err("kernel ELF is not ELF64".to_string());
    }
    if data[5] != ELF_DATA_LE {
        return Err("kernel ELF is not little-endian".to_string());
    }
    if read_u16(data, 16)? != ET_EXEC {
        return Err("kernel ELF is not ET_EXEC".to_string());
    }
    let machine = read_u16(data, 18)?;
    if !matches!(machine, EM_X86_64 | EM_AARCH64) {
        return Err("kernel ELF machine is unsupported".to_string());
    }
    Ok(())
}

fn checked_range(len: usize, offset: usize, size: usize) -> Result<(), String> {
    let end = offset
        .checked_add(size)
        .ok_or_else(|| "kernel ELF range overflow".to_string())?;
    if end > len {
        return Err("kernel ELF range exceeds file size".to_string());
    }
    Ok(())
}

fn read_u8(data: &[u8], offset: usize) -> Result<u8, String> {
    data.get(offset)
        .copied()
        .ok_or_else(|| "kernel ELF header is truncated".to_string())
}

fn read_u16(data: &[u8], offset: usize) -> Result<u16, String> {
    let bytes = data
        .get(offset..offset + 2)
        .ok_or_else(|| "kernel ELF header is truncated".to_string())?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32(data: &[u8], offset: usize) -> Result<u32, String> {
    let bytes = data
        .get(offset..offset + 4)
        .ok_or_else(|| "kernel ELF header is truncated".to_string())?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_u64(data: &[u8], offset: usize) -> Result<u64, String> {
    let bytes = data
        .get(offset..offset + 8)
        .ok_or_else(|| "kernel ELF header is truncated".to_string())?;
    Ok(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

fn to_usize(value: u64) -> Result<usize, String> {
    usize::try_from(value).map_err(|_| "kernel ELF value does not fit usize".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Where the segment `index` of a [`kernel`] is.
    const fn address(index: usize) -> u64 {
        0x1000 * (index as u64 + 1)
    }

    /// A kernel with a segment of each size in `segments`, then its `symbols`:
    /// their names, kinds and addresses.
    fn kernel(segments: &[usize], symbols: &[(&str, u8, u64)]) -> Vec<u8> {
        let mut file = vec![0; ELF_HEADER_SIZE + 56 * segments.len()];
        file[..6].copy_from_slice(b"\x7fELF\x02\x01");
        file[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        file[18..20].copy_from_slice(&EM_AARCH64.to_le_bytes());
        file[32..40].copy_from_slice(&64u64.to_le_bytes());
        file[54..56].copy_from_slice(&56u16.to_le_bytes());
        file[56..58].copy_from_slice(&(segments.len() as u16).to_le_bytes());
        for (index, &size) in segments.iter().enumerate() {
            let offset = file.len();
            file.resize(offset + size, index as u8 + 1);
            let header = &mut file[ELF_HEADER_SIZE + 56 * index..][..56];
            header[..4].copy_from_slice(&PT_LOAD.to_le_bytes());
            header[4..8].copy_from_slice(&(index as u32).to_le_bytes());
            header[8..16].copy_from_slice(&(offset as u64).to_le_bytes());
            header[16..24].copy_from_slice(&address(index).to_le_bytes());
            header[32..40].copy_from_slice(&(size as u64).to_le_bytes());
        }
        let mut table = Vec::new();
        let mut names = Vec::new();
        for &(name, kind, address) in symbols {
            let mut symbol = [0; SYMBOL_SIZE];
            symbol[..4].copy_from_slice(&(names.len() as u32).to_le_bytes());
            symbol[4] = kind;
            symbol[8..16].copy_from_slice(&address.to_le_bytes());
            symbol[16..].copy_from_slice(&4u64.to_le_bytes());
            table.extend(symbol);
            names.extend([name.as_bytes(), &[0]].concat());
        }
        let mut sections = [[0; SECTION_HEADER_SIZE]; 2];
        for (section, (kind, bytes)) in sections.iter_mut().zip([(SHT_SYMTAB, &table), (3, &names)])
        {
            section[4..8].copy_from_slice(&kind.to_le_bytes());
            section[24..32].copy_from_slice(&(file.len() as u64).to_le_bytes());
            section[32..40].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
            section[40..44].copy_from_slice(&1u32.to_le_bytes());
            section[56..].copy_from_slice(&(SYMBOL_SIZE as u64).to_le_bytes());
            file.extend(bytes);
        }
        let start = file.len() as u64;
        file[SECTIONS_AT..][..8].copy_from_slice(&start.to_le_bytes());
        file[58..60].copy_from_slice(&(SECTION_HEADER_SIZE as u16).to_le_bytes());
        file[60..62].copy_from_slice(&2u16.to_le_bytes());
        file[62..64].copy_from_slice(&1u16.to_le_bytes());
        file.extend(sections.as_flattened());
        file
    }

    #[test]
    fn a_loadable_kernel_has_its_segments_and_names_but_no_sections() {
        // The second segment is the one that may run.
        let symbols = [
            ("__names_start", STT_NOTYPE, address(2)),
            ("__text_start", STT_NOTYPE, address(1)),
            ("$x", STT_NOTYPE, address(1)),
            ("_RNvNtCs1_6kernel4boot5begin", STT_FUNC, address(1)),
            ("vector", STT_NOTYPE, address(1) + 8),
            ("DATA", STT_OBJECT, address(1) + 12),
            ("elsewhere", STT_FUNC, address(0)),
        ];
        let whole = kernel(&[100, 20, 4], &symbols);
        let loadable = loadable_kernel(&whole).unwrap();
        let segments = load_segments(&loadable).unwrap();
        for (segment, before) in segments.iter().zip(load_segments(&whole).unwrap()).take(2) {
            assert_eq!(segment.file, before.file);
            assert_eq!(loadable[segment.file.clone()], whole[before.file]);
        }
        assert_eq!(kernel_text(&loadable).unwrap().bytes, [2; 20]);
        assert_eq!(segments[2].file.end, loadable.len());
        let table = ::names::Names::new(&loadable[segments[2].file.clone()]).unwrap();
        let names = table.from(0).map(|it| (it.address, it.name.to_string()));
        let found = [
            (address(1), "kernel::boot::begin"),
            (address(1) + 8, "vector"),
        ];
        assert!(names.eq(found.map(|(address, name)| (address, name.to_string()))));
        assert_eq!(read_u64(&loadable, SECTIONS_AT), Ok(0));
        assert_eq!(read_u32(&loadable, 60), Ok(0));
        // The kernel of a package goes through here again.
        assert_eq!(loadable_kernel(&loadable).unwrap(), loadable);
        assert!(loadable_kernel(&kernel(&[], &[])).is_err());
        assert!(loadable_kernel(&kernel(&[100, 20, 4], &symbols[1..])).is_err());
    }
}
