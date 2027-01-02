//! Epitaph's kernel in an EFI program, which is a PE file. The loader has it in
//! a section of its own, as a unified kernel image has Linux.

/// The section with the kernel's ELF file.
const KERNEL: &[u8] = b".kernel\0";

/// Where the header says at which offset the one of the PE format is.
const HEADER_AT: usize = 0x3c;
const MAGIC: &[u8] = b"PE\0\0";
/// The magic and the file header. The optional header is behind it, and behind
/// that the table of the sections.
const FILE_HEADER_SIZE: usize = 24;
const SECTION_HEADER_SIZE: usize = 40;

/// The kernel's ELF file in the file of the EFI program `program`, or `None` if
/// that has none or is no such program.
pub fn kernel(program: &[u8]) -> Option<&[u8]> {
    let header = program.get(to_usize(program, HEADER_AT)?..)?;
    if !header.starts_with(MAGIC) {
        return None;
    }
    let count = read_u16(header, 6)?;
    let table = FILE_HEADER_SIZE + usize::from(read_u16(header, 20)?);
    let (sections, _) = header.get(table..)?.as_chunks::<SECTION_HEADER_SIZE>();
    let section = sections
        .iter()
        .take(usize::from(count))
        .find(|section| section.starts_with(KERNEL))?;
    // The file has a section in whole blocks.
    let len = to_usize(section, 8)?.min(to_usize(section, 16)?);
    let start = to_usize(section, 20)?;
    program.get(start..start.checked_add(len)?)
}

fn read_u16(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..)?.first_chunk()?;
    Some(u16::from_le_bytes(*bytes))
}

fn to_usize(data: &[u8], offset: usize) -> Option<usize> {
    let bytes = data.get(offset..)?.first_chunk()?;
    usize::try_from(u32::from_le_bytes(*bytes)).ok()
}

#[cfg(test)]
mod tests {
    use std::{vec, vec::Vec};

    use super::*;

    /// A program with `sections`, each by its name, its size in memory and its
    /// bytes in the file, which are behind the headers.
    fn program(sections: &[(&[u8; 8], u32, &[u8])]) -> Vec<u8> {
        let mut file = vec![0; 0x80];
        file[HEADER_AT] = 0x80;
        file.extend(MAGIC);
        file.extend([0x64, 0x86]);
        file.extend((sections.len() as u16).to_le_bytes());
        file.extend([0; 12]);
        file.extend(16_u16.to_le_bytes());
        file.extend([0; 2 + 16]);
        let mut at = file.len() + sections.len() * SECTION_HEADER_SIZE;
        for (name, size, bytes) in sections {
            file.extend(*name);
            for field in [*size, 0x1000, bytes.len() as u32, at as u32] {
                file.extend(field.to_le_bytes());
            }
            file.extend([0; 16]);
            at += bytes.len();
        }
        for (.., bytes) in sections {
            file.extend(*bytes);
        }
        file
    }

    #[test]
    fn the_kernel_is_found_by_the_whole_name_of_its_section() {
        let code = (b".text\0\0\0", 4, &b"code"[..]);
        let other = (b".kernels", 2, &b"no"[..]);
        let file = program(&[code, other, (b".kernel\0", 3, b"yes\0\0")]);
        assert_eq!(kernel(&file), Some(&b"yes"[..]));
        assert_eq!(kernel(&program(&[code, other])), None);
    }

    #[test]
    fn what_is_cut_short_has_no_kernel() {
        let file = program(&[(b".kernel\0", 3, b"yes")]);
        for len in 0..file.len() {
            assert_eq!(kernel(&file[..len]), None, "{len}");
        }
        assert_eq!(kernel(b"\x7fELF"), None);
    }
}
