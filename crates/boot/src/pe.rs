//! The sections of an EFI program, which is a PE file. Epitaph's loader may
//! have the kernel in one of its own, as a unified kernel image has Linux.

use core::ops::Range;

/// The section with the kernel's file.
pub const KERNEL: &str = ".kernel";

/// Where the header says at which offset the one of the PE format is.
const HEADER_AT: usize = 0x3c;
const MAGIC: &[u8] = b"PE\0\0";
/// The magic and the file header. The optional header is behind it, and behind
/// that the table of the sections.
const FILE_HEADER_SIZE: usize = 24;
const SECTION_HEADER_SIZE: usize = 40;
const NAME_SIZE: usize = 8;

/// Where the bytes of a program are, which the firmware puts at other places
/// than those in the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    File,
    Memory,
}

/// What the section `name` of the EFI program `program` holds, or `None` if
/// there is no such section or no such program.
pub fn section<'a>(program: &'a [u8], name: &str, place: Place) -> Option<&'a [u8]> {
    let header = to_usize(program, HEADER_AT)?;
    let header = program.get(header..)?;
    if !header.starts_with(MAGIC) {
        return None;
    }
    let count = read_u16(header, 6)?;
    let table = FILE_HEADER_SIZE + usize::from(read_u16(header, 20)?);
    let (sections, _) = header.get(table..)?.as_chunks::<SECTION_HEADER_SIZE>();
    let section = sections
        .iter()
        .take(usize::from(count))
        .find(|section| is_named(&section[..], name))?;
    program.get(range(section, place)?)
}

fn is_named(section: &[u8], name: &str) -> bool {
    let padded = &section[..NAME_SIZE];
    let end = padded.iter().position(|&byte| byte == 0);
    &padded[..end.unwrap_or(NAME_SIZE)] == name.as_bytes()
}

/// The file has a section in whole blocks, and may leave out zeros at its end.
fn range(section: &[u8], place: Place) -> Option<Range<usize>> {
    let size = to_usize(section, 8)?;
    let (start, len) = match place {
        Place::File => (to_usize(section, 20)?, size.min(to_usize(section, 16)?)),
        Place::Memory => (to_usize(section, 12)?, size),
    };
    Some(start..start.checked_add(len)?)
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

    /// A program with `sections`, each by its name, its size in memory, its
    /// address, and its bytes in the file, which are behind the headers.
    fn program(sections: &[(&str, u32, u32, &[u8])]) -> Vec<u8> {
        let mut file = vec![0; 0x80];
        file[HEADER_AT] = 0x80;
        file.extend(MAGIC);
        file.extend([0x64, 0x86]);
        file.extend((sections.len() as u16).to_le_bytes());
        file.extend([0; 12]);
        file.extend(16_u16.to_le_bytes());
        file.extend([0; 2 + 16]);
        let mut at = file.len() + sections.len() * SECTION_HEADER_SIZE;
        for (name, size, address, bytes) in sections {
            let mut padded = [0; NAME_SIZE];
            padded[..name.len()].copy_from_slice(name.as_bytes());
            file.extend(padded);
            for field in [*size, *address, bytes.len() as u32, at as u32] {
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
    fn a_section_is_found_by_its_whole_name() {
        let file = program(&[
            (".text", 4, 0x1000, b"code"),
            (".kernels", 2, 0x2000, b"no"),
            (KERNEL, 3, 0x3000, b"yes\0\0"),
        ]);
        assert_eq!(section(&file, KERNEL, Place::File), Some(&b"yes"[..]));
        assert_eq!(section(&file, ".kernels", Place::File), Some(&b"no"[..]));
        assert_eq!(section(&file, ".linux", Place::File), None);
    }

    #[test]
    fn in_memory_a_section_is_at_its_address() {
        let mut file = program(&[(KERNEL, 5, 0x200, b"yes")]);
        file.resize(0x205, 0);
        file[0x200..0x203].copy_from_slice(b"mem");
        let found = section(&file, KERNEL, Place::Memory);
        assert_eq!(found, Some(&b"mem\0\0"[..]));
        // The file does not have the zeros.
        assert_eq!(section(&file, KERNEL, Place::File), Some(&b"yes"[..]));
    }

    #[test]
    fn what_is_cut_short_has_no_section() {
        let file = program(&[(KERNEL, 3, 0x1000, b"yes")]);
        for len in 0..file.len() {
            assert_eq!(section(&file[..len], KERNEL, Place::File), None, "{len}");
        }
        assert_eq!(section(&file, KERNEL, Place::Memory), None);
        assert_eq!(section(b"\x7fELF", KERNEL, Place::File), None);
    }
}
