//! Branch relocation and transparent execution counters for x86 text.

use alloc::vec::Vec;

/// Only the emitter's direct branches use PC-relative addressing.
pub(crate) fn flow(bytes: &[u8]) -> Option<Option<isize>> {
    let disp = match bytes {
        [0x70..=0x7f | 0xeb, d] => *d as i8 as isize,
        [0x0f, 0x80..=0x8f, d @ ..] | [0xe8 | 0xe9, d @ ..] => {
            i32::from_le_bytes(d.try_into().unwrap()) as isize
        }
        [0xc2 | 0xc3, ..] | [0xff, 0x64, ..] => return Some(None),
        _ => return None,
    };
    Some(Some(bytes.len() as isize + disp))
}

pub(crate) fn widen(code: &mut Vec<u8>, bytes: &[u8]) {
    match bytes {
        [cc @ 0x70..=0x7f, _] => code.extend([0x0f, cc + 16, 0, 0, 0, 0]),
        [0xeb, _] => code.extend([0xe9, 0, 0, 0, 0]),
        _ => code.extend_from_slice(bytes),
    }
}

pub(crate) fn relocate(code: &mut [u8], at: usize, target: usize) {
    let end = at + if code[at] == 0x0f { 6 } else { 5 };
    let disp = i32::try_from(target as i64 - end as i64).unwrap();
    code[end - 4..end].copy_from_slice(&disp.to_le_bytes());
}

pub(crate) fn probe(code: &mut Vec<u8>, address: usize) {
    code.extend([0x9c, 0x50, 0x48, 0xb8]); // PUSHFQ; PUSH RAX; MOVABS RAX,imm64
    code.extend(address.to_le_bytes());
    code.extend([0x48, 0xff, 0x00, 0x58, 0x9d]); // INC [RAX]; POP RAX; POPFQ
}
