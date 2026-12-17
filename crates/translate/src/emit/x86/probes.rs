//! Branch relocation and transparent execution counters for x86 text.

pub(crate) use super::asm::{probe, relocate, widen};

/// Only the emitter's direct branches use PC-relative addressing.
pub(crate) fn flow(bytes: &[u8]) -> Option<Option<isize>> {
    let disp = match bytes {
        [0x70..=0x7f | 0xeb, d] => *d as i8 as isize,
        [0x0f, 0x80..=0x8f, d @ ..] | [0xe8 | 0xe9, d @ ..] => {
            i32::from_le_bytes(d.try_into().unwrap()) as isize
        }
        [0xc2 | 0xc3, ..] | [0xff, 0x54 | 0x64, ..] => return Some(None),
        _ => return None,
    };
    Some(Some(bytes.len() as isize + disp))
}
