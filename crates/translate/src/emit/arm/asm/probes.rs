//! Relocation and counter instructions for instrumented A64 text.

use super::{Arm, Machine, Place};
use alloc::{collections::BTreeSet, vec::Vec};

fn field(word: u32) -> Option<(u32, u32)> {
    match word >> 24 {
        0x14..=0x17 | 0x94..=0x97 => Some((0, 26)), // B, BL
        0x54 | 0x34 | 0x35 | 0xb4 | 0xb5 => Some((5, 19)), // B.cond, CBZ, CBNZ
        0x36 | 0x37 | 0xb6 | 0xb7 => Some((5, 14)), // TBZ, TBNZ
        _ => None,
    }
}

fn word(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes[..4].try_into().unwrap())
}

/// None for straight-line code, Some(None) for a register branch.
pub(crate) fn flow(bytes: &[u8]) -> Option<Option<isize>> {
    let op = word(bytes);
    if op >> 24 == 0xd6 {
        return Some(None);
    }
    let (shift, width) = field(op)?;
    let signed = ((op << (32 - width - shift)) as i32) >> (32 - width);
    Some(Some(signed as isize * 4))
}

pub(crate) fn relocate(code: &mut [u8], at: usize, target: usize) {
    let op = word(&code[at..]);
    let (shift, width) = field(op).unwrap();
    let delta = (target as i64 - at as i64) / 4;
    let limit = 1 << (width - 1);
    assert!((-limit..limit).contains(&delta));
    let mask = ((1 << width) - 1) << shift;
    let updated = (op & !mask) | (((delta as u32) << shift) & mask);
    code[at..at + 4].copy_from_slice(&updated.to_le_bytes());
}

/// Move the probes on conditional paths to just after STLXR or STLXP.
/// A store there always executes before the retry test.
pub(crate) fn defer_exclusive_probes(code: &[u8], cuts: &mut BTreeSet<usize>) -> Vec<usize> {
    let mut deferred = Vec::new();
    for at in (0..code.len()).step_by(4) {
        if matches!(word(&code[at..]) & 0x3fe08000, 0x08008000 | 0x08208000) && cuts.remove(&at) {
            cuts.insert(at + 4);
            deferred.push(at);
        }
    }
    deferred
}

pub(crate) fn probe(code: &mut Vec<u8>, address: usize) {
    let mut a = Arm::default();
    a.push_pair(1, 2);
    a.read(false, Place::Immediate(address as u64));
    a.push_pair(3, 31);
    a.word(0xc85f7c22); // LDXR X2,[X1]
    a.add_immediate(2, 2, 1); // ADD X2,X2,#1
    a.word(0xc8037c22); // STXR W3,X2,[X1]
    a.word(0x35ffffa3); // CBNZ W3,.-12
    a.pop_pair(3, 31);
    a.pop_pair(1, 2);
    code.extend(a.code);
}
