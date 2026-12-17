//! Remote NDIS over CDC encapsulated commands and bulk packet messages.
//! Information offsets are relative to the ninth byte of the message.
use alloc::vec::Vec;
use core::ops::Range;

pub const INITIALIZE: u32 = 2;
pub const QUERY: u32 = 4;
pub const SET: u32 = 5;
pub const KEEPALIVE: u32 = 8;
pub const ADDRESS: u32 = 0x01010102;
pub const FILTER: u32 = 0x1010e;
pub const MEDIA: u32 = 0x10114;
pub const SPEED: u32 = 0x10107;
pub const HEADER: usize = 44;
pub const RECEIVE: usize = 16384;

fn read(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}
fn message(b: &[u8], kind: u32) -> Option<&[u8]> {
    let len = read(b, 4)? as usize;
    if read(b, 0)? != kind || len < 8 {
        return None;
    }
    b.get(..len)
}
fn data(b: &[u8], offset: usize, length: usize, min: usize) -> Option<Range<usize>> {
    let at = (read(b, offset)? as usize).checked_add(8)?;
    let end = at.checked_add(read(b, length)? as usize)?;
    (at >= min && end <= b.len()).then_some(at..end)
}
fn optional(m: &[u8], offset: usize, length: usize, min: usize) -> Option<Range<usize>> {
    if read(m, length)? == 0 && read(m, offset)? == 0 {
        return Some(0..0);
    }
    data(m, offset, length, min)
}
pub fn command(kind: u32, id: u32, oid: u32, value: u32) -> Vec<u8> {
    let mut words = alloc::vec![kind, 0, id];
    match kind {
        INITIALIZE => words.extend([1, 0, RECEIVE as u32]),
        QUERY => words.extend([oid, 0, 0, 0]),
        SET => words.extend([oid, 4, 20, 0, value]),
        _ => {}
    }
    words[1] = (words.len() * 4) as u32;
    words.into_iter().flat_map(u32::to_le_bytes).collect()
}
pub fn response(b: &[u8], kind: u32, id: u32) -> Option<&[u8]> {
    let m = message(b, kind | 0x80000000)?;
    if read(m, 8)? != id || read(m, 12)? != 0 {
        return None;
    }
    match kind {
        INITIALIZE if m.len() >= 52 && read(m, 28)? == 0 && read(m, 36)? >= 1558 => {
            optional(m, 44, 48, 52)?;
            Some(m)
        }
        QUERY => m.get(data(m, 20, 16, 24)?),
        SET | KEEPALIVE => Some(m),
        _ => None,
    }
}
pub fn indication(b: &[u8]) -> Option<bool> {
    let m = message(b, 7)?;
    optional(m, 16, 12, 20)?;
    match read(m, 8)? {
        0x4001000b => Some(true),
        0x4001000c => Some(false),
        _ => None,
    }
}
pub fn header(len: usize) -> Option<[u8; HEADER]> {
    let mut h = [0; HEADER];
    let len = u32::try_from(len).ok()?;
    h[0] = 1;
    h[4..8].copy_from_slice(&len.checked_add(HEADER as u32)?.to_le_bytes());
    h[8] = 36;
    h[12..16].copy_from_slice(&len.to_le_bytes());
    Some(h)
}
pub fn frames(b: &[u8]) -> Option<Vec<Range<usize>>> {
    let mut pos = 0;
    let mut out = Vec::new();
    while pos < b.len() {
        let rest = &b[pos..];
        if rest.len() < HEADER && rest.iter().all(|&v| v == 0) {
            break;
        }
        let m = message(rest, 1)?;
        let range = data(m, 8, 12, HEADER)?;
        if !(14..=1518).contains(&range.len()) || out.len() >= 64 {
            return None;
        }
        let oob = optional(m, 16, 20, HEADER)?;
        let info = optional(m, 28, 32, HEADER)?;
        let overlap = |a: &Range<usize>, b: &Range<usize>| a.start < b.end && b.start < a.end;
        if overlap(&range, &oob) || overlap(&range, &info) || overlap(&oob, &info) {
            return None;
        }
        out.push(pos + range.start..pos + range.end);
        pos += m.len();
    }
    (!out.is_empty()).then_some(out)
}
