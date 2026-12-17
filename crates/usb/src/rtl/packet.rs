//! A bulk transfer holds a sequence of complete Ethernet frames.
//! Transmit headers are four-byte aligned, receive headers eight-byte aligned.
use alloc::vec::Vec;
use core::ops::Range;

pub const RECEIVE: usize = 16 * 1024;
const RX_HEADER: usize = 24;
const TX_HEADER: usize = 8;

#[derive(Clone, Copy, Debug)]
pub struct Offload {
    pub ipv4: bool,
    pub tcp: bool,
    /// Offset from the destination MAC to the transport header.
    pub offset: usize,
    pub mss: u16,
}

/// Reserve a frame and write its descriptor. Allow one super-segment to
/// occupy a transfer on its own. Never leave a partial record on failure.
pub fn reserve(block: &mut Vec<u8>, len: usize, offload: Option<Offload>) -> Option<&mut [u8]> {
    let start = block.len().next_multiple_of(4);
    if !(14..=65535 + 18).contains(&len)
        || (len > 1518 && offload.is_none_or(|o| o.mss == 0))
        || (start != 0 && start + TX_HEADER + len > RECEIVE)
    {
        return None;
    }
    let mut first = (3 << 30) | len as u32;
    let mut second = 0u32;
    if let Some(o) = offload {
        let header = if o.tcp { 20 } else { 8 };
        if !(14..=0x7ff).contains(&o.offset) || o.offset + header > len {
            return None;
        }
        if o.mss != 0 {
            if !o.tcp || o.offset > 127 || o.mss > 0x7ff {
                return None;
            }
            first |= (o.offset as u32) << 18 | if o.ipv4 { 1 << 28 } else { 1 << 27 };
            second = u32::from(o.mss) << 17;
        } else {
            second = (o.offset as u32) << 17;
            second |= if o.tcp { 1 << 30 } else { 1 << 31 };
            second |= if o.ipv4 { 1 << 29 } else { 1 << 28 };
        }
    }
    block.resize(start, 0);
    block.extend_from_slice(&first.to_le_bytes());
    block.extend_from_slice(&second.to_le_bytes());
    block.resize(start + TX_HEADER + len, 0);
    Some(&mut block[start + TX_HEADER..])
}

fn word(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

pub fn frames(b: &[u8]) -> Option<Vec<Range<usize>>> {
    if b.is_empty() || b.len() > RECEIVE {
        return None;
    }
    let mut frames = Vec::new();
    let mut pos = 0;
    while pos < b.len() {
        let len = (word(b, pos)? & 0x7fff) as usize;
        let start = pos + RX_HEADER;
        let end = start + len;
        if !(18..=1522).contains(&len) || end > b.len() {
            return None;
        }
        frames.push(start..end - 4); // discard the Ethernet FCS
        pos = end.next_multiple_of(8);
    }
    Some(frames)
}

/// Only trust an unambiguous protocol pair with no checksum error.
pub fn verified(b: &[u8], start: usize) -> bool {
    let Some(desc) = start.checked_sub(RX_HEADER).and_then(|at| b.get(at..start)) else {
        return false;
    };
    let protocol = word(desc, 4).unwrap();
    let failures = word(desc, 8).unwrap();
    ((protocol >> 19) & 3).is_power_of_two()
        && ((protocol >> 22) & 3).is_power_of_two()
        && failures & (7 << 21) == 0
}
