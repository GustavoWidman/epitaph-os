//! `TCPMSS`: the largest segment that a SYN asks for, made no larger than what
//! a rule says or than what fits the path.

use net::{
    bytes::{Bytes, Packet},
    wire::{ipv4, ipv6, protocol, tcp},
};

use crate::{
    context::{fix, Context},
    data::Verdict,
    expr::route,
};

/// `TCPOPT_NOP`, `TCPOPT_MSS` and `TCPOLEN_MSS`
const PADDING: u8 = 1;
const KIND: u8 = 2;
const LENGTH: usize = 4;
/// The longest header that four bits can tell.
const LONGEST: usize = 60;
/// What a side may be sent that says nothing (RFC 1122, RFC 2460).
const UNSAID_V4: u16 = 536;
const UNSAID_V6: u16 = 1220;

/// The size that stands for the one of the path, `XT_TCPMSS_CLAMP_PMTU`.
pub const OF_PATH: u16 = 0xffff;

/// Limits the segments of who sent the packet to `size`. One whose header is
/// not all there is dropped, as is every one when the path has no room.
pub fn limit(context: &mut Context, size: u16) -> Verdict {
    if !context.has_upper() || context.datagram.protocol != protocol::TCP {
        return Verdict::Continue;
    }
    let mut start = [0; tcp::HEADER];
    if !context.load_upper(0, &mut start) {
        return Verdict::Drop;
    }
    let header = usize::from(start[12] >> 4) * 4;
    let length = context.datagram.upper_len();
    if header < tcp::HEADER || header > length {
        return Verdict::Drop;
    }
    let size = match size {
        OF_PATH => match route::segment_size(context) {
            0 => return Verdict::Drop,
            size => size,
        },
        size => size,
    };
    if let Some(at) = find(context, header) {
        lower(context, at, size);
    } else if header == length && header < LONGEST {
        // What follows the header would make the packet too large.
        add(context, header, size);
    }
    Verdict::Continue
}

/// Where in the packet the option is, of a header of `length` bytes. One that
/// ends the list does not end the search, as in Linux.
fn find(context: &Context, length: usize) -> Option<usize> {
    let mut options = [0; LONGEST - tcp::HEADER];
    let options = &mut options[..length - tcp::HEADER];
    if !context.load_upper(tcp::HEADER, options) {
        return None;
    }
    let mut at = 0;
    while let Some(&[kind, length, ..]) = options.get(at..at + LENGTH) {
        if kind == KIND && usize::from(length) == LENGTH {
            return Some(context.datagram.upper + tcp::HEADER + at);
        }
        at += match kind {
            0..=PADDING => 1,
            _ => usize::from(length).max(1),
        };
    }
    None
}

/// Writes `size` in the option at `at`, unless that asks for less.
fn lower(context: &mut Context, at: usize, size: u16) {
    let checksum = context.upper_checksum();
    let front = context.front_mut(at + LENGTH);
    if u16::from_be_bytes([front[at + 2], front[at + 3]]) <= size {
        return;
    }
    // The words of the checksum start at even bytes.
    let words = at & !1..(at + LENGTH).next_multiple_of(2).min(front.len());
    let mut old = [0; LENGTH + 2];
    let old = &mut old[..words.len()];
    old.copy_from_slice(&front[words.clone()]);
    front[at + 2..at + LENGTH].copy_from_slice(&size.to_be_bytes());
    if let Some((checksum, optional)) = checksum {
        let mut new = [0; LENGTH + 2];
        let new = &mut new[..words.len()];
        new.copy_from_slice(&front[words]);
        fix(front, checksum, old, new, optional);
    }
}

/// Puts the option behind the header's fixed part. `header` is all that the
/// packet carries.
fn add(context: &mut Context, header: usize, size: u16) {
    let v4 = context.is_v4();
    let size = size.min(if v4 { UNSAID_V4 } else { UNSAID_V6 });
    let checksum = context.upper_checksum();
    let datagram = &mut *context.datagram;
    let upper = datagram.upper;
    let mut bytes = datagram.packet.to_wire();
    bytes.truncate(datagram.end);
    let [high, low] = size.to_be_bytes();
    let option = [KIND, LENGTH as u8, high, low];
    let behind = upper + tcp::HEADER;
    bytes.splice(behind..behind, option);

    let longer = |length: usize| ((length + LENGTH) as u16).to_be_bytes();
    let offset = upper + 12;
    let before = [bytes[offset], bytes[offset + 1]];
    bytes[offset] += (LENGTH as u8 / 4) << 4;
    let after = [bytes[offset], bytes[offset + 1]];
    if let Some((checksum, optional)) = checksum {
        let length = (header as u16).to_be_bytes();
        let old = [length, before].concat();
        let new = [&longer(header)[..], &after, &option].concat();
        fix(&mut bytes, checksum, &old, &new, optional);
    }
    if v4 {
        const TOTAL: usize = 2;
        const CHECKSUM: usize = 10;
        let old = [bytes[TOTAL], bytes[TOTAL + 1]];
        let new = longer(datagram.end);
        bytes[TOTAL..TOTAL + 2].copy_from_slice(&new);
        fix(&mut bytes[..ipv4::HEADER], CHECKSUM, &old, &new, false);
    } else {
        const PAYLOAD: usize = 4;
        let new = longer(datagram.end - ipv6::HEADER);
        bytes[PAYLOAD..PAYLOAD + 2].copy_from_slice(&new);
    }
    let mut packet = Packet::from_wire(Bytes::from_vec(bytes));
    packet.checksum = datagram.packet.checksum;
    packet.transmit = datagram.packet.transmit;
    packet.tx_queue = datagram.packet.tx_queue;
    datagram.packet = packet;
    datagram.end += LENGTH;
}
