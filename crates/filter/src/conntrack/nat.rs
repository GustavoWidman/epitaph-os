//! Address translation: what another source or destination a connection
//! gets, chosen once for its first packet, and the rewriting of every packet
//! of it.
//!
//! The choice is kept in the reply tuple alone. A packet of one direction
//! has to look, once it is through, like an answer to the tuple of the
//! other.

use alloc::vec::Vec;

use net::wire::{icmp, protocol};

use super::{
    status,
    tuple::{self, Address, Tuple},
    Conn, Quote, Space,
};
use crate::{
    context::{fix, Context, Hook, Host, State},
    data::Verdict,
};

/// Which end of a packet is translated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    Source,
    Destination,
}

impl End {
    /// The one that a hook translates.
    pub fn of(hook: Hook) -> End {
        match hook {
            Hook::Postrouting | Hook::Input => End::Source,
            _ => End::Destination,
        }
    }

    fn other(self) -> End {
        match self {
            End::Source => End::Destination,
            End::Destination => End::Source,
        }
    }

    fn done(self) -> u32 {
        match self {
            End::Source => status::SOURCE_DONE,
            End::Destination => status::DESTINATION_DONE,
        }
    }

    fn bit(self) -> u32 {
        match self {
            End::Source => status::SOURCE_NAT,
            End::Destination => status::DESTINATION_NAT,
        }
    }
}

/// `NF_NAT_RANGE_*`
pub mod flag {
    pub const ADDRESSES: u32 = 1;
    pub const PORTS: u32 = 2;
    pub const RANDOM: u32 = 4;
    /// One client gets one address for everything.
    pub const PERSISTENT: u32 = 8;
    pub const RANDOM_FULLY: u32 = 16;
    /// Ports move by as much as they are past a base.
    pub const OFFSET: u32 = 32;
    /// The network part changes and the host part stays.
    pub const NETMAP: u32 = 64;
    pub const ALL: u32 = 0x7f;
    pub const ANY_RANDOM: u32 = RANDOM | RANDOM_FULLY;
}

/// What an end may become.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Range {
    pub flags: u32,
    pub least: Address,
    pub most: Address,
    pub ports: (u16, u16),
    pub base: u16,
}

impl Range {
    /// One address, with whatever port is free.
    pub fn address(address: Address) -> Range {
        Range {
            flags: flag::ADDRESSES,
            least: address,
            most: address,
            ..Range::default()
        }
    }

    fn has(&self, flags: u32) -> bool {
        self.flags & flags != 0
    }

    fn has_address(&self, address: Address) -> bool {
        !self.has(flag::ADDRESSES) || (self.least..=self.most).contains(&address)
    }

    fn has_port(&self, tuple: &Tuple, end: End) -> bool {
        !self.has(flag::PORTS)
            || tuple.is_icmp()
            || (self.ports.0..=self.ports.1).contains(port(tuple, end))
    }
}

/// The port that stands for an end: the identifier of ICMP for either.
fn port(tuple: &Tuple, end: End) -> &u16 {
    match end {
        End::Destination if !tuple.is_icmp() => &tuple.dport,
        _ => &tuple.sport,
    }
}

fn port_mut(tuple: &mut Tuple, end: End) -> &mut u16 {
    match end {
        End::Destination if !tuple.is_icmp() => &mut tuple.dport,
        _ => &mut tuple.sport,
    }
}

fn address_mut(tuple: &mut Tuple, end: End) -> &mut Address {
    match end {
        End::Source => &mut tuple.src,
        End::Destination => &mut tuple.dst,
    }
}

impl Space {
    /// Whether another connection has packets that the answers to `tuple`
    /// would be taken for.
    fn is_taken(&self, tuple: &Tuple, own: &Conn, now: net::Instant) -> bool {
        let Some(reply) = tuple.invert() else {
            return false;
        };
        let taken = self
            .find_numbered(&reply, own.zone, own.zone.of(true), now)
            .is_some_and(|(conn, _)| conn.original != own.original || conn.zone != own.zone);
        if taken {
            self.statistics
                .own()
                .found
                .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
        taken
    }

    /// Whether a rule has chosen that end of the packet's connection.
    pub fn is_decided(&self, context: &Context, end: End) -> bool {
        let conn = context.meta.track.conn.as_ref();
        conn.is_none_or(|conn| conn.has(end.done()))
    }

    /// Gives an end of the connection of the packet something in `range`;
    /// false when the packet cannot go on.
    pub fn translate(&self, context: &mut Context, range: &Range, end: End) -> bool {
        let Some(conn) = &context.meta.track.conn else {
            return true;
        };
        if conn.has(status::CONFIRMED | end.done()) {
            return true;
        }
        let Some(before) = conn.reply.invert() else {
            return true;
        };
        let Some(after) = self.choose(before, range, end, conn, context.host) else {
            return false;
        };
        let mut bits = end.done();
        if after != before {
            bits |= end.bit();
            if let (Some(conn), Some(reply)) = (&mut context.meta.track.conn, after.invert()) {
                Conn::set_reply(conn, reply);
            }
        }
        if let Some(conn) = &context.meta.track.conn {
            conn.mark_status(bits);
        }
        true
    }

    /// The tuple that `tuple` becomes, whose answers are no other
    /// connection's if there is one.
    pub(super) fn choose(
        &self,
        tuple: Tuple,
        range: &Range,
        end: End,
        conn: &Conn,
        host: &dyn Host,
    ) -> Option<Tuple> {
        let stays = end == End::Source && !range.has(flag::ANY_RANDOM | flag::OFFSET);
        let mut source = tuple;
        if stays && range.has_address(source.src) {
            if range.has_port(&source, end) && !self.is_taken(&source, conn, host.now()) {
                return Some(tuple);
            }
        } else if range.has(flag::ADDRESSES) {
            *address_mut(&mut source, end) = self.choose_address(&tuple, conn.zone.id, range, end);
        }
        let mut tuple = source;
        if !range.has(flag::ANY_RANDOM) {
            if range.has(flag::PORTS) {
                let one = range.ports.0 == range.ports.1;
                if !range.has(flag::OFFSET)
                    && range.has_port(&tuple, end)
                    && (one || !self.is_taken(&tuple, conn, host.now()))
                {
                    return Some(tuple);
                }
            } else if !self.is_taken(&tuple, conn, host.now()) {
                return Some(tuple);
            }
        }
        if !tuple.has_ports() {
            return Some(tuple);
        }
        let (first, last) = if range.has(flag::PORTS) && !tuple.is_icmp() {
            (range.ports.0, range.ports.1.max(range.ports.0))
        } else if tuple.is_icmp() {
            match range.has(flag::PORTS) {
                true => range.ports,
                false => (0, u16::MAX),
            }
        } else if end == End::Destination {
            // A port nobody asked to change stays, whoever else has it.
            return Some(tuple);
        } else {
            match tuple.sport {
                ..512 => (1, 511),
                512..1024 => (600, 1023),
                _ => (1024, u16::MAX),
            }
        };
        self.choose_port(&mut tuple, (first, last.max(first)), range, end, conn, host);
        Some(tuple)
    }

    /// An address of the range, the same for the same ends.
    fn choose_address(&self, tuple: &Tuple, zone: u16, range: &Range, end: End) -> Address {
        let old = match end {
            End::Source => tuple.src,
            End::Destination => tuple.dst,
        };
        if range.has(flag::NETMAP) {
            let host = range.least ^ range.most;
            return range.least & !host | old & host;
        }
        if range.least >= range.most {
            return range.least;
        }
        let mut key = Tuple {
            sport: 0,
            dport: 0,
            ..*tuple
        };
        if range.has(flag::PERSISTENT) {
            key.dst = 0;
        }
        let hash = self.hash(&key, zone);
        let wide = u128::from(hash) << 64 | u128::from(hash.rotate_left(29) ^ 0x9e37);
        match (range.most - range.least).checked_add(1) {
            Some(count) => range.least + wide % count,
            None => wide,
        }
    }

    /// Looks for a port of `ports` that nobody has with the same peer. When
    /// many are taken it gives up, and the table will refuse the packet.
    fn choose_port(
        &self,
        tuple: &mut Tuple,
        ports: (u16, u16),
        range: &Range,
        end: End,
        conn: &Conn,
        host: &dyn Host,
    ) {
        const MOST_TRIES: u32 = 128;
        let count = u32::from(ports.1 - ports.0) + 1;
        let old = *port(tuple, end);
        let mut start = if range.has(flag::OFFSET) {
            u32::from(old.wrapping_sub(range.base))
        } else if range.has(flag::RANDOM_FULLY) || end == End::Source {
            host.random()
        } else {
            u32::from(old)
        };
        let mut tries = MOST_TRIES.min(count);
        loop {
            for step in 0..tries {
                let offset = start.wrapping_add(step) % count;
                *port_mut(tuple, end) = ports.0 + offset as u16;
                if !self.is_taken(tuple, conn, host.now()) {
                    return;
                }
            }
            if tries >= count || tries < 16 {
                return;
            }
            tries /= 2;
            start = host.random();
        }
    }

    /// Takes a packet through address translation in its hook. `rules` runs
    /// the chains for the first packet of a connection.
    pub fn nat(
        &self,
        context: &mut Context,
        rules: impl FnOnce(&mut Context) -> Verdict,
    ) -> Verdict {
        let Some(conn) = &context.meta.track.conn else {
            return Verdict::Accept;
        };
        let end = End::of(context.hook);
        let state = context.meta.track.state;
        if state == State::New && !conn.has(end.done() | status::CONFIRMED) {
            let verdict = rules(context);
            if verdict != Verdict::Accept {
                return verdict;
            }
            self.bind_as_is(context, end);
        } else if state != State::Related {
            let through = conn.masquerade.load(core::sync::atomic::Ordering::Relaxed);
            let moved = context.hook == Hook::Postrouting
                && through != 0
                && !context.meta.track.reply
                && context.oif.is_some_and(|device| device.index() != through);
            if moved {
                // It had the address of an interface that the route no
                // longer leads to.
                let now = context.host.now();
                let conn = conn.clone();
                self.kill(&conn, now);
                return Verdict::Drop;
            }
        }
        match self.rewrite(context, end) {
            true => Verdict::Accept,
            false => Verdict::Drop,
        }
    }

    /// A connection that no rule translates keeps its ends, and only gets
    /// another port when some translated one has it.
    fn bind_as_is(&self, context: &mut Context, end: End) {
        let Some(conn) = &context.meta.track.conn else {
            return;
        };
        if conn.has(end.done()) {
            return;
        }
        let address = match end {
            End::Source => conn.reply.dst,
            End::Destination => conn.reply.src,
        };
        self.translate(context, &Range::address(address), end);
    }

    /// Gives an end of the packet what its connection says.
    fn rewrite(&self, context: &mut Context, end: End) -> bool {
        let track = &context.meta.track;
        let Some(conn) = &track.conn else {
            return true;
        };
        let reply = track.reply;
        let bit = match reply {
            false => end.bit(),
            true => end.other().bit(),
        };
        if !conn.has(bit) {
            return true;
        }
        let other = *conn.tuple(!reply);
        let Some(target) = other.invert() else {
            return true;
        };
        if track.state == State::Related {
            return rewrite_error(context, &other, &target, end);
        }
        let upper = context.has_upper().then_some(context.datagram.upper);
        write_end(context, 0, upper, &target, end)
    }
}

/// Translates an error of ICMP: its own address, and those of the packet it
/// quotes, which went the other way.
fn rewrite_error(context: &mut Context, quoted: &Tuple, target: &Tuple, end: End) -> bool {
    let upper = context.datagram.upper;
    let proto = context.datagram.protocol;
    if !matches!(proto, protocol::ICMP | protocol::ICMPV6) {
        // An answer of TCP to a rejected segment, with ports of its own.
        return write_end(context, 0, Some(upper), target, end);
    }
    let inner = upper + icmp::HEADER;
    let Some(quote) = Quote::read(context, inner) else {
        return false;
    };
    let len = (quote.upper + translated_bytes(quoted)).min(context.datagram.end);
    let missing = context.datagram.packet.checksum == net::bytes::Checksum::Missing;
    let before: Vec<u8> = context.front_mut(len)[inner..len].to_vec();
    if !write_end(context, inner, Some(quote.upper), quoted, end.other()) {
        return false;
    }
    if !missing {
        let front = context.front_mut(len);
        let after = front[inner..len].to_vec();
        fix(front, upper + 2, &before, &after, false);
    }
    // The ports belong to the packet inside: this one has none.
    let target = Tuple {
        protocol: proto,
        ..*target
    };
    write_end(context, 0, Some(upper), &target, end)
}

/// The ports and checksum, as far as the quote reaches.
fn translated_bytes(tuple: &Tuple) -> usize {
    match tuple.protocol {
        protocol::TCP => 18,
        _ => 8,
    }
}

/// Writes one end of `target` to the IP header at `at`, and to the ports at
/// `upper`.
fn write_end(
    context: &mut Context,
    at: usize,
    upper: Option<usize>,
    target: &Tuple,
    end: End,
) -> bool {
    let v6 = context.is_v6();
    let whole = at == 0;
    let packet = &context.datagram.packet;
    // A packet inside another one has all its checksums.
    let missing = whole && packet.checksum == net::bytes::Checksum::Missing;
    let size = context.datagram.end;
    let len = match upper {
        Some(upper) => (upper + translated_bytes(target)).min(size),
        None => at + if v6 { 40 } else { 20 },
    };
    if len > size {
        return false;
    }
    let front = context.front_mut(len);
    let front_len = front.len().min(size);
    let front = &mut front[..front_len];
    let (field, width) = match (v6, end) {
        (false, End::Source) => (at + 12, 4),
        (false, End::Destination) => (at + 16, 4),
        (true, End::Source) => (at + 8, 16),
        (true, End::Destination) => (at + 24, 16),
    };
    let address = match end {
        End::Source => target.src,
        End::Destination => target.dst,
    };
    let address = address.to_be_bytes();
    let new = &address[16 - width..];
    let mut old = [0; 16];
    let old = &mut old[..width];
    old.copy_from_slice(&front[field..field + width]);
    front[field..field + width].copy_from_slice(new);
    if !v6 {
        fix(front, at + 10, old, new, false);
    }
    if let Some(upper) = upper {
        let is_error = target.is_icmp()
            && super::is_error(front.get(upper).copied().unwrap_or(0), v6)
            && front_len > upper;
        let (checksum, pseudo) = match target.protocol {
            protocol::TCP => (Some(16), true),
            protocol::UDP => (Some(6), true),
            tuple::UDP_LITE => (Some(6), true),
            tuple::DCCP => (Some(6), true),
            protocol::ICMPV6 => (Some(2), true),
            protocol::ICMP => (Some(2), false),
            _ => (None, false),
        };
        let optional = target.protocol == protocol::UDP;
        let checksum = checksum
            .map(|offset| upper + offset)
            .filter(|&at| !missing && at + 2 <= front.len());
        if let (Some(at), true) = (checksum, pseudo) {
            fix(front, at, old, new, optional);
        }
        if target.has_ports() && !is_error {
            let at = match (target.is_icmp(), end) {
                (true, _) => upper + 4,
                (false, End::Source) => upper,
                (false, End::Destination) => upper + 2,
            };
            let new = port(target, end).to_be_bytes();
            if let Some(bytes) = front.get_mut(at..at + 2) {
                let old = [bytes[0], bytes[1]];
                bytes.copy_from_slice(&new);
                if let Some(at) = checksum {
                    fix(front, at, &old, &new, optional);
                }
            }
            if target.protocol == tuple::SCTP && whole {
                recompute_sctp(context);
            }
        }
    }
    if whole {
        context.refresh();
    }
    true
}

/// The checksum of SCTP is a CRC of everything, so that it is made anew.
fn recompute_sctp(context: &mut Context) {
    /// CRC-32C, as iSCSI has it.
    fn step(crc: u32, byte: u8) -> u32 {
        (0..8).fold(crc ^ u32::from(byte), |crc, _| {
            crc >> 1 ^ (0x82f6_3b78 & (crc & 1).wrapping_neg())
        })
    }
    const FIELD: core::ops::Range<usize> = 8..12;
    let (upper, end) = (context.datagram.upper, context.datagram.end);
    if end < upper + 12 {
        return;
    }
    let mut crc = u32::MAX;
    let mut at = 0;
    for piece in context.datagram.view(upper..end).pieces() {
        for &byte in *piece {
            crc = step(crc, if FIELD.contains(&at) { 0 } else { byte });
            at += 1;
        }
    }
    let front = context.front_mut(upper + 12);
    front[upper + 8..upper + 12].copy_from_slice(&(!crc).to_le_bytes());
}
