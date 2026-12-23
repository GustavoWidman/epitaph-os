//! Merging the segments of a TCP stream that a card received one after the
//! other into one super-segment, so that everything above the card looks at
//! one packet and not at dozens.
//!
//! A [`Merger`] lives for the frames that one poll of a card found, and what it
//! holds leaves at the end of that, so no frame waits for one that is yet to
//! come. What it gives out is what [`segment`](crate::gso::segment) cuts into the frames that
//! came, byte for byte. So a segment joins a run only if its headers follow from
//! those of the run:
//!
//! - It is whole, with no options or extension headers of IP, and all that names
//!   its flow and says how to forward it is the same: the Ethernet header, the
//!   addresses and ports, TTL, type of service with its congestion bits, flow
//!   label, and whether it may be cut.
//! - Its data follows that of the run, and all segments but the last have as much
//!   of it. FIN and PSH are on the last one only, which ends the run.
//! - All else in the TCP header is the same: the acknowledgment, the window and
//!   each option, timestamps among them. A segment with SYN, RST, URG or CWR
//!   joins none.
//! - Its IPv4 id is one more than that of the segment before it, or the same if
//!   the packet may not be cut.
//! - Its checksums are right. Nobody can check those of TCP once the segments are
//!   one, so what no card has checked is checked here. A segment with a wrong one
//!   joins no run and starts none: it goes on by itself, and who it is for finds
//!   and counts the error.
//!
//! The segments of a flow keep their order. One that cannot join sends the run on
//! before it, and so does one of which it is not known what flow it is of.

use alloc::vec::Vec;
use core::ops::Range;

use crate::{
    bytes::{Checksum, Packet, View},
    checksum::{self, Sum},
    wire::{
        be16, be32,
        ethernet::{ethertype, Header},
        ipv4, ipv6, protocol, tcp,
    },
};

/// The most flows that runs are held of. The oldest run leaves for one more.
const FLOWS: usize = 8;
/// The longest IP packet.
const LONGEST: usize = ipv4::MAX_DATAGRAM;
/// The flags that the last segment of a run may have.
const LAST: u8 = tcp::Flags::FIN.0 | tcp::Flags::PSH.0;

/// The runs of the frames that came so far.
#[derive(Default)]
pub struct Merger {
    /// The oldest first.
    runs: Vec<Run>,
}

/// Segments that are one packet already, but for its headers, which are those
/// of the first one.
struct Run {
    header: Header,
    packet: Packet,
    shape: Shape,
    count: u16,
    /// The data of each segment.
    size: usize,
    /// The sequence number that comes next.
    next: u32,
    /// All have the same IPv4 id.
    same_id: bool,
}

/// Where the headers of a TCP segment are, and what they say.
#[derive(Clone, Copy)]
struct Shape {
    v4: bool,
    /// Where the TCP header starts and where it ends.
    upper: usize,
    end: usize,
    id: u16,
    may_be_cut: bool,
    seq: u32,
    flags: u8,
    /// Others may join it: it is one plain segment with data.
    joins: bool,
}

/// What a packet is to a merger.
enum Kind {
    /// It is of no TCP connection.
    Other,
    /// It may be of any.
    Unknown,
    Tcp(Shape),
}

/// Congestion was met by what went the other way.
const ECE: u8 = 0x40;

impl Shape {
    /// Looks at the headers of `packet`, and at the checksum of that of IPv4.
    fn of(header: &Header, packet: &Packet) -> Kind {
        let front = packet.front();
        let length = packet.len();
        let (v4, upper, protocol, whole) = match header.ethertype {
            ethertype::IPV4 => {
                let Ok(ip) = ipv4::Header::parse(front, length) else {
                    return Kind::Unknown;
                };
                let whole = ip.total_len == length && !ip.is_fragment();
                if ip.protocol == protocol::TCP && (ip.is_fragment() || front[0] != 0x45) {
                    return Kind::Unknown;
                }
                (true, ipv4::HEADER, ip.protocol, whole)
            }
            ethertype::IPV6 if front.len() >= ipv6::HEADER && front[0] >> 4 == 6 => {
                let data = usize::from(be16(front, 4));
                (false, ipv6::HEADER, front[6], ipv6::HEADER + data == length)
            }
            ethertype::IPV6 => return Kind::Unknown,
            _ => return Kind::Other,
        };
        match protocol {
            protocol::TCP if front.len() >= upper + tcp::HEADER => {}
            protocol::UDP | protocol::ICMP | protocol::ICMPV6 => return Kind::Other,
            // It is cut short, or has extension headers.
            _ => return Kind::Unknown,
        }
        let end = upper + usize::from(front[upper + 12] >> 4) * 4;
        let flags = front[upper + 13];
        let plain = flags & !(LAST | ECE) == tcp::Flags::ACK.0
            && end >= upper + tcp::HEADER
            && end <= front.len();
        Kind::Tcp(Shape {
            v4,
            upper,
            end,
            id: if v4 { be16(front, 4) } else { 0 },
            may_be_cut: v4 && front[6] & 0x40 == 0,
            seq: be32(front, upper + 4),
            flags,
            joins: whole && plain && length > end && packet.gso.is_none() && packet.inner() == 0,
        })
    }

    /// The addresses in the front of a packet.
    fn addresses(&self) -> Range<usize> {
        if self.v4 {
            12..20
        } else {
            8..40
        }
    }

    /// Sees to it that the checksum of `packet` was checked. False if it is
    /// wrong.
    fn check(&self, packet: &mut Packet) -> bool {
        if packet.checksum != Checksum::Unchecked {
            return true;
        }
        let length = packet.len() - self.upper;
        let mut sum = Sum::new();
        // The pseudo-header.
        sum.add(&packet.front()[self.addresses()]);
        sum.add_u16(protocol::TCP.into());
        sum.add_u16(length as u16);
        sum.add_view(&View::new(&[], packet).slice(self.upper..packet.len()));
        let is_right = sum.finish() == 0;
        if is_right {
            packet.checksum = Checksum::Valid;
        }
        is_right
    }
}

impl Run {
    /// Whether `packet` is of the same flow.
    fn has(&self, packet: &Packet, shape: &Shape) -> bool {
        let (own, other) = (self.packet.front(), packet.front());
        let ports = shape.upper..shape.upper + 4;
        shape.v4 == self.shape.v4
            && own[ports.clone()] == other[ports]
            && own[shape.addresses()] == other[shape.addresses()]
    }

    /// Whether `packet`, which is of the same flow, follows the run.
    fn is_followed_by(&self, header: &Header, packet: &Packet, shape: &Shape) -> bool {
        let (own, other) = (self.packet.front(), packet.front());
        let Shape { v4, upper, end, .. } = self.shape;
        let same = |range: Range<usize>| own[range.clone()] == other[range];
        let alike = match v4 {
            // The type of service; how it may be cut, TTL and protocol.
            true => same(0..2) && same(6..10),
            // The traffic class and the flow label; the hop limit.
            false => same(0..4) && same(6..8),
        };
        let follows = match (v4, self.count) {
            (false, _) => true,
            (true, 1) => {
                shape.id == self.shape.id.wrapping_add(1)
                    || shape.id == self.shape.id && !self.shape.may_be_cut
            }
            (true, _) if self.same_id => shape.id == self.shape.id,
            (true, count) => shape.id == self.shape.id.wrapping_add(count),
        };
        if !shape.joins || shape.end != end {
            return false;
        }
        let data = packet.len() - end;
        *header == self.header
            && alike
            && follows
            && shape.seq == self.next
            && (shape.flags ^ self.shape.flags) & !LAST == 0
            // The acknowledgment, the length of the header, the window; the
            // urgent pointer and the options.
            && same(upper + 8..upper + 13)
            && same(upper + 14..upper + 16)
            && same(upper + 18..end)
            && data <= self.size
            && self.packet.len() + data <= LONGEST
    }

    /// Takes in the data of `packet`, which follows. False if there is no memory
    /// for that, when nothing has changed.
    fn join(&mut self, packet: &Packet, shape: &Shape) -> bool {
        let data = packet.tail(shape.end);
        if !self.packet.payload.extend(&data) {
            return false;
        }
        self.same_id = self.shape.v4 && shape.id == self.shape.id;
        self.count += 1;
        self.next = self.next.wrapping_add(data.len() as u32);
        self.shape.flags |= shape.flags & LAST;
        true
    }

    /// The frame that the run is.
    fn done(self) -> (Header, Packet) {
        let Run {
            header,
            mut packet,
            shape,
            ..
        } = self;
        if self.count > 1 {
            let length = packet.len();
            let front = packet.front_mut(shape.end);
            if shape.v4 {
                front[2..4].copy_from_slice(&(length as u16).to_be_bytes());
                front[10..12].fill(0);
                let sum = checksum::of(&front[..ipv4::HEADER]);
                front[10..12].copy_from_slice(&sum.to_be_bytes());
            } else {
                let length = (length - ipv6::HEADER) as u16;
                front[4..6].copy_from_slice(&length.to_be_bytes());
            }
            front[shape.upper + 13] = shape.flags;
            packet.checksum = Checksum::Missing;
            packet.gso = Some(self.size as u16);
            packet.same_id = self.same_id;
        }
        (header, packet)
    }
}

impl Merger {
    /// Takes a frame that came, without its tag in the packet, and gives `out`
    /// what is to go on at once, in order.
    pub fn take(
        &mut self,
        header: Header,
        mut packet: Packet,
        out: &mut impl FnMut(Header, Packet),
    ) {
        let mut shape = match Shape::of(&header, &packet) {
            Kind::Other => return out(header, packet),
            Kind::Unknown => {
                self.finish(out);
                return out(header, packet);
            }
            Kind::Tcp(shape) => shape,
        };
        shape.joins = shape.joins && shape.check(&mut packet);
        if let Some(index) = self.runs.iter().position(|run| run.has(&packet, &shape)) {
            let run = &mut self.runs[index];
            let joined = run.is_followed_by(&header, &packet, &shape) && run.join(&packet, &shape);
            let goes_on = joined && shape.flags & LAST == 0 && packet.len() - shape.end == run.size;
            if !goes_on {
                self.leave(index, out);
            }
            if joined {
                return;
            }
        }
        if !shape.joins || shape.flags & LAST != 0 || self.runs.try_reserve(1).is_err() {
            return out(header, packet);
        }
        if self.runs.len() == FLOWS {
            self.leave(0, out);
        }
        let size = packet.len() - shape.end;
        self.runs.push(Run {
            header,
            packet,
            shape,
            count: 1,
            size,
            next: shape.seq.wrapping_add(size as u32),
            same_id: false,
        });
    }

    fn leave(&mut self, index: usize, out: &mut impl FnMut(Header, Packet)) {
        let (header, packet) = self.runs.remove(index).done();
        out(header, packet);
    }

    /// Gives `out` everything that is held.
    pub fn finish(&mut self, out: &mut impl FnMut(Header, Packet)) {
        for run in self.runs.drain(..) {
            let (header, packet) = run.done();
            out(header, packet);
        }
    }
}
