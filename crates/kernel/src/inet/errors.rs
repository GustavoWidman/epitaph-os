//! The error queue that UDP, raw and ping sockets have, `MSG_ERRQUEUE`: what
//! routers and hosts said of the datagrams that a socket sent, which of them
//! were too long to leave, and when the others left.

pub mod record;

use alloc::{collections::VecDeque, vec, vec::Vec};
use core::net::{IpAddr, SocketAddr};

use abi::{
    socket::{AF_INET, AF_INET6},
    Errno,
};
use net::wire::icmp::{self, Header};
use vfs::PollEvents;

use super::{udp::OVERHEAD, Arrival, Common, Discover, Family, Tells, TooLong};
use crate::netdev::socket::Control;

/// The messages of the error queue: `IP_RECVERR` and `IPV6_RECVERR` at the
/// level of their protocols.
const RECVERR: (u32, u32) = (0, 11);
const RECVERR6: (u32, u32) = (41, 25);

/// Where an entry of the error queue came from, `SO_EE_ORIGIN_*`.
const ORIGIN_LOCAL: u8 = 1;
const ORIGIN_ICMP: u8 = 2;
const ORIGIN_ICMP6: u8 = 3;
const ORIGIN_TIMESTAMPING: u8 = 4;

/// What the error queue has of a datagram that was sent: an error it met, or
/// when it left.
pub struct Sent {
    /// The bytes of it that are known.
    pub data: Vec<u8>,
    pub control: Vec<Control>,
    /// Where it went, unless this tells of a time.
    pub destination: Option<SocketAddr>,
    /// How the ICMP message came that says so, if one does.
    pub arrival: Option<Arrival>,
    error: Option<Errno>,
}

impl Sent {
    fn cost(&self) -> usize {
        self.data.len() + OVERHEAD
    }
}

/// An ICMP message about a datagram that a socket of this machine sent.
pub struct Report<'a> {
    pub header: Header,
    /// Who sent it.
    pub from: IpAddr,
    pub arrival: Arrival,
    /// The datagram as far as it is quoted, from its IP header on.
    pub quote: &'a [u8],
}

/// What an ICMP message says of a datagram: the errno, and whether that stays
/// so. One that was too big for its path is up to the socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub error: Errno,
    pub hard: bool,
    pub too_big: bool,
}

impl Verdict {
    /// What Linux makes of the types and codes. None for a message that says
    /// nothing of the datagram's end.
    pub fn of(header: &Header, v6: bool) -> Option<Verdict> {
        let verdict = |error, hard| Verdict {
            error,
            hard,
            too_big: error == Errno::EMSGSIZE,
        };
        let (error, hard) = if v6 {
            use icmp::v6::*;
            match (header.kind, header.code) {
                (DEST_UNREACHABLE, NO_ROUTE) => (Errno::ENETUNREACH, false),
                (DEST_UNREACHABLE, BEYOND_SCOPE | ADDRESS_UNREACHABLE) => {
                    (Errno::EHOSTUNREACH, false)
                }
                (DEST_UNREACHABLE, PORT_UNREACHABLE) => (Errno::ECONNREFUSED, true),
                (DEST_UNREACHABLE, _) => (Errno::EACCES, true),
                (PACKET_TOO_BIG, _) => (Errno::EMSGSIZE, false),
                (TIME_EXCEEDED, _) => (Errno::EHOSTUNREACH, false),
                (PARAMETER_PROBLEM, _) => (Errno::EPROTO, true),
                _ => return None,
            }
        } else {
            use icmp::v4::*;
            match (header.kind, header.code) {
                (DEST_UNREACHABLE, code) => match code {
                    NET_UNREACHABLE | 11 => (Errno::ENETUNREACH, false),
                    HOST_UNREACHABLE | 12 => (Errno::EHOSTUNREACH, false),
                    PROTOCOL_UNREACHABLE => (Errno::ENOPROTOOPT, true),
                    PORT_UNREACHABLE => (Errno::ECONNREFUSED, true),
                    FRAGMENTATION_NEEDED => (Errno::EMSGSIZE, false),
                    SOURCE_ROUTE_FAILED => (Errno::EOPNOTSUPP, false),
                    NET_UNKNOWN | 9 => (Errno::ENETUNREACH, true),
                    HOST_UNKNOWN => (Errno::EHOSTDOWN, true),
                    HOST_ISOLATED => (Errno::ENONET, true),
                    10 | PROHIBITED..=15 => (Errno::EHOSTUNREACH, true),
                    _ => return None,
                },
                // What is left of a datagram whose fragments did not all come
                // is for no socket.
                (TIME_EXCEEDED, REASSEMBLY) => return None,
                (TIME_EXCEEDED, _) => (Errno::EHOSTUNREACH, false),
                (PARAMETER_PROBLEM, _) => (Errno::EPROTO, true),
                _ => return None,
            }
        };
        Some(verdict(error, hard))
    }
}

/// Whether the message of `header` is of a router that knows no way for what it
/// got, as RFC 6069 lists them.
pub fn has_no_way(header: &Header, v6: bool) -> bool {
    use icmp::{v4, v6};
    let (kind, code) = (header.kind, header.code);
    match v6 {
        true => kind == v6::DEST_UNREACHABLE && code == v6::NO_ROUTE,
        false => {
            kind == v4::DEST_UNREACHABLE
                && matches!(code, v4::NET_UNREACHABLE | v4::HOST_UNREACHABLE)
        }
    }
}

/// The number that a message of `header` has for a program: the MTU of the
/// link that a datagram was too big for, where in it the problem is, or the
/// better router.
pub fn detail(header: &Header, v6: bool) -> u32 {
    use icmp::v4::*;
    let rest = u32::from_be_bytes(header.rest);
    match (header.kind, header.code) {
        _ if v6 => rest,
        (DEST_UNREACHABLE, FRAGMENTATION_NEEDED) => rest & 0xffff,
        (PARAMETER_PROBLEM, _) => rest >> 24,
        (REDIRECT, _) => rest,
        _ => 0,
    }
}

/// The `sock_extended_err` with what `origin` has to say of a datagram that a
/// socket of `family` sent, and the address behind it: that of `offender`, if
/// there is one.
fn extended(
    family: Family,
    error: Errno,
    [origin, kind, code]: [u8; 3],
    [info, data]: [u32; 2],
    offender: Option<(IpAddr, u32)>,
) -> Control {
    let mut bytes = Vec::with_capacity(16 + 28);
    bytes.extend((error as u32).to_ne_bytes());
    bytes.extend([origin, kind, code, 0]);
    bytes.extend(info.to_ne_bytes());
    bytes.extend(data.to_ne_bytes());
    let ((level, kind), length) = match family {
        Family::V4 => (RECVERR, 16),
        Family::V6 => (RECVERR6, 28),
    };
    match (family, offender) {
        (Family::V4, Some((IpAddr::V4(addr), _))) => {
            bytes.extend((AF_INET as u16).to_ne_bytes());
            bytes.extend([0; 2]);
            bytes.extend(addr.octets());
        }
        (Family::V6, Some((addr, index))) => {
            bytes.extend((AF_INET6 as u16).to_ne_bytes());
            bytes.extend([0; 6]);
            bytes.extend(net::ip::map(addr).octets());
            let scope = if super::needs_scope(addr) { index } else { 0 };
            bytes.extend(scope.to_ne_bytes());
        }
        _ => {}
    }
    bytes.resize(16 + length, 0);
    Control {
        level,
        kind,
        data: bytes,
    }
}

/// What `poll` shows of an error to a socket with `options`.
pub fn events(options: &Common) -> PollEvents {
    if options.tells.has(Tells::SELECT_ERROR) {
        PollEvents::ERR | PollEvents::PRI
    } else {
        PollEvents::ERR
    }
}

/// What decides which errors a socket hears, and how it does.
pub struct Ear<'a> {
    pub family: Family,
    pub options: &'a Common,
    /// It has one peer.
    pub connected: bool,
    /// The bytes that its error queue may take.
    pub room: usize,
}

impl Ear<'_> {
    /// Whether it asked for the errors of what it sends to `destination`.
    fn wants(&self, destination: SocketAddr) -> bool {
        self.options.receive_errors[usize::from(destination.is_ipv6())]
    }
}

/// The error queue of a socket, and the error that its next call fails with.
#[derive(Default)]
pub struct Errors {
    entries: VecDeque<Sent>,
    bytes: usize,
    /// `SO_ERROR`
    pub pending: Option<Errno>,
    /// The last destination that `IPV6_DONTFRAG` kept a datagram from, and
    /// the MTU of its path, for the next receive.
    path: Option<(SocketAddr, u32)>,
}

impl Errors {
    /// Whether `poll` shows an error.
    pub fn any(&self) -> bool {
        self.pending.is_some() || !self.entries.is_empty()
    }

    /// Queues `sent` if that keeps the queue within `room` bytes.
    fn keep(&mut self, sent: Sent, room: usize) {
        if self.bytes + sent.cost() <= room {
            self.bytes += sent.cost();
            self.entries.push_back(sent);
        }
    }

    /// An ICMP message says that a datagram for `destination` did not get
    /// there, of which it quotes `data`. A socket that asked for such errors
    /// gets them all, any other only a hard one, and only while it is
    /// connected. Whether it hears.
    pub fn hear(
        &mut self,
        ear: &Ear,
        destination: SocketAddr,
        verdict: Verdict,
        report: &Report,
        data: &[u8],
    ) -> bool {
        let v6 = destination.is_ipv6();
        if ear.wants(destination) {
            let origin = if v6 { ORIGIN_ICMP6 } else { ORIGIN_ICMP };
            let origin = [origin, report.header.kind, report.header.code];
            let numbers = [detail(&report.header, v6), 0];
            let offender = Some((report.from, report.arrival.index));
            let told = extended(ear.family, verdict.error, origin, numbers, offender);
            let sent = Sent {
                data: data.to_vec(),
                control: vec![told],
                destination: Some(super::scoped(destination, report.arrival.index)),
                arrival: Some(Arrival {
                    at: ear.options.stamps.now(),
                    ..report.arrival
                }),
                error: Some(verdict.error),
            };
            self.keep(sent, ear.room);
        } else if !verdict.hard || !ear.connected {
            return false;
        }
        self.pending = Some(verdict.error);
        true
    }

    /// A send to `destination` failed because its datagram was `too_long`.
    /// Whether the error queue has it.
    pub fn refuse(&mut self, ear: &Ear, destination: SocketAddr, too_long: TooLong) -> bool {
        let mtu = too_long.mtu as u32;
        if too_long.whole && ear.options.tells.has(Tells::PATH_MTU) {
            self.path = Some((SocketAddr::new(destination.ip(), 0), mtu));
        }
        if !ear.wants(destination) {
            return false;
        }
        let numbers = [mtu, 0];
        let origin = [ORIGIN_LOCAL, 0, 0];
        let told = extended(ear.family, Errno::EMSGSIZE, origin, numbers, None);
        let sent = Sent {
            data: Vec::new(),
            control: vec![told],
            destination: Some(destination),
            arrival: None,
            error: None,
        };
        self.keep(sent, ear.room);
        true
    }

    /// The datagram number `id` with `data` left when `stamp` says.
    pub fn left(&mut self, ear: &Ear, data: Vec<u8>, stamp: Control, id: u32) {
        let origin = [ORIGIN_TIMESTAMPING, 0, 0];
        let told = extended(ear.family, Errno::ENOMSG, origin, [0, id], None);
        let sent = Sent {
            data,
            control: vec![stamp, told],
            destination: None,
            arrival: None,
            error: None,
        };
        self.keep(sent, ear.room);
    }

    /// Takes the next entry, `EAGAIN` without one. An error that an ICMP
    /// message brought is over with it, and the one behind it takes its place.
    pub fn take(&mut self) -> Result<Sent, Errno> {
        let sent = self.entries.pop_front().ok_or(Errno::EAGAIN)?;
        self.bytes -= sent.cost();
        match self.entries.front().and_then(|next| next.error) {
            Some(error) => self.pending = Some(error),
            None if sent.error.is_some() => self.pending = None,
            None => {}
        }
        Ok(sent)
    }

    /// Takes the MTU that a receive tells of in place of a datagram, if the
    /// socket asked for that, as `tells` says, and a send was refused since.
    pub fn take_path(&mut self, tells: Tells) -> Option<(SocketAddr, u32)> {
        match tells.has(Tells::PATH_MTU) {
            true => self.path.take(),
            false => None,
        }
    }

    /// Drops every error, as a socket that no longer asks for them has it.
    pub fn forget(&mut self) {
        self.entries.retain(|entry| entry.destination.is_none());
        self.bytes = self.entries.iter().map(Sent::cost).sum();
    }
}

/// What a UDP socket with `discover` makes of `verdict`, if anything.
pub fn for_udp(verdict: Verdict, discover: Discover, v6: bool) -> Option<Verdict> {
    let heeds = match v6 {
        true => !matches!(discover, Discover::Interface | Discover::Omit),
        false => discover != Discover::Dont,
    };
    let hard = verdict.hard || (verdict.too_big && discover != Discover::Dont);
    (heeds || !verdict.too_big).then_some(Verdict { hard, ..verdict })
}

/// The same of a raw socket.
pub fn for_raw(verdict: Verdict, discover: Discover, v6: bool) -> Verdict {
    let whole = match v6 {
        true => discover == Discover::Do,
        false => discover != Discover::Dont,
    };
    Verdict {
        hard: verdict.hard || (verdict.too_big && whole),
        ..verdict
    }
}

/// The same of a ping socket.
pub fn for_ping(verdict: Verdict, discover: Discover, v6: bool) -> Option<Verdict> {
    if v6 {
        return Some(verdict);
    }
    let hard = verdict.hard || verdict.too_big;
    (!verdict.too_big || discover != Discover::Dont).then_some(Verdict { hard, ..verdict })
}
