//! What programs see of a socket, of an address and of a packet, laid out as
//! `struct bpf_sock`, `struct bpf_sock_addr` and `struct __sk_buff` are, and
//! which parts of it they may read and write.

use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ops::Range,
};

use crate::{Ancillary, Data};

/// Where a program runs, which is what it is loaded for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// When a socket is made.
    Create,
    /// When it is closed.
    Release,
    Bind4,
    Bind6,
    Connect4,
    Connect6,
    /// When a message goes to an address that the socket is not connected
    /// to.
    Send4,
    Send6,
    /// When a packet comes to a socket: `BPF_PROG_TYPE_SOCKET_FILTER`.
    Filter,
}

/// What a program gets from a part of its context.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Loads {
    Number,
    Socket,
}

pub(super) const SOCKET_SIZE: usize = 80;
pub(super) const ADDRESS_SIZE: usize = 72;
/// The fields of `struct __sk_buff` that filters of sockets may use.
pub(super) const PACKET_SIZE: usize = 68;

/// The fields of `struct bpf_sock`.
mod socket {
    pub const DEVICE: usize = 0;
    pub const FAMILY: usize = 4;
    pub const KIND: usize = 8;
    pub const PROTOCOL: usize = 12;
    pub const MARK: usize = 16;
    pub const PRIORITY: usize = 20;
    pub const SOURCE_V4: usize = 24;
    pub const SOURCE_V6: usize = 28;
    pub const SOURCE_PORT: usize = 44;
    pub const PORT: usize = 48;
    pub const V4: usize = 52;
    pub const V6: usize = 56;
    pub const STATE: usize = 72;
    pub const QUEUE: usize = 76;
}

/// The fields of `struct bpf_sock_addr`.
mod address {
    pub const ASKED_FAMILY: usize = 0;
    pub const V4: usize = 4;
    pub const V6: usize = 8;
    pub const PORT: usize = 24;
    pub const FAMILY: usize = 28;
    pub const KIND: usize = 32;
    pub const PROTOCOL: usize = 36;
    pub const SOURCE_V4: usize = 40;
    pub const SOURCE_V6: usize = 44;
    pub const SOCKET: usize = 64;
}

/// The fields of `struct __sk_buff`.
mod packet {
    pub const LENGTH: usize = 0;
    pub const KIND: usize = 4;
    pub const PROTOCOL: usize = 16;
    pub const VLAN_PRESENT: usize = 20;
    pub const VLAN_TAG: usize = 24;
    pub const VLAN_PROTOCOL: usize = 28;
    pub const DEVICE: usize = 40;
    /// Five words for the program's own use, which start as zeros.
    pub const SCRATCH: usize = 48;
}

/// `data` as a filter sees it before it loads any of its bytes. What nobody
/// knows of it is zero.
pub(super) fn encode_packet(data: &dyn Data) -> [u8; PACKET_SIZE] {
    let known = |what| data.ancillary(what).unwrap_or(0);
    let ethertype = |what| u32::from((known(what) as u16).to_be());
    let mut bytes = [0; PACKET_SIZE];
    for (at, word) in [
        (packet::LENGTH, data.len()),
        (packet::KIND, known(Ancillary::PacketType)),
        (packet::PROTOCOL, ethertype(Ancillary::Protocol)),
        (packet::VLAN_PRESENT, known(Ancillary::VlanTagPresent)),
        (packet::VLAN_TAG, known(Ancillary::VlanTag)),
        (packet::VLAN_PROTOCOL, ethertype(Ancillary::VlanProtocol)),
        (packet::DEVICE, known(Ancillary::Interface)),
    ] {
        put(&mut bytes, at, &word.to_ne_bytes());
    }
    bytes
}

fn put(into: &mut [u8], at: usize, bytes: &[u8]) {
    into[at..at + bytes.len()].copy_from_slice(bytes);
}

/// The word at byte `at`.
fn word(from: &[u8], at: usize) -> u32 {
    let word = from[at..].first_chunk().expect("a field within the struct");
    u32::from_ne_bytes(*word)
}

/// The IPv4 address at byte `v4`, or the IPv6 one at byte `v6`.
fn ip(from: &[u8], is_v6: bool, v4: usize, v6: usize) -> IpAddr {
    let within = "a field within the struct";
    match is_v6 {
        true => Ipv6Addr::from(*from[v6..].first_chunk::<16>().expect(within)).into(),
        false => Ipv4Addr::from(*from[v4..].first_chunk::<4>().expect(within)).into(),
    }
}

fn put_ip(into: &mut [u8], ip: IpAddr, v4: usize, v6: usize) {
    match ip {
        IpAddr::V4(ip) => put(into, v4, &ip.octets()),
        IpAddr::V6(ip) => put(into, v6, &ip.octets()),
    }
}

/// A socket as programs see it.
#[derive(Clone, Copy, Debug)]
pub struct Socket {
    /// The number of the interface it is bound to, or zero.
    pub device: u32,
    pub family: u32,
    pub kind: u32,
    pub protocol: u32,
    pub mark: u32,
    pub priority: u32,
    pub source: Option<SocketAddr>,
    pub destination: Option<SocketAddr>,
    /// The state of TCP, in the numbers of Linux.
    pub state: u32,
}

impl Socket {
    pub fn encode(&self) -> [u8; SOCKET_SIZE] {
        let mut bytes = [0; SOCKET_SIZE];
        for (at, word) in [
            (socket::DEVICE, self.device),
            (socket::FAMILY, self.family),
            (socket::KIND, self.kind),
            (socket::PROTOCOL, self.protocol),
            (socket::MARK, self.mark),
            (socket::PRIORITY, self.priority),
            (socket::STATE, self.state),
            // No queue is known.
            (socket::QUEUE, u32::MAX),
        ] {
            put(&mut bytes, at, &word.to_ne_bytes());
        }
        if let Some(source) = self.source {
            put_ip(
                &mut bytes,
                source.ip(),
                socket::SOURCE_V4,
                socket::SOURCE_V6,
            );
            let port = u32::from(source.port());
            put(&mut bytes, socket::SOURCE_PORT, &port.to_ne_bytes());
        }
        if let Some(destination) = self.destination {
            put_ip(&mut bytes, destination.ip(), socket::V4, socket::V6);
            put(&mut bytes, socket::PORT, &destination.port().to_be_bytes());
        }
        bytes
    }

    /// The interface, the mark and the priority, which programs may change.
    pub fn changed(bytes: &[u8; SOCKET_SIZE]) -> [u32; 3] {
        [socket::DEVICE, socket::MARK, socket::PRIORITY].map(|at| word(bytes, at))
    }
}

/// An address that a process passes with a socket, as programs see it.
#[derive(Clone, Copy, Debug)]
pub struct Address {
    pub address: SocketAddr,
    /// The family that the process put in the address, which nothing checks
    /// before the programs run.
    pub asked_family: u32,
    /// Those of the socket.
    pub family: u32,
    pub kind: u32,
    pub protocol: u32,
    /// Where a message is to come from.
    pub source: Option<IpAddr>,
}

impl Address {
    pub fn encode(&self) -> [u8; ADDRESS_SIZE] {
        let mut bytes = [0; ADDRESS_SIZE];
        for (at, word) in [
            (address::ASKED_FAMILY, self.asked_family),
            (address::FAMILY, self.family),
            (address::KIND, self.kind),
            (address::PROTOCOL, self.protocol),
        ] {
            put(&mut bytes, at, &word.to_ne_bytes());
        }
        put_ip(&mut bytes, self.address.ip(), address::V4, address::V6);
        put(
            &mut bytes,
            address::PORT,
            &self.address.port().to_be_bytes(),
        );
        if let Some(source) = self.source {
            put_ip(&mut bytes, source, address::SOURCE_V4, address::SOURCE_V6);
        }
        bytes
    }

    /// The address and the source that programs left, which are of the
    /// families that they were.
    pub fn changed(&self, bytes: &[u8; ADDRESS_SIZE]) -> (SocketAddr, Option<IpAddr>) {
        let is_v6 = self.address.is_ipv6();
        let port = [bytes[address::PORT], bytes[address::PORT + 1]];
        let to = ip(bytes, is_v6, address::V4, address::V6);
        let source = self.source.map(|source| {
            ip(
                bytes,
                source.is_ipv6(),
                address::SOURCE_V4,
                address::SOURCE_V6,
            )
        });
        (SocketAddr::new(to, u16::from_be_bytes(port)), source)
    }
}

/// Whether `at` starts an aligned access of `size` bytes in `field`.
fn within(field: Range<usize>, at: usize, size: usize) -> bool {
    field.contains(&at) && at.is_multiple_of(size) && at + size <= field.end
}

/// Whether a program may load `size` bytes at byte `at` of a socket.
pub(super) fn socket_loads(at: usize, size: usize) -> bool {
    use socket::*;
    let starts = [STATE, FAMILY, KIND, PROTOCOL, SOURCE_PORT, QUEUE];
    let addresses = [SOURCE_V4..SOURCE_PORT, V4..STATE];
    let any = size <= 4 && at.is_multiple_of(size) && at < SOCKET_SIZE;
    any && (size == 4
        || starts.contains(&at)
        || within(PORT..PORT + 2, at, size)
        || addresses.into_iter().any(|field| within(field, at, size)))
}

/// Whether a filter may load `size` bytes at byte `at` of a packet's fields.
fn packet_loads(at: usize, size: usize) -> bool {
    use packet::*;
    let words = [
        LENGTH,
        KIND,
        PROTOCOL,
        VLAN_PRESENT,
        VLAN_TAG,
        VLAN_PROTOCOL,
        DEVICE,
    ];
    words.iter().any(|&word| within(word..word + 4, at, size)) || is_scratch(at, size)
}

fn is_scratch(at: usize, size: usize) -> bool {
    within(packet::SCRATCH..PACKET_SIZE, at, size)
}

impl Kind {
    fn is_v4(self) -> bool {
        matches!(self, Kind::Bind4 | Kind::Connect4 | Kind::Send4)
    }

    fn sends(self) -> bool {
        matches!(self, Kind::Send4 | Kind::Send6)
    }

    /// The parts of an address that these programs see and may rewrite.
    fn rewritten(self) -> [Range<usize>; 3] {
        use address::*;
        let (to, source) = match self.is_v4() {
            true => (V4..V6, SOURCE_V4..SOURCE_V6),
            false => (V6..PORT, SOURCE_V6..SOURCE_V6 + 16),
        };
        let source = if self.sends() { source } else { 0..0 };
        [to, PORT..FAMILY, source]
    }

    /// Whether `size` bytes at `at` are two words of an IPv6 address.
    fn is_wide(self, at: usize, size: usize) -> bool {
        use address::*;
        size == 8
            && !self.is_v4()
            && (within(V6..PORT, at, size)
                || self.sends()
                    && (SOURCE_V6..SOURCE_V6 + 9).contains(&at)
                    && at.is_multiple_of(size))
    }

    /// What `size` bytes at byte `at` of the context are, if a program may
    /// load them.
    pub(super) fn loads(self, at: usize, size: usize) -> Option<Loads> {
        use address::*;
        let allowed = match self {
            Kind::Filter => packet_loads(at, size),
            Kind::Create | Kind::Release => {
                // The source is not known yet, or not any more.
                socket_loads(at, size)
                    && !(socket::SOURCE_V4..socket::SOURCE_PORT + 4).contains(&at)
            }
            _ if at == SOCKET && size == 8 => return Some(Loads::Socket),
            _ => {
                let fixed = [ASKED_FAMILY, FAMILY, KIND, PROTOCOL];
                size == 4 && fixed.contains(&at)
                    || self.is_wide(at, size)
                    || size <= 4
                        && self
                            .rewritten()
                            .into_iter()
                            .any(|field| within(field, at, size))
            }
        };
        allowed.then_some(Loads::Number)
    }

    /// Whether a program may store `size` bytes at byte `at` of the context.
    pub(super) fn stores(self, at: usize, size: usize) -> bool {
        let rewrites = |field| within(field, at, size);
        match self {
            Kind::Filter => is_scratch(at, size),
            Kind::Create | Kind::Release => {
                size == 4 && [socket::DEVICE, socket::MARK, socket::PRIORITY].contains(&at)
            }
            _ => self.is_wide(at, size) || size == 4 && self.rewritten().into_iter().any(rewrites),
        }
    }

    /// Clears what a store leaves in a field beyond the value it has room
    /// for: a port is 16 bits in a word of 32.
    pub(super) fn settle(self, fields: &mut [u8]) {
        if !matches!(self, Kind::Create | Kind::Release | Kind::Filter) {
            fields[address::PORT + 2..address::FAMILY].fill(0);
        }
    }

    /// The largest result a program may have. That of one for `bind` has a
    /// second bit, which takes the check of low ports away.
    pub(super) fn most(self) -> u64 {
        match self {
            Kind::Bind4 | Kind::Bind6 => 3,
            Kind::Filter => u64::MAX,
            _ => 1,
        }
    }

    /// Whether the program decides over an event, and with it over the error
    /// that this ends with.
    pub(super) fn has_outcome(self) -> bool {
        self != Kind::Filter
    }
}
