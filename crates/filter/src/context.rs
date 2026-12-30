//! A packet on its way through a hook, and what rules may ask of the
//! machine around it.

use alloc::sync::Arc;
use core::net::IpAddr;

use net::{
    bytes::Checksum,
    ip::Datagram,
    wire::{ethernet::ethertype, ipv4, ipv6, protocol, udp},
    Instant,
};

use crate::conntrack::{zone::Template, Conn, Space};

/// `NFPROTO_*`, the families of tables.
pub mod family {
    pub const INET: u8 = 1;
    pub const IPV4: u8 = 2;
    pub const ARP: u8 = 3;
    pub const NETDEV: u8 = 5;
    pub const BRIDGE: u8 = 7;
    pub const IPV6: u8 = 10;
}

/// Whose a packet is, by the file of the socket that sent it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Origin {
    /// No socket of this machine sent it, or one that no program has open.
    #[default]
    Nobody,
    /// A socket of the kernel, which has no file.
    Kernel,
    /// A socket whose file somebody opened as `user` and `group`.
    Program { user: u32, group: u32 },
}

/// Linux packet types carried by a frame.
pub mod packet_type {
    /// Addressed to the receiving device.
    pub const HOST: u8 = 0;
    /// Addressed to every station.
    pub const BROADCAST: u8 = 1;
    /// Addressed to a multicast group.
    pub const MULTICAST: u8 = 2;
    /// Unicast for another station.
    pub const OTHERHOST: u8 = 3;
}

/// The places on a packet's way where chains hook in, `NF_INET_*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Hook {
    Prerouting = 0,
    Input = 1,
    Forward = 2,
    Output = 3,
    Postrouting = 4,
    /// On receipt, before any upper device.
    Ingress = 5,
    /// On transmission, before segmentation.
    Egress = 6,
}

impl Hook {
    /// Number of slots per family in the hook table.
    pub const COUNT: usize = 7;
    pub const ALL: [Hook; Hook::COUNT] = [
        Hook::Prerouting,
        Hook::Input,
        Hook::Forward,
        Hook::Output,
        Hook::Postrouting,
        Hook::Ingress,
        Hook::Egress,
    ];

    pub fn from_number(number: u32) -> Option<Hook> {
        Hook::ALL.get(number as usize).copied()
    }

    /// The wire numbers for ARP and device hooks start again at zero.
    pub fn number(self, family: u8) -> u32 {
        match (family, self) {
            (family::ARP, Hook::Input) | (family::NETDEV, Hook::Ingress) => 0,
            (family::ARP, Hook::Output) | (family::NETDEV, Hook::Egress) => 1,
            _ => self as u32,
        }
    }

    /// Its bit in a mask of hooks.
    pub const fn bit(self) -> u32 {
        1 << self as u32
    }
}

/// An interface as rules see it.
pub trait Device {
    fn index(&self) -> u32;
    /// Its name, with zeros to the end.
    fn name(&self) -> [u8; 16];
    /// `ARPHRD_*`.
    fn kind(&self) -> u16;
    fn group(&self) -> u32 {
        0
    }
    /// What made it, as `ip link` names it: `veth` for one, or nothing.
    fn driver(&self) -> &'static str {
        ""
    }
}

/// What a lookup of a route says of an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    /// `RTN_*`
    pub kind: u8,
    /// The interface it leads out of, zero for none.
    pub oif: u32,
    /// The path MTU.
    pub mtu: u32,
}

/// The route that the tables have for an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lookup {
    /// `RTN_*`
    pub kind: u8,
    /// The interface that packets take, of several hops that of one.
    pub oif: u32,
    /// Whether some hop leaves by the interface that was asked about.
    pub passes: bool,
    /// How long its prefix is.
    pub length: u8,
}

/// What to look a route up with.
#[derive(Clone, Copy, Debug)]
pub struct Query {
    pub src: Option<IpAddr>,
    pub dst: IpAddr,
    pub mark: u32,
    pub tos: u8,
    /// The interface it must lead out of, zero for any.
    pub oif: u32,
    /// The interface the packet came by, zero for one of this machine.
    pub iif: u32,
}

impl Query {
    /// What the route of a packet that this machine sends depends on.
    pub fn of(context: &Context) -> Query {
        Query {
            src: Some(context.datagram.src),
            dst: context.datagram.dst,
            mark: context.meta.mark,
            tos: context.datagram.tos,
            oif: 0,
            iif: 0,
        }
    }

    /// Whether another one finds the same route.
    pub fn leads_like(&self, other: &Query) -> bool {
        (self.src, self.dst, self.mark, self.tos) == (other.src, other.dst, other.mark, other.tos)
    }
}

/// The socket a packet is for, or comes from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Socket {
    pub transparent: bool,
    /// The rest is of whole sockets, not of a connection in its handshake or
    /// in `TIME_WAIT`.
    pub whole: Option<Whole>,
}

/// What only a whole socket has.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Whole {
    pub mark: u32,
    /// It is bound to every address.
    pub wildcard: bool,
}

/// A user or a group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Id {
    User(u32),
    Group(u32),
}

impl Id {
    pub fn number(self) -> u32 {
        let (Id::User(number) | Id::Group(number)) = self;
        number
    }
}

/// What rules ask of the kernel.
pub trait Host {
    /// Who a rule means that names `id` in the user namespace of the network,
    /// by the number that [`Origin`] has: nobody when it has no such one.
    fn named(&self, id: Id) -> Option<u32> {
        Some(id.number()).filter(|&number| number != u32::MAX)
    }
    /// What rules see of `id`, a number that [`Origin`] has.
    fn shown(&self, id: Id) -> u32 {
        id.number()
    }
    /// Whether the user namespace of who loads rules is that of the network.
    fn is_home(&self) -> bool {
        true
    }
    /// The namespace's sets, when installing iptables rules.
    fn ipsets(&self) -> Option<&crate::ipset::Sets> {
        None
    }
    /// The lists of the match `recent`, in the same case.
    fn recent(&self) -> Option<&crate::recent::Lists> {
        None
    }
    /// How many connections the namespace keeps at most.
    fn most_connections(&self) -> usize;
    fn now(&self) -> Instant;
    /// Nanoseconds since 1970.
    fn clock(&self) -> u64;
    fn random(&self) -> u32;
    fn cpu(&self) -> u32;
    fn route(&self, query: &Query) -> Option<Route>;
    /// What the tables alone have for `query`, or nothing when no route leads
    /// there. [`Host::route`] sends to an interface that `query` names even
    /// then.
    fn lookup(&self, query: &Query, device: u32) -> Option<Lookup>;
    /// The kind of `address`, `RTN_*`, as an address of this machine, or of
    /// one interface when one is given.
    fn address_kind(&self, address: IpAddr, device: Option<u32>) -> u8;
    /// The address that packets to `dst` leave an interface with.
    fn source(&self, device: u32, dst: IpAddr) -> Option<IpAddr>;
    /// The name of an interface, or zeros.
    fn device_name(&self, device: u32) -> [u8; 16];
    /// The socket that sent the packet.
    fn sender(&self) -> Option<Socket>;
    /// The socket of this machine that a packet which came by `device` is for.
    fn socket(&self, datagram: &Datagram, device: u32) -> Option<Socket>;
    /// Lets others have the CPU, between the steps of a batch that may have
    /// very many. An error if who asked for them is to end instead, and may
    /// have no more memory for them.
    fn breathe(&self) -> Result<(), abi::Errno> {
        Ok(())
    }
    /// Whether there is memory for something that takes `bytes` of it in many
    /// small pieces, and may not fail on the way. An error if a program may not
    /// have so much. A list in one piece is one of [`asked`], which fails by
    /// itself.
    fn room(&self, _bytes: usize) -> Result<(), abi::Errno> {
        Ok(())
    }
    /// There was no memory for a list of [`asked`]. As after an error of
    /// [`Host::room`], the same may work later.
    fn lacks_room(&self) {}
    /// Something came with a packet that goes once its time is over, and nothing
    /// like it was there: a connection, or an element of a set. From now on
    /// somebody has to call [`Space::sweep`], [`Ruleset::sweep`] and
    /// [`Sets::sweep`] from time to time, until nothing is left that times out.
    ///
    /// [`Ruleset::sweep`]: crate::ruleset::Ruleset::sweep
    /// [`Sets::sweep`]: crate::ipset::Sets::sweep
    fn must_sweep(&self) {}
    /// Writes a line of the kernel's log.
    fn log(&self, level: u8, line: &[u8]);
    /// A complete IPv4 datagram at the bridge tracking step, if this
    /// fragment finished one.
    fn reassemble(&self, _device: u32, _fragment: &Datagram) -> Option<Datagram> {
        None
    }
    /// An ARP reply sent from a bridge port.
    fn arp_reply(&self, _device: u32, _message: &net::wire::arp::Message) {}
    /// Sends a packet record to the listener of an NFLOG group.
    fn nflog(&self, _context: &Context, _group: u16, _prefix: &[u8], _length: Option<u32>) {}
    /// Sends a copy of the frame as it stands at this expression.
    fn transmit(&self, _device: u32, _context: &Context, _next: Option<IpAddr>) {}
}

/// What the packet is to the connection it is part of.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum State {
    /// Nobody has looked yet.
    #[default]
    Unknown,
    /// Of no connection there could be.
    Invalid,
    /// Not to be looked at.
    Untracked,
    /// The first one.
    New,
    Established,
    /// About another connection: an error of ICMP.
    Related,
}

/// The connection a packet is part of.
#[derive(Clone, Default)]
pub struct Track {
    pub conn: Option<Arc<Conn>>,
    pub state: State,
    /// It goes from the one who answers to the one who asked.
    pub reply: bool,
    /// What a rule says of the connection while nobody has looked for it.
    pub template: Option<Template>,
}

impl Track {
    /// Whether no rule has said anything of the connection, and nobody has
    /// looked for it: the first one to speak decides.
    pub fn is_open(&self) -> bool {
        self.conn.is_none() && self.template.is_none() && self.state == State::Unknown
    }
}

/// What the filter keeps with a packet from one hook to the next.
#[derive(Clone, Default)]
pub struct Meta {
    pub mark: u32,
    pub priority: u32,
    /// Transmit queue requested by the SET target.
    pub queue: Option<u16>,
    pub track: Track,
    /// Inode of the network namespace that owns this frame's metadata.
    pub namespace: u64,
    /// Number of sends by netdev rules on the way here.
    pub redirects: u8,
    /// Index of the ingress bridge port, zero for none.
    pub physical_in: u32,
    /// Index of the egress bridge port, zero for none.
    pub physical_out: u32,
    /// Logical input interface index for br_netfilter, zero for none.
    pub bridge_input: u32,
    /// Master of the ingress port, even when the logical input is a VLAN.
    pub bridge_index: u32,
    /// Resume after br_netfilter when DNAT has waited for a neighbour.
    pub resume_bridge: bool,
    /// The length of the longest fragment of a packet that was put together
    /// for the connection tracking of a bridge, zero for none.
    pub longest: usize,
    /// The interface that who sent it to this machine itself named, zero for
    /// none.
    pub device: u32,
    /// Set by `meta nftrace`.
    pub trace: bool,
}

/// What a rule answers a packet with that it rejects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    /// An error of ICMP, or of ICMPv6 for an IPv6 packet.
    Icmp { kind: u8, code: u8 },
    /// A reset of TCP.
    Reset,
}

/// The bridge of a port and, when filtering VLANs, its PVID and protocol.
#[derive(Clone, Copy)]
pub struct Bridge {
    /// Interface index of the bridge in this namespace.
    pub index: u32,
    /// Bridge name padded to 16 bytes with zeros.
    pub name: [u8; 16],
    /// Ethernet address of the bridge.
    pub mac: [u8; 6],
    /// Port VLAN ID and tag EtherType, both in host byte order.
    pub vlan: Option<(u16, u16)>,
}

/// A packet in a hook.
pub struct Context<'a> {
    pub hook: Hook,
    pub ethertype: u16,
    /// Family of the running base chain, or zero for IP.
    pub nfproto: u8,
    pub datagram: &'a mut Datagram,
    /// The Ethernet header it came with.
    pub ethernet: Option<&'a mut [u8]>,
    /// The bridge of the port at this hook.
    pub bridge: Option<Bridge>,
    /// PACKET_* when the link layer has classified the frame.
    pub packet_type: Option<u8>,
    pub iif: Option<&'a dyn Device>,
    pub oif: Option<&'a dyn Device>,
    pub meta: &'a mut Meta,
    pub origin: Origin,
    /// The supplementary groups of that socket, sorted. They may be left out
    /// unless [`Hooks::asks_groups`](crate::hooks::Hooks::asks_groups).
    pub groups: &'a [u32],
    pub host: &'a dyn Host,
    /// The connections of the network namespace.
    pub space: &'a Space,
    /// The answer to send when the packet is dropped.
    pub reject: Option<Reject>,
}

impl Context<'_> {
    /// Name of the physical bridge port, while the port still exists.
    pub fn physical(&self, input: bool) -> Option<[u8; 16]> {
        let index = if input {
            self.meta.physical_in
        } else {
            self.meta.physical_out
        };
        if index == 0 {
            return None;
        }
        let name = self.host.device_name(index);
        (name[0] != 0).then_some(name)
    }

    pub fn is_v4(&self) -> bool {
        self.ethertype == ethertype::IPV4
    }

    pub fn is_v6(&self) -> bool {
        self.ethertype == ethertype::IPV6
    }

    pub fn is_ip(&self) -> bool {
        self.datagram.upper != 0 && (self.is_v4() || self.is_v6())
    }

    /// `NFPROTO_*` of the packet.
    pub fn family(&self) -> u8 {
        match self.is_v6() {
            true => family::IPV6,
            false => family::IPV4,
        }
    }

    /// Whether the upper-layer header is in this packet: later fragments
    /// have none.
    pub fn has_upper(&self) -> bool {
        self.is_ip() && (!self.datagram.fragment || self.fragment_offset() == 0)
    }

    /// The protocol and the header at the front of what it carries, unless
    /// this packet has none.
    pub fn upper(&self) -> Option<(u8, &[u8])> {
        self.has_upper()
            .then(|| (self.datagram.protocol, self.datagram.upper_front()))
    }

    /// Fills `out` with what the packet carries from `at` on, its header
    /// first, wherever that lies; false when it ends before.
    pub fn load_upper(&self, at: usize, out: &mut [u8]) -> bool {
        at + out.len() <= self.datagram.upper_len() && self.load(self.datagram.upper + at, out)
    }

    /// Where in its datagram a fragment lies.
    pub fn fragment_offset(&self) -> usize {
        if !self.datagram.fragment {
            return 0;
        }
        let front = self.datagram.packet.front();
        if self.is_v4() {
            return match front.get(6..8) {
                Some(field) => usize::from(u16::from_be_bytes([field[0], field[1]]) & 0x1fff) * 8,
                None => 0,
            };
        }
        match find_extension(front, protocol::FRAGMENT) {
            Some(at) => front.get(at + 2..at + 4).map_or(0, |field| {
                usize::from(u16::from_be_bytes([field[0], field[1]]) & 0xfff8)
            }),
            None => 0,
        }
    }

    /// Copies the packet's bytes at `at` to `out`; false when it ends
    /// before.
    #[inline]
    pub fn load(&self, at: usize, out: &mut [u8]) -> bool {
        let Some(end) = at.checked_add(out.len()) else {
            return false;
        };
        if let Some(bytes) = self.datagram.packet.front().get(at..end) {
            out.copy_from_slice(bytes);
            return true;
        }
        self.load_far(at, end, out)
    }

    #[cold]
    fn load_far(&self, at: usize, end: usize, out: &mut [u8]) -> bool {
        if end > self.datagram.packet.len() {
            return false;
        }
        let mut done = 0;
        for piece in self.datagram.view(at..end).pieces() {
            out[done..done + piece.len()].copy_from_slice(piece);
            done += piece.len();
        }
        done == out.len()
    }

    /// The headers to write to, with at least the first `len` bytes of the
    /// packet, which has them.
    pub fn front_mut(&mut self, len: usize) -> &mut [u8] {
        headers(self.datagram, len)
    }

    /// Reads the addresses and the rest of the IP header again, after
    /// something wrote to it.
    pub fn refresh(&mut self) {
        let front = self.datagram.packet.front();
        if self.ethertype == ethertype::IPV4 && front.len() >= ipv4::HEADER {
            self.datagram.tos = front[1];
            self.datagram.ttl = front[8];
            let array = |at: usize| <[u8; 4]>::try_from(&front[at..at + 4]).expect("4 bytes");
            let (src, dst) = (array(12), array(16));
            self.datagram.src = src.into();
            self.datagram.dst = dst.into();
        } else if self.ethertype == ethertype::IPV6 && front.len() >= 40 {
            self.datagram.tos = front[0] << 4 | front[1] >> 4;
            self.datagram.ttl = front[7];
            let array = |at: usize| <[u8; 16]>::try_from(&front[at..at + 16]).expect("16 bytes");
            let (src, dst) = (array(8), array(24));
            self.datagram.src = src.into();
            self.datagram.dst = dst.into();
        }
    }

    /// Writes the type of service, or traffic class, of the packet.
    pub fn set_tos(&mut self, tos: u8) {
        if tos == self.datagram.tos {
            return;
        }
        if self.is_v4() {
            const CHECKSUM: usize = 10;
            let front = self.front_mut(ipv4::HEADER);
            let old = [front[0], front[1]];
            front[1] = tos;
            let new = [front[0], tos];
            fix(front, CHECKSUM, &old, &new, false);
        } else {
            let front = self.front_mut(ipv6::HEADER);
            front[0] = front[0] & 0xf0 | tos >> 4;
            front[1] = front[1] & 0x0f | tos << 4;
        }
        self.refresh();
    }

    /// Where the checksum of the upper layer lies, and whether zero there
    /// means that there is none; nothing when it needs no care.
    pub fn upper_checksum(&self) -> Option<(usize, bool)> {
        if self.datagram.packet.checksum == Checksum::Missing || !self.has_upper() {
            return None;
        }
        let (offset, optional) = match self.datagram.protocol {
            protocol::TCP => (16, false),
            protocol::UDP => (6, true),
            protocol::ICMPV6 => (2, false),
            _ => return None,
        };
        let at = self.datagram.upper + offset;
        (at + 2 <= self.datagram.packet.len()).then_some((at, optional))
    }
}

/// The front of the packet to write to, with at least its first `len` bytes
/// and all its headers, where everything looks for them.
pub fn headers(datagram: &mut Datagram, len: usize) -> &mut [u8] {
    let upper = match datagram.protocol {
        protocol::TCP => datagram
            .upper_front()
            .get(12)
            .map_or(0, |byte| usize::from(byte >> 4) * 4),
        _ => udp::HEADER,
    };
    let most = datagram.packet.len();
    let len = len.max(datagram.upper.saturating_add(upper)).min(most);
    datagram.packet.front_mut(len)
}

/// Where the first extension header of kind `wanted` starts in an IPv6
/// packet with `front` at its front.
pub fn find_extension(front: &[u8], wanted: u8) -> Option<usize> {
    let mut next = *front.get(6)?;
    let mut at = 40;
    loop {
        if next == wanted {
            return (at < front.len()).then_some(at);
        }
        let length = match next {
            protocol::HOP_BY_HOP | protocol::ROUTING | protocol::DEST_OPTIONS => {
                (usize::from(*front.get(at + 1)?) + 1) * 8
            }
            protocol::AUTH => (usize::from(*front.get(at + 1)?) + 2) * 4,
            protocol::FRAGMENT => 8,
            _ => return None,
        };
        next = *front.get(at)?;
        at += length;
    }
}

/// Changes the checksum at `at` for 16-bit words that went from `old` to
/// `new`, as RFC 1624 says. `optional` is for UDP, where a zero says that
/// there is no checksum.
pub fn fix(front: &mut [u8], at: usize, old: &[u8], new: &[u8], optional: bool) {
    let Some(field) = front.get_mut(at..at + 2) else {
        return;
    };
    let before = u16::from_be_bytes([field[0], field[1]]);
    if optional && before == 0 {
        return;
    }
    let mut sum = u64::from(!before);
    let mut add = |bytes: &[u8], flip: u16| {
        for pair in bytes.chunks(2) {
            let word = u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]);
            sum += u64::from(word ^ flip);
        }
    };
    add(old, 0xffff);
    add(new, 0);
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let mut after = !(sum as u16);
    if optional && after == 0 {
        after = 0xffff;
    }
    field.copy_from_slice(&after.to_be_bytes());
}
