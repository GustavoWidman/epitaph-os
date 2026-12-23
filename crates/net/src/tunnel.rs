//! Packets in packets: what the outer header takes from the inner one and
//! what it gives back, how much fits, which tunnel a packet belongs to, and
//! the GRE header of RFC 2784 and RFC 2890.
//!
//! The rules are Linux's, which go beyond RFC 2003, RFC 2473 and RFC 6040
//! where those leave a choice.

use alloc::collections::BTreeMap;
use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ops::{Bound, RangeInclusive},
};

use crate::{
    checksum::Sum,
    wire::{
        be16, be32,
        icmp::{self, v4, v6},
        ipv4, ipv6, protocol, Malformed, Result,
    },
};

/// The bits of a traffic class that tell of congestion, RFC 3168: that the
/// sender understands them, either way, and that there was some.
const ECN: u8 = 3;
const CAPABLE: u8 = 2;
const CAPABLE_1: u8 = 1;
const CONGESTED: u8 = 3;

/// The least that IPv4 passes whole.
const LEAST_V4: usize = 68;

/// The option that says how many more tunnels a packet may enter, RFC 2473,
/// with the header it is in and what fills that up.
pub const LIMIT: usize = 8;
const LIMIT_OPTION: u8 = 4;
const PAD_N: u8 = 1;
/// The most options of one header that are looked at for it.
const MOST_OPTIONS: usize = 8;

/// What the header of a packet to be wrapped says to the one around it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inner {
    pub v6: bool,
    pub class: u8,
    pub ttl: u8,
    /// An IPv6 packet is never cut on its way.
    pub dont_fragment: bool,
    pub flow_label: u32,
    pub src: IpAddr,
    pub dst: IpAddr,
}

impl Inner {
    /// Reads the packet that starts with `front`: `None` if it is not one of
    /// IP.
    pub fn read(front: &[u8]) -> Option<Inner> {
        match front.first()? >> 4 {
            4 if front.len() >= ipv4::HEADER => Some(Inner {
                v6: false,
                class: front[1],
                ttl: front[8],
                dont_fragment: front[6] & 0x40 != 0,
                flow_label: 0,
                src: v4_at(front, 12).into(),
                dst: v4_at(front, 16).into(),
            }),
            6 if front.len() >= ipv6::HEADER => Some(Inner {
                v6: true,
                class: front[0] << 4 | front[1] >> 4,
                ttl: front[7],
                dont_fragment: true,
                flow_label: be32(front, 0) & 0xfffff,
                src: v6_at(front, 8).into(),
                dst: v6_at(front, 24).into(),
            }),
            _ => None,
        }
    }

    /// Its number as the payload of another one.
    pub fn protocol(&self) -> u8 {
        if self.v6 {
            protocol::IPV6
        } else {
            protocol::IPIP
        }
    }
}

/// The two ends of the connection that the packet which starts with `front` is
/// of. The ports are zero for one that has none or is cut, so that its parts
/// stay together.
pub fn flow(front: &[u8]) -> Option<(SocketAddr, SocketAddr)> {
    let inner = Inner::read(front)?;
    let (protocol, at, cut) = match inner.v6 {
        true => {
            let header = ipv6::Header::parse(front, usize::MAX).ok()?;
            (header.protocol, header.upper_offset, header.fragmented)
        }
        false => {
            let header = ipv4::Header::parse_unchecked(front, usize::MAX).ok()?;
            (header.protocol, header.header_len, header.is_fragment())
        }
    };
    let ports = front
        .get(at..at + 4)
        .filter(|_| !cut && matches!(protocol, protocol::TCP | protocol::UDP))
        .map_or((0, 0), |ports| (be16(ports, 0), be16(ports, 2)));
    Some((
        SocketAddr::new(inner.src, ports.0),
        SocketAddr::new(inner.dst, ports.1),
    ))
}

/// The protocol of a packet behind a header of UDP that begins with `first`,
/// which nothing there says: the versions of IP are no flags of GRE that
/// anyone sends.
pub fn protocol_behind_udp(first: u8) -> u8 {
    match first >> 4 {
        4 => protocol::IPIP,
        6 => protocol::IPV6,
        _ => protocol::GRE,
    }
}

fn v4_at(bytes: &[u8], at: usize) -> Ipv4Addr {
    Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[at..at + 4]).expect("4 bytes"))
}

fn v6_at(bytes: &[u8], at: usize) -> Ipv6Addr {
    Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[at..at + 16]).expect("16 bytes"))
}

/// The class of the packet around one of `inner`, for a tunnel of `class`:
/// congestion that was before the tunnel is not repeated, so that what comes
/// in it shows at the end.
pub fn enter_class(class: u8, inner: u8) -> u8 {
    let ecn = match inner & ECN {
        CONGESTED => CAPABLE,
        ecn => ecn,
    };
    class & !ECN | ecn
}

/// Tells `packet`, which came in one of the class `outer`, of the congestion
/// that one met. False if it has to be dropped, as nobody else would tell its
/// sender, who understands no such marks.
pub fn leave_class(outer: u8, packet: &mut [u8]) -> bool {
    let Some(inner) = Inner::read(packet) else {
        return true;
    };
    match (inner.class & ECN, outer & ECN) {
        (0, CONGESTED) => false,
        (0, _) => true,
        (_, CONGESTED) => {
            set_class(packet, inner.class | CONGESTED);
            true
        }
        (CAPABLE, CAPABLE_1) => {
            set_class(packet, inner.class & !ECN | CAPABLE_1);
            true
        }
        _ => true,
    }
}

/// Gives `packet` the class of the one it came in, apart from what tells of
/// congestion.
pub fn copy_class(outer: u8, packet: &mut [u8]) {
    if let Some(inner) = Inner::read(packet) {
        set_class(packet, outer & !ECN | inner.class & ECN);
    }
}

/// Changes the class of the IP packet that starts with `packet`.
fn set_class(packet: &mut [u8], class: u8) {
    if packet[0] >> 4 == 6 {
        packet[0] = packet[0] & 0xf0 | class >> 4;
        packet[1] = packet[1] & 0xf | class << 4;
        return;
    }
    // RFC 1624: HC' = ~(~HC + ~m + m').
    let old = be16(packet, 0);
    packet[1] = class;
    let sum = u32::from(!be16(packet, 10)) + u32::from(!old) + u32::from(be16(packet, 0));
    let sum = (sum & 0xffff) + (sum >> 16);
    let sum = (sum & 0xffff) + (sum >> 16);
    packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
}

/// A value of the outer header that is the same for every packet, or that of
/// the packet inside.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Given<T> {
    pub value: T,
    pub inherit: bool,
}

/// How a tunnel wraps packets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wrapping {
    /// Zero for that of the packet inside.
    pub ttl: u8,
    pub class: Given<u8>,
    pub flow_label: Given<u32>,
    /// An IPv4 packet around is not cut on its way, whatever the one inside
    /// allows.
    pub dont_fragment: bool,
    /// The one inside is not asked.
    pub ignore_df: bool,
    /// How many more tunnels a packet may enter, in an IPv6 one.
    pub limit: Option<u8>,
}

/// The parts of an outer header that depend on the packet inside.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outer {
    /// `None` for what the route has.
    pub ttl: Option<u8>,
    pub class: u8,
    pub flow_label: u32,
    pub dont_fragment: bool,
}

impl Wrapping {
    /// The header around a packet with the header `inner`, or around a frame
    /// that has none.
    pub fn outer(&self, inner: Option<&Inner>) -> Outer {
        let class = match inner {
            Some(inner) if self.class.inherit => inner.class,
            _ => self.class.value,
        };
        let flow_label = match inner {
            Some(inner) if self.flow_label.inherit => inner.flow_label,
            _ => self.flow_label.value,
        };
        let whole = inner.is_some_and(|inner| !inner.v6 && inner.dont_fragment);
        Outer {
            ttl: match self.ttl {
                0 => inner.map(|inner| inner.ttl),
                ttl => Some(ttl),
            },
            class: enter_class(class, inner.map_or(0, |inner| inner.class)),
            flow_label,
            dont_fragment: self.dont_fragment || whole && !self.ignore_df,
        }
    }
}

/// What a packet that a tunnel is to take finds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fit {
    /// It goes, and the one around it may be cut unless this says so.
    Goes { dont_fragment: bool },
    /// It does not, and its sender hears what would.
    TooBig(usize),
    /// The way is too narrow for any.
    Never,
}

/// Whether an IP packet of `len` bytes with the header `inner` fits in an
/// IPv4 one on a path of `mtu`, with `headers` around it in all. `own` is the
/// MTU of the tunnel, which counts when the outer packet may be cut.
pub fn fits_v4(
    outer: &Outer,
    inner: &Inner,
    len: usize,
    mtu: usize,
    headers: usize,
    own: usize,
) -> Fit {
    let room = if outer.dont_fragment {
        mtu.saturating_sub(headers)
    } else {
        own
    };
    let goes = Fit::Goes {
        dont_fragment: outer.dont_fragment,
    };
    if len <= room {
        return goes;
    }
    match inner.v6 {
        false if inner.dont_fragment => Fit::TooBig(room),
        true if room >= ipv6::MIN_MTU => Fit::TooBig(room),
        _ => goes,
    }
}

/// [`fits_v4`] as `sit` has it for IPv6 packets: they are cut rather than
/// refused where less gets through than every IPv6 link takes.
pub fn fits_sit(outer: &Outer, len: usize, mtu: usize, headers: usize) -> Fit {
    if !outer.dont_fragment {
        return Fit::Goes {
            dont_fragment: false,
        };
    }
    let room = mtu.saturating_sub(headers);
    if room < LEAST_V4 {
        return Fit::Never;
    }
    let dont_fragment = room >= ipv6::MIN_MTU;
    let room = room.max(ipv6::MIN_MTU);
    if len > room {
        return Fit::TooBig(room);
    }
    Fit::Goes { dont_fragment }
}

/// The same for an IPv6 packet around, which is cut only when it would have
/// to be for the least that a sender is told. `v6` says what is inside.
pub fn fits_v6(v6: bool, len: usize, mtu: usize, headers: usize) -> Fit {
    let least = if v6 { ipv6::MIN_MTU } else { LEAST_V4 };
    let room = mtu.saturating_sub(headers).max(least);
    if len > room {
        return Fit::TooBig(room);
    }
    Fit::Goes {
        dont_fragment: false,
    }
}

/// The MTU that a new tunnel gets, over a link of `mtu` with `headers` around
/// each packet.
pub fn own_mtu(v6: bool, mtu: usize, headers: usize) -> usize {
    let least = if v6 { ipv6::MIN_MTU } else { LEAST_V4 };
    mtu.saturating_sub(headers).max(least)
}

/// What a tunnel over IPv6 can do between two addresses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Abilities {
    pub sends: bool,
    pub receives: bool,
    /// One of them is only known of each packet.
    pub open: bool,
}

/// What a tunnel from `local` to `remote` can do, which is `bound` to an
/// interface or not: link-local addresses mean nothing without one.
pub fn abilities(local: IpAddr, remote: IpAddr, bound: bool) -> Abilities {
    if local.is_unspecified() || remote.is_unspecified() {
        return Abilities {
            open: true,
            ..Abilities::default()
        };
    }
    let near = |end: IpAddr| matches!(end, IpAddr::V6(v6) if v6.is_unicast_link_local());
    if local.is_loopback() || remote.is_loopback() || (near(local) || near(remote)) && !bound {
        return Abilities::default();
    }
    Abilities {
        sends: !local.is_multicast(),
        receives: !remote.is_multicast(),
        open: false,
    }
}

/// The header with the encapsulation limit, before a header of `next`.
pub fn emit_limit(next: u8, limit: u8) -> [u8; LIMIT] {
    [next, 0, LIMIT_OPTION, 1, limit, PAD_N, 1, 0]
}

/// Where in the IPv6 packet that starts with `front` its encapsulation limit
/// is, and what it says.
pub fn find_limit(front: &[u8]) -> Option<(usize, u8)> {
    let mut next = *front.get(6)?;
    let mut at = ipv6::HEADER;
    for _ in 0..MOST_OPTIONS {
        let [following, length] = *front.get(at..)?.first_chunk()?;
        let length = match next {
            protocol::HOP_BY_HOP | protocol::ROUTING | protocol::DEST_OPTIONS => {
                (usize::from(length) + 1) * 8
            }
            protocol::AUTH => (usize::from(length) + 2) * 4,
            protocol::FRAGMENT if be16(front.get(at..at + 4)?, 2) & 0xfff8 == 0 => ipv6::FRAGMENT,
            _ => return None,
        };
        let header = front.get(at..at + length)?;
        if next == protocol::DEST_OPTIONS {
            if let Some((option, limit)) = limit_among(header) {
                return Some((at + option, limit));
            }
        }
        next = following;
        at += length;
    }
    None
}

/// The place and value of the limit in a header of options.
fn limit_among(header: &[u8]) -> Option<(usize, u8)> {
    let mut at = 2;
    for _ in 0..MOST_OPTIONS {
        match *header.get(at..)? {
            [LIMIT_OPTION, 1, limit, ..] => return Some((at, limit)),
            [0, ..] => at += 1,
            [_, length, ..] => at += 2 + usize::from(length),
            _ => return None,
        }
    }
    None
}

/// What an ICMP message says of the way of outer packets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Heard {
    Nothing,
    /// They may have this many bytes.
    TooBig(usize),
    /// None gets there.
    Gone,
    /// They passed as many routers as they may.
    Expired,
    /// A packet inside entered too many tunnels.
    TooDeep,
}

/// Makes out the message of `header` that quotes `quote`, an outer packet of
/// this machine.
pub fn hear(header: &icmp::Header, quote: &[u8], v6: bool) -> Heard {
    let rest = u32::from_be_bytes(header.rest);
    if !v6 {
        return match (header.kind, header.code) {
            (v4::DEST_UNREACHABLE, v4::SOURCE_ROUTE_FAILED) => Heard::Nothing,
            (v4::DEST_UNREACHABLE, v4::FRAGMENTATION_NEEDED) => {
                Heard::TooBig((rest & 0xffff) as usize)
            }
            (v4::DEST_UNREACHABLE, _) => Heard::Gone,
            (v4::TIME_EXCEEDED, 0) => Heard::Expired,
            _ => Heard::Nothing,
        };
    }
    match (header.kind, header.code) {
        (v6::DEST_UNREACHABLE, _) => Heard::Gone,
        (v6::PACKET_TOO_BIG, _) => Heard::TooBig(rest as usize),
        (v6::TIME_EXCEEDED, 0) => Heard::Expired,
        (v6::PARAMETER_PROBLEM, 0) => match find_limit(quote) {
            Some((at, 0)) if at + 2 == rest as usize => Heard::TooDeep,
            _ => Heard::Nothing,
        },
        _ => Heard::Nothing,
    }
}

/// Where in an IPv6 address the IPv4 one of a tunnel's end is, for a tunnel
/// with many: RFC 5969, or RFC 3056 unless something else is set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Embedding {
    prefix: Ipv6Addr,
    prefix_len: u8,
    /// What all the ends have in common, which the IPv6 addresses lack.
    relay: Ipv4Addr,
    relay_len: u8,
}

impl Default for Embedding {
    fn default() -> Self {
        Embedding {
            prefix: Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0),
            prefix_len: 16,
            relay: Ipv4Addr::UNSPECIFIED,
            relay_len: 0,
        }
    }
}

impl Embedding {
    /// `None` if more bits are set than the lengths say, or the IPv4 address
    /// goes beyond the network part.
    pub fn new(
        prefix: Ipv6Addr,
        prefix_len: u16,
        relay: Ipv4Addr,
        relay_len: u16,
    ) -> Option<Embedding> {
        let own = 32u16.checked_sub(relay_len)?;
        if prefix_len.checked_add(own)? > 64 {
            return None;
        }
        let beyond = prefix.to_bits().checked_shl(prefix_len.into());
        let relay_beyond = relay.to_bits().checked_shl(relay_len.into());
        if beyond.is_some_and(|bits| bits != 0) || relay_beyond.is_some_and(|bits| bits != 0) {
            return None;
        }
        Some(Embedding {
            prefix,
            prefix_len: prefix_len as u8,
            relay,
            relay_len: relay_len as u8,
        })
    }

    pub fn prefix(&self) -> (Ipv6Addr, u16) {
        (self.prefix, self.prefix_len.into())
    }

    pub fn relay(&self) -> (Ipv4Addr, u16) {
        (self.relay, self.relay_len.into())
    }

    /// The end that `address` is behind, if it has the prefix.
    pub fn find(&self, address: Ipv6Addr) -> Option<Ipv4Addr> {
        let prefix_len = u32::from(self.prefix_len);
        let bits = address.to_bits();
        let differs = (bits ^ self.prefix.to_bits()).checked_shr(128 - prefix_len);
        if differs.is_some_and(|bits| bits != 0) {
            return None;
        }
        // At most 32 of the 128 bits, which may be none.
        let own = 32 - u32::from(self.relay_len);
        let own = (bits << prefix_len).checked_shr(128 - own).unwrap_or(0);
        Some(Ipv4Addr::from_bits(self.relay.to_bits() | own as u32))
    }

    /// Whether `address` names another end than `end`, whose packet it is in.
    pub fn is_spoofed(&self, address: Ipv6Addr, end: Ipv4Addr) -> bool {
        self.find(address).is_some_and(|named| named != end)
    }

    /// Whether two addresses are behind the same end.
    pub fn is_same_site(&self, one: Ipv6Addr, other: Ipv6Addr) -> bool {
        let len = u32::from(self.prefix_len) + 32 - u32::from(self.relay_len);
        let differ = (one.to_bits() ^ other.to_bits()).checked_shr(128 - len);
        differ.is_none_or(|bits| bits == 0)
    }
}

/// The IPv4 address that an IPv4-compatible one, RFC 4291 section 2.5.5.1,
/// stands for.
pub fn compatible(address: Ipv6Addr) -> Option<Ipv4Addr> {
    let bits = u32::try_from(address.to_bits()).ok()?;
    (bits > 1).then(|| Ipv4Addr::from_bits(bits))
}

/// Which tunnels are looked at for a packet: each sort has its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Sort {
    /// IPv4 in IPv4.
    Ipip,
    /// IPv6 in IPv4.
    Sit,
    /// Either in IPv6.
    Ip6,
    /// Packets, or frames, behind a GRE header, over either.
    Gre,
    GreFrames,
}

/// What a tunnel says of the packets that are its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ends {
    pub sort: Sort,
    /// The addresses of the outer packets, unspecified for any.
    pub remote: IpAddr,
    pub local: IpAddr,
    /// The GRE key.
    pub key: Option<u32>,
    /// The interface they come by, or zero.
    pub link: u32,
}

/// The [`Ends`] of a tunnel to a group, in the order that finds one by the
/// key and the interface at once, whatever address it sends from.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Grouped {
    sort: Sort,
    group: IpAddr,
    key: Option<u32>,
    link: u32,
    local: IpAddr,
}

/// The tunnels of a machine by their ends. A packet is looked for among those
/// that are up, so that however many are not, or lead to the same group, it
/// costs no more than a few steps down a tree.
pub struct Table<T> {
    ends: BTreeMap<Ends, T>,
    up: BTreeMap<Ends, T>,
    /// Those of `up` that lead to a group.
    groups: BTreeMap<Grouped, T>,
}

impl<T> Default for Table<T> {
    fn default() -> Self {
        Table {
            ends: BTreeMap::new(),
            up: BTreeMap::new(),
            groups: BTreeMap::new(),
        }
    }
}

fn any(like: IpAddr) -> IpAddr {
    match like {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    }
}

fn last(like: IpAddr) -> IpAddr {
    match like {
        IpAddr::V4(_) => Ipv4Addr::BROADCAST.into(),
        IpAddr::V6(_) => Ipv6Addr::from_bits(u128::MAX).into(),
    }
}

impl Ends {
    fn grouped(&self) -> Option<Grouped> {
        self.remote.is_multicast().then_some(Grouped {
            sort: self.sort,
            group: self.remote,
            key: self.key,
            link: self.link,
            local: self.local,
        })
    }
}

impl<T: Clone> Table<T> {
    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    /// The tunnel with these very ends.
    pub fn get(&self, ends: &Ends) -> Option<&T> {
        self.ends.get(ends)
    }

    /// Adds a tunnel that is down. The ends must be free.
    pub fn insert(&mut self, ends: Ends, tunnel: T) {
        let held = self.ends.insert(ends, tunnel);
        debug_assert!(held.is_none(), "two tunnels have {ends:?}");
    }

    /// Has the tunnel with these ends, if there is one, take packets or take
    /// none.
    pub fn set_up(&mut self, ends: &Ends, is_up: bool) {
        let tunnel = self.ends.get(ends).filter(|_| is_up);
        let Some(tunnel) = tunnel else {
            self.up.remove(ends);
            if let Some(grouped) = ends.grouped() {
                self.groups.remove(&grouped);
            }
            return;
        };
        if self.up.contains_key(ends) {
            return;
        }
        if let Some(grouped) = ends.grouped() {
            self.groups.insert(grouped, tunnel.clone());
        }
        self.up.insert(*ends, tunnel.clone());
    }

    pub fn remove(&mut self, ends: &Ends) -> Option<T> {
        self.set_up(ends, false);
        self.ends.remove(ends)
    }

    /// The tunnels whose ends follow `ends`, or all of them, in their order.
    pub fn after(&self, ends: Option<&Ends>) -> impl Iterator<Item = (&Ends, &T)> {
        let from = ends.map_or(Bound::Unbounded, Bound::Excluded);
        self.ends.range((from, Bound::Unbounded))
    }

    /// One that is bound to one of `links` and leads to the group that
    /// `packet` is for, if it is for one. It takes what comes for that,
    /// whatever address it sends from.
    fn to_group(&self, packet: &Ends, links: &RangeInclusive<u32>) -> Option<&T> {
        let group = packet.local;
        if !group.is_multicast() {
            return None;
        }
        let end = |link: &u32, local| Grouped {
            sort: packet.sort,
            group,
            key: packet.key,
            link: *link,
            local,
        };
        let range = end(links.start(), any(group))..=end(links.end(), last(group));
        let found = self.groups.range(range).next();
        found.map(|(_, tunnel)| tunnel)
    }

    /// The tunnel that a packet from `packet.remote` to `packet.local`, which
    /// came by `packet.link`, belongs to, of those that are up. One that
    /// names both ends goes before those that name one, and one bound to the
    /// interface before all: the number says how far behind it stands, for
    /// who has several tables.
    pub fn find(&self, packet: &Ends) -> Option<(usize, &T)> {
        let (remote, local) = (packet.remote, packet.local);
        let none = any(remote);
        // Which end counts for more is not the same for all.
        let [second, third] = match remote {
            IpAddr::V4(_) => [(remote, none), (none, local)],
            IpAddr::V6(_) => [(none, local), (remote, none)],
        };
        let at = |(remote, local)| {
            Some(Ends {
                remote,
                local,
                ..*packet
            })
        };
        // `None` is for those to a group, which go before those for anything.
        let places = [
            at((remote, local)),
            at(second),
            at(third),
            None,
            at((none, none)),
        ];
        // Those of `sit` keep to their interface.
        let most = if packet.sort == Sort::Sit {
            0
        } else {
            u32::MAX
        };
        let bound = packet.link..=packet.link;
        let mut rank = 0;
        for links in [bound, 0..=most] {
            for place in places {
                let found = match place {
                    Some(ends) => {
                        let end = |link: &u32| Ends {
                            link: *link,
                            ..ends
                        };
                        let range = end(links.start())..=end(links.end());
                        self.up.range(range).next().map(|(_, tunnel)| tunnel)
                    }
                    None => self.to_group(packet, &links),
                };
                if let Some(tunnel) = found {
                    return Some((rank, tunnel));
                }
                rank += 1;
            }
        }
        None
    }
}

/// A GRE header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Gre {
    /// The ethertype of what follows.
    pub protocol: u16,
    pub checksum: bool,
    pub key: Option<u32>,
    pub sequence: Option<u32>,
}

/// The ethertype of a frame behind a GRE header.
pub const FRAME: u16 = 0x6558;
/// The longest GRE header, with everything.
pub const GRE_MOST: usize = 16;
pub const GRE_CHECKSUM: u16 = 0x8000;
pub const GRE_KEY: u16 = 0x2000;
pub const GRE_SEQUENCE: u16 = 0x1000;
/// Source routes, and the version.
pub const GRE_REFUSED: u16 = 0x4007;

impl Gre {
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        let parts = [self.checksum, self.key.is_some(), self.sequence.is_some()];
        4 + 4 * parts.into_iter().filter(|&part| part).count()
    }

    /// Reads the header that `front` starts with. Its checksum is for
    /// [`Gre::verify`].
    pub fn parse(front: &[u8]) -> Result<Gre> {
        if front.len() < 4 {
            return Err(Malformed::Truncated);
        }
        let flags = be16(front, 0);
        if flags & GRE_REFUSED != 0 {
            return Err(Malformed::BadField);
        }
        let mut words = front[4..]
            .as_chunks()
            .0
            .iter()
            .map(|word| u32::from_be_bytes(*word));
        let mut word = |flag| match flags & flag != 0 {
            true => words.next().ok_or(Malformed::Truncated).map(Some),
            false => Ok(None),
        };
        Ok(Gre {
            protocol: be16(front, 2),
            checksum: word(GRE_CHECKSUM)?.is_some(),
            key: word(GRE_KEY)?,
            sequence: word(GRE_SEQUENCE)?,
        })
    }

    /// Whether the checksum over the header and all behind it, whose `sum`
    /// this is, is right.
    pub fn verify(&self, sum: Sum) -> bool {
        !self.checksum || sum.finish() == 0
    }

    /// Writes the header before what has the sum `payload`, and says how long
    /// it is.
    pub fn emit(&self, out: &mut [u8; GRE_MOST], payload: impl FnOnce(&mut Sum)) -> usize {
        let flag = |has: bool, flag| if has { flag } else { 0 };
        let flags = flag(self.checksum, GRE_CHECKSUM)
            | flag(self.key.is_some(), GRE_KEY)
            | flag(self.sequence.is_some(), GRE_SEQUENCE);
        out[..2].copy_from_slice(&flags.to_be_bytes());
        out[2..4].copy_from_slice(&self.protocol.to_be_bytes());
        let mut at = 4;
        let words = [self.checksum.then_some(0), self.key, self.sequence];
        for word in words.into_iter().flatten() {
            out[at..at + 4].copy_from_slice(&word.to_be_bytes());
            at += 4;
        }
        if self.checksum {
            let mut sum = Sum::new();
            sum.add(&out[..at]);
            payload(&mut sum);
            out[4..6].copy_from_slice(&sum.finish().to_be_bytes());
        }
        at
    }
}

/// The key that tunnels are told apart by, of one or of a packet that has
/// `key` or none. Over IPv6 zero is as good as none.
pub fn key(key: Option<u32>, v6: bool) -> Option<u32> {
    key.filter(|key| !v6 || *key != 0)
}

/// Whether a packet number `sequence` may come when `next` was expected, and
/// what is expected then. One that others overtook is late.
pub fn in_order(next: Option<u32>, sequence: u32) -> Option<u32> {
    let late = next.is_some_and(|next| (sequence.wrapping_sub(next) as i32) < 0);
    (!late).then(|| sequence.wrapping_add(1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checksum;
    use alloc::{vec, vec::Vec};

    fn v4(class: u8, ttl: u8, dont_fragment: bool) -> Vec<u8> {
        let mut bytes = vec![0; ipv4::HEADER];
        ipv4::Header {
            tos: class,
            header_len: ipv4::HEADER,
            total_len: ipv4::HEADER,
            id: 0x4321,
            dont_fragment,
            more_fragments: false,
            fragment_offset: 0,
            ttl,
            protocol: protocol::UDP,
            src: Ipv4Addr::new(192, 0, 2, 1),
            dst: Ipv4Addr::new(192, 0, 2, 2),
        }
        .emit(&mut bytes);
        bytes
    }

    #[test]
    fn a_flow_has_ports_unless_it_is_cut() {
        let ports = |packet: &[u8]| {
            let (from, to) = flow(packet).unwrap();
            (from.port(), to.port())
        };
        let mut packet = v4(0, 64, false);
        assert_eq!(ports(&packet), (0, 0));
        packet.extend([0x12, 0x34, 0, 53, 0, 8, 0, 0]);
        assert_eq!(ports(&packet), (0x1234, 53));
        let (from, to) = flow(&packet).unwrap();
        assert_eq!(from.ip(), IpAddr::from([192, 0, 2, 1]));
        assert_eq!(to.ip(), IpAddr::from([192, 0, 2, 2]));
        // The first of several parts, and a later one.
        packet[6] = 0x20;
        assert_eq!(ports(&packet), (0, 0));
        packet[6..8].copy_from_slice(&[0, 9]);
        assert_eq!(ports(&packet), (0, 0));
        // GRE has no ports.
        packet[6..8].copy_from_slice(&[0, 0]);
        packet[9] = protocol::GRE;
        assert_eq!(ports(&packet), (0, 0));

        assert_eq!(flow(&[]), None);
        assert_eq!(flow(&[0x60; 30]), None);
    }

    #[test]
    fn what_is_behind_udp_shows_in_its_first_byte() {
        assert_eq!(protocol_behind_udp(0x45), protocol::IPIP);
        assert_eq!(protocol_behind_udp(0x60), protocol::IPV6);
        for gre in [0x00, 0x80, 0x20, 0x10, 0xb0] {
            assert_eq!(protocol_behind_udp(gre), protocol::GRE);
        }
    }

    #[test]
    fn ends_say_what_a_tunnel_can_do() {
        let able = |local: &str, remote: &str, bound| {
            let able = abilities(local.parse().unwrap(), remote.parse().unwrap(), bound);
            (able.sends, able.receives, able.open)
        };
        assert_eq!(able("fd00::1", "fd00::2", false), (true, true, false));
        assert_eq!(able("fd00::1", "ff05::2", false), (true, false, false));
        assert_eq!(able("fd00::1", "::", false), (false, false, true));
        assert_eq!(able("::", "fd00::2", false), (false, false, true));
        assert_eq!(able("::1", "fd00::2", false), (false, false, false));
        assert_eq!(able("fe80::1", "fe80::2", false), (false, false, false));
        assert_eq!(able("fe80::1", "fe80::2", true), (true, true, false));
    }

    #[test]
    fn an_address_names_the_end_it_is_behind() {
        let at = |text: &str| text.parse::<Ipv6Addr>().unwrap();
        let end = |a, b, c, d| Some(Ipv4Addr::new(a, b, c, d));
        let usual = Embedding::default();
        assert_eq!(usual.find(at("2002:c000:201::1")), end(192, 0, 2, 1));
        assert_eq!(usual.find(at("2001:c000:201::1")), None);
        assert!(usual.is_spoofed(at("2002:c000:201::1"), Ipv4Addr::new(192, 0, 2, 2)));
        assert!(!usual.is_spoofed(at("2002:c000:201::1"), Ipv4Addr::new(192, 0, 2, 1)));
        assert!(!usual.is_spoofed(at("2001:db8::1"), Ipv4Addr::new(192, 0, 2, 2)));
        assert!(usual.is_same_site(at("2002:c000:201::1"), at("2002:c000:201:5::9")));
        assert!(!usual.is_same_site(at("2002:c000:201::1"), at("2002:c000:202::1")));

        // The first ten bits are the same for all ends and left out.
        let net = Ipv4Addr::new(10, 64, 0, 0);
        let rapid = Embedding::new(at("2001:db8:8000::"), 33, net, 10).unwrap();
        let bits = (0x2001_0db8_8000u128 << 80) | (0x0a_0102_u128 << 73);
        assert_eq!(rapid.find(Ipv6Addr::from_bits(bits)), end(10, 74, 1, 2));
        assert_eq!(rapid.find(at("2001:db8::")), None);

        // One end for all, and any address.
        let one = Ipv4Addr::new(192, 0, 2, 9);
        let all = Embedding::new(at("::"), 0, one, 32).unwrap();
        assert_eq!(all.find(at("2001:db8::1")), Some(one));
        assert!(all.is_same_site(at("::1"), at("ff00::1")));
    }

    #[test]
    fn an_embedding_has_no_bits_to_spare() {
        let at = |text: &str| text.parse::<Ipv6Addr>().unwrap();
        let none = Ipv4Addr::UNSPECIFIED;
        assert!(Embedding::new(at("2001:db8::"), 32, none, 0).is_some());
        assert!(Embedding::new(at("2001:db8::"), 33, none, 0).is_none());
        assert!(Embedding::new(at("2001:db8::1"), 32, none, 0).is_none());
        assert!(Embedding::new(at("2001:db8::"), 32, none, 33).is_none());
        assert!(Embedding::new(at("2001:db8::"), u16::MAX, none, 0).is_none());
        let relay = Ipv4Addr::new(10, 1, 0, 0);
        assert!(Embedding::new(at("2001:db8::"), 32, relay, 8).is_none());
        assert!(Embedding::new(at("2001:db8::"), 32, relay, 16).is_some());
    }

    #[test]
    fn a_compatible_address_is_one_of_ipv4() {
        let at = |text: &str| compatible(text.parse().unwrap());
        assert_eq!(at("::192.0.2.1"), Some(Ipv4Addr::new(192, 0, 2, 1)));
        for other in ["::", "::1", "::ffff:192.0.2.1", "2001:db8::1"] {
            assert_eq!(at(other), None);
        }
    }

    fn v6(class: u8, flow_label: u32) -> Vec<u8> {
        let mut bytes = vec![0; ipv6::HEADER];
        ipv6::Header {
            traffic_class: class,
            flow_label,
            payload_len: 0,
            hop_limit: 9,
            src: Ipv6Addr::LOCALHOST,
            dst: Ipv6Addr::LOCALHOST,
            protocol: protocol::NO_NEXT,
            upper_offset: ipv6::HEADER,
            fragmented: false,
        }
        .emit(&mut bytes);
        bytes
    }

    fn wrapping() -> Wrapping {
        Wrapping {
            ttl: 0,
            class: Given::default(),
            flow_label: Given::default(),
            dont_fragment: false,
            ignore_df: false,
            limit: None,
        }
    }

    #[test]
    fn headers_are_read() {
        let inner = Inner::read(&v4(0xb9, 7, true)).unwrap();
        assert_eq!((inner.class, inner.ttl), (0xb9, 7));
        assert!(inner.dont_fragment && !inner.v6);
        assert_eq!(inner.dst, IpAddr::from([192, 0, 2, 2]));
        assert_eq!(inner.protocol(), protocol::IPIP);
        let inner = Inner::read(&v6(0xb9, 0xf_1234)).unwrap();
        assert_eq!((inner.class, inner.ttl), (0xb9, 9));
        assert_eq!(inner.flow_label, 0xf_1234);
        assert_eq!(inner.protocol(), protocol::IPV6);
        assert_eq!(Inner::read(&v4(0, 1, false)[..19]), None);
        assert_eq!(Inner::read(&v6(0, 0)[..39]), None);
        assert_eq!(Inner::read(&[0x50; 64]), None);
        assert_eq!(Inner::read(&[]), None);
    }

    #[test]
    fn congestion_passes_through() {
        assert_eq!(
            [0, 1, 2, 3].map(|ecn| enter_class(0xb8, ecn)),
            [0xb8, 0xb9, 0xba, 0xba]
        );
        assert_eq!(enter_class(0x03, 0xb8), 0);
        // What Linux makes of an outer mark, by row, and an inner one.
        let gives = [[0, 1, 2, 3], [0, 1, 1, 3], [0, 1, 2, 3], [9, 3, 3, 3]];
        for outer in 0..4u8 {
            for inner in 0..4u8 {
                let expected = gives[usize::from(outer)][usize::from(inner)];
                for mut packet in [v4(0xb8 | inner, 64, false), v6(0xb8 | inner, 0xf_ffff)] {
                    let passes = leave_class(0x40 | outer, &mut packet);
                    assert_eq!(passes, expected != 9);
                    if !passes {
                        continue;
                    }
                    let read = Inner::read(&packet).unwrap();
                    assert_eq!(read.class, 0xb8 | expected);
                    if read.v6 {
                        assert_eq!(read.flow_label, 0xf_ffff);
                    } else {
                        assert_eq!(checksum::of(&packet), 0);
                    }
                }
            }
        }
    }

    #[test]
    fn class_is_copied_without_its_marks() {
        for class in 0..=255u8 {
            let mut packet = v4(0x01, 64, false);
            copy_class(class, &mut packet);
            assert_eq!(Inner::read(&packet).unwrap().class, class & 0xfc | 1);
            assert_eq!(checksum::of(&packet), 0);
        }
    }

    #[test]
    fn outer_header_takes_what_it_is_to() {
        let inner = Inner::read(&v4(0x28, 7, true)).unwrap();
        let outer = wrapping().outer(Some(&inner));
        assert_eq!((outer.ttl, outer.class), (Some(7), 0));
        assert!(outer.dont_fragment);
        let own = Wrapping {
            ttl: 3,
            class: Given {
                value: 0,
                inherit: true,
            },
            ignore_df: true,
            ..wrapping()
        };
        let outer = own.outer(Some(&inner));
        assert_eq!((outer.ttl, outer.class), (Some(3), 0x28));
        assert!(!outer.dont_fragment);
        // A frame of another protocol has nothing to give.
        let outer = wrapping().outer(None);
        assert_eq!((outer.ttl, outer.class), (None, 0));
        // IPv6 is not cut by routers, but the packet around it may be.
        let inner = Inner::read(&v6(0, 5)).unwrap();
        assert!(!wrapping().outer(Some(&inner)).dont_fragment);
    }

    #[test]
    fn what_does_not_fit_is_told_what_would() {
        let whole = Inner::read(&v4(0, 64, true)).unwrap();
        let loose = Inner::read(&v4(0, 64, false)).unwrap();
        let six = Inner::read(&v6(0, 0)).unwrap();
        let strict = Wrapping {
            dont_fragment: true,
            ..wrapping()
        };
        let fits = |own: &Wrapping, inner, len, mtu| {
            fits_v4(&own.outer(Some(inner)), inner, len, mtu, 20, 1480)
        };
        let goes = |dont_fragment| Fit::Goes { dont_fragment };
        assert_eq!(fits(&strict, &whole, 1480, 1500), goes(true));
        assert_eq!(fits(&strict, &whole, 1481, 1500), Fit::TooBig(1480));
        assert_eq!(fits(&strict, &whole, 1000, 600), Fit::TooBig(580));
        assert_eq!(fits(&strict, &loose, 1000, 600), goes(true));
        // The packet inside asks for it.
        assert_eq!(fits(&wrapping(), &whole, 1000, 600), Fit::TooBig(580));
        assert_eq!(fits(&wrapping(), &loose, 1000, 600), goes(false));
        assert_eq!(fits(&strict, &six, 1400, 1400), Fit::TooBig(1380));
        assert_eq!(fits(&strict, &six, 1280, 1200), goes(true));

        let (strict, loose) = (strict.outer(Some(&six)), wrapping().outer(Some(&six)));
        assert_eq!(fits_sit(&strict, 1480, 1500, 20), goes(true));
        assert_eq!(fits_sit(&strict, 1481, 1500, 20), Fit::TooBig(1480));
        assert_eq!(fits_sit(&strict, 1280, 1200, 20), goes(false));
        assert_eq!(fits_sit(&strict, 1281, 1200, 20), Fit::TooBig(1280));
        assert_eq!(fits_sit(&strict, 40, 80, 20), Fit::Never);
        assert_eq!(fits_sit(&loose, 4000, 80, 20), goes(false));

        assert_eq!(fits_v6(true, 1452, 1500, 48), goes(false));
        assert_eq!(fits_v6(true, 1453, 1500, 48), Fit::TooBig(1452));
        assert_eq!(fits_v6(true, 1280, 1280, 48), goes(false));
        assert_eq!(fits_v6(false, 1280, 1280, 48), Fit::TooBig(1232));
        assert_eq!(own_mtu(true, 1280, 48), 1280);
        assert_eq!(own_mtu(false, 1500, 20), 1480);
    }

    #[test]
    fn limit_is_found_where_it_is() {
        let with = |options: &[u8]| {
            let mut packet = v6(0, 0);
            packet[6] = protocol::DEST_OPTIONS;
            packet.extend_from_slice(options);
            packet
        };
        let packet = with(&emit_limit(protocol::IPV6, 4));
        assert_eq!(find_limit(&packet), Some((42, 4)));
        for len in 0..packet.len() {
            assert_eq!(find_limit(&packet[..len]), None);
        }
        // Padding of both kinds before it, and a header before its own.
        let packet = with(&[
            protocol::DEST_OPTIONS,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            41,
            0,
            1,
            0,
            0,
            4,
            1,
            9,
        ]);
        assert_eq!(find_limit(&packet), Some((53, 9)));
        assert_eq!(find_limit(&with(&[41, 0, 4, 2, 0, 0, 0, 0])), None);
        // Headers without end.
        assert_eq!(
            find_limit(&with(
                &[protocol::DEST_OPTIONS, 0, 0, 0, 0, 0, 0, 0].repeat(100)
            )),
            None
        );
    }

    #[test]
    fn messages_about_the_way() {
        let header = |kind, code, rest: u32| icmp::Header {
            kind,
            code,
            checksum: 0,
            rest: rest.to_be_bytes(),
        };
        assert_eq!(hear(&header(3, 4, 1400), &[], false), Heard::TooBig(1400));
        assert_eq!(hear(&header(3, 1, 0), &[], false), Heard::Gone);
        assert_eq!(hear(&header(3, 5, 0), &[], false), Heard::Nothing);
        assert_eq!(hear(&header(11, 0, 0), &[], false), Heard::Expired);
        assert_eq!(hear(&header(11, 1, 0), &[], false), Heard::Nothing);
        assert_eq!(hear(&header(12, 0, 0), &[], false), Heard::Nothing);
        assert_eq!(hear(&header(2, 0, 1300), &[], true), Heard::TooBig(1300));
        assert_eq!(hear(&header(1, 3, 0), &[], true), Heard::Gone);
        let mut quote = v6(0, 0);
        quote[6] = protocol::DEST_OPTIONS;
        quote.extend_from_slice(&emit_limit(protocol::IPV6, 0));
        assert_eq!(hear(&header(4, 0, 44), &quote, true), Heard::TooDeep);
        assert_eq!(hear(&header(4, 0, 43), &quote, true), Heard::Nothing);
        quote[44] = 1;
        assert_eq!(hear(&header(4, 0, 44), &quote, true), Heard::Nothing);
    }

    const ANY: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);

    fn ends(remote: IpAddr, local: IpAddr, link: u32) -> Ends {
        Ends {
            sort: Sort::Ipip,
            remote,
            local,
            link,
            key: None,
        }
    }

    #[test]
    fn closest_tunnel_takes_the_packet() {
        let (here, there) = (IpAddr::from([10, 0, 0, 1]), IpAddr::from([10, 0, 0, 2]));
        let mut table = Table::default();
        let all = [
            (ends(ANY, ANY, 0), "any"),
            (ends(ANY, here, 0), "local"),
            (ends(there, ANY, 0), "remote"),
            (ends(there, here, 0), "both"),
            (ends(there, here, 5), "link"),
        ];
        for (ends, name) in &all {
            assert_eq!(table.get(ends), None);
            table.insert(*ends, *name);
            assert_eq!(table.get(ends), Some(name));
            table.set_up(ends, true);
        }
        let other = IpAddr::from([10, 0, 0, 9]);
        let find = |table: &Table<&'static str>, remote, local, link| {
            let found = table.find(&ends(remote, local, link));
            found.map(|(_, name)| *name)
        };
        assert_eq!(find(&table, there, here, 5), Some("link"));
        assert_eq!(find(&table, there, here, 0), Some("both"));
        assert_eq!(find(&table, there, here, 7), Some("both"));
        assert_eq!(table.remove(&all[3].0), Some("both"));
        // Bound elsewhere, but its ends are right.
        assert_eq!(find(&table, there, here, 7), Some("link"));
        assert_eq!(find(&table, there, other, 7), Some("remote"));
        assert_eq!(find(&table, other, here, 7), Some("local"));
        assert_eq!(find(&table, other, other, 7), Some("any"));
        // Those that are down are passed over.
        for at in [1, 2, 4] {
            table.set_up(&all[at].0, false);
        }
        assert_eq!(find(&table, there, here, 5), Some("any"));
        table.set_up(&all[1].0, true);
        assert_eq!(find(&table, there, here, 5), Some("local"));
        let six = IpAddr::from(Ipv6Addr::LOCALHOST);
        assert_eq!(find(&table, six, six, 0), None);
        for (ends, _) in &all {
            table.remove(ends);
        }
        assert!(table.is_empty());
    }

    #[test]
    fn sit_keeps_to_its_link() {
        let (here, there) = (IpAddr::from([10, 0, 0, 1]), IpAddr::from([10, 0, 0, 2]));
        let sit = |link| Ends {
            sort: Sort::Sit,
            ..ends(there, here, link)
        };
        let mut table = Table::default();
        table.insert(sit(5), 5);
        table.set_up(&sit(5), true);
        assert_eq!(table.find(&sit(6)), None);
        assert_eq!(table.find(&sit(5)), Some((0, &5)));
        table.insert(sit(0), 0);
        table.set_up(&sit(0), true);
        assert_eq!(table.find(&sit(6)), Some((5, &0)));
    }

    #[test]
    fn group_and_key_tell_tunnels_apart() {
        let group = IpAddr::from([239, 1, 1, 1]);
        let sender = IpAddr::from([10, 0, 0, 2]);
        let gre = |remote, local, key| Ends {
            sort: Sort::GreFrames,
            key,
            ..ends(remote, local, 0)
        };
        let mut table = Table::default();
        let keyed = gre(group, ANY, Some(1));
        let bound = Ends { link: 7, ..keyed };
        let from = gre(group, IpAddr::from([10, 0, 0, 1]), None);
        for (ends, number) in [(keyed, 1), (from, 2), (bound, 3)] {
            table.insert(ends, number);
            table.set_up(&ends, true);
        }
        let find = |table: &Table<i32>, key, link| {
            let packet = gre(sender, group, key);
            let found = table.find(&Ends { link, ..packet });
            found.map(|(_, number)| *number)
        };
        assert_eq!(find(&table, Some(1), 0), Some(1));
        assert_eq!(find(&table, Some(1), 7), Some(3));
        assert_eq!(find(&table, None, 7), Some(2));
        assert_eq!(find(&table, Some(3), 0), None);
        table.set_up(&keyed, false);
        assert_eq!(find(&table, Some(1), 0), Some(3));
        table.remove(&bound);
        assert_eq!(find(&table, Some(1), 0), None);
        let left: Vec<_> = table.after(None).map(|(_, number)| *number).collect();
        assert_eq!(left, [1, 2]);
        assert_eq!(table.after(Some(&keyed)).count(), 1);
    }

    #[test]
    fn gre_round_trip() {
        let payload = [7u8; 33];
        for parts in 0..8u8 {
            let gre = Gre {
                protocol: FRAME,
                checksum: parts & 1 != 0,
                key: (parts & 2 != 0).then_some(0xdead_beef),
                sequence: (parts & 4 != 0).then_some(9),
            };
            let mut out = [0; GRE_MOST];
            let len = gre.emit(&mut out, |sum| sum.add(&payload));
            assert_eq!(len, gre.len());
            assert_eq!(Gre::parse(&out[..len]), Ok(gre));
            assert_eq!(Gre::parse(&out[..len - 1]), Err(Malformed::Truncated));
            let mut sum = Sum::new();
            sum.add(&out[..len]);
            sum.add(&payload);
            assert!(gre.verify(sum));
            sum.add(&[1, 0]);
            assert_eq!(gre.verify(sum), !gre.checksum);
        }
        for flags in [0x4000u16, 1] {
            let [a, b] = flags.to_be_bytes();
            assert_eq!(
                Gre::parse(&[a, b, 8, 0, 0, 0, 0, 0]),
                Err(Malformed::BadField)
            );
        }
    }

    #[test]
    fn late_packets_are_told_from_the_next() {
        assert_eq!(in_order(None, 5), Some(6));
        assert_eq!(in_order(Some(6), 6), Some(7));
        assert_eq!(in_order(Some(6), 9), Some(10));
        assert_eq!(in_order(Some(6), 5), None);
        assert_eq!(in_order(Some(0), u32::MAX), None);
        assert_eq!(in_order(Some(u32::MAX), u32::MAX), Some(0));
    }
}
