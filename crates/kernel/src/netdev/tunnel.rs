//! Tunnels: interfaces whose packets go to another machine inside others.
//!
//! What is sent by one gets a header in front and is a packet of this machine
//! from there on, [`outer`] has its way. What comes for one is handed over by
//! the input path of IP, loses the header and arrives like a packet from a
//! wire. Both are hops of the [`backlog`], so that no number of tunnels in
//! each other runs out of stack, and one who sends a packet that was wrapped
//! a thousand times gets no more of the CPU than others do.
//!
//! A super-segment stays one packet, and a checksum that is missing stays so,
//! until an interface is to send the outer packet that cannot do it: see
//! [`Packet::inner`]. The tunnel does both itself where the header it puts in
//! front would be another for each piece, where a router may cut the pieces
//! further, and for a packet that another tunnel sent.

use alloc::sync::{Arc, Weak};
use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};

use abi::Errno;
use net::{
    bytes::{Checksum, View},
    checksum::Sum,
    conf::V6,
    gso,
    icmp::{Error, Quoted},
    ip::{self, Datagram},
    route::{Flow, Kind as RouteKind},
    slaac,
    tunnel::{self, Abilities, Embedding, Ends, Fit, Heard, Inner, Outer, Sort, Wrapping},
    wire::{
        ethernet::{self, ethertype, Header, Mac},
        ipv4, ipv6, protocol, udp,
    },
    Packet,
};
use spin::Once;

use super::{
    backlog, config::Link, flags, Count, Device, Frame, Interface, Kind, Offloads, Port, What,
    ETHERNET_MTU, MIN_MTU,
};
use crate::{
    inet::{
        self,
        errors::Report,
        outer::{self, Way},
        Meta, Queue,
    },
    namespace::Net,
    sync::{IrqSpinLock, Published},
    time::{self, Instant},
};

/// The longest packets that go into a tunnel with their headers, as Linux
/// has it: `IP_MAX_MTU` and `IP6_MAX_MTU`.
const MAX_MTU: usize = 65520;
const MAX_MTU_V6: usize = 65535 + ipv6::HEADER;

/// How many tunnels a packet may enter on its way through this machine. A
/// packet that is routed back into the tunnel it is from, by way of another
/// one, would go on for ever.
pub(super) const MOST_NESTED: u8 = 5;

/// How long a tunnel tells who sends that its other end cannot be reached,
/// after a router said so.
const LOSS_LASTS: Duration = Duration::from_secs(30);

/// The most bytes at the front of a packet that headers are read from.
const FRONT: usize = net::bytes::HEAD;

/// What `ip link` calls the kinds of tunnels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flavor {
    /// IPv4 in IPv4.
    Ipip,
    /// IPv6 in IPv4, RFC 4213.
    Sit,
    /// Either in IPv6, RFC 2473.
    Ip6tnl,
    /// Packets of any kind behind a header of GRE, RFC 2784, in IPv4 and in
    /// IPv6.
    Gre,
    Ip6gre,
    /// Ethernet frames behind one.
    Gretap,
    Ip6gretap,
}

impl Flavor {
    pub const ALL: [Flavor; 7] = [
        Flavor::Ipip,
        Flavor::Sit,
        Flavor::Ip6tnl,
        Flavor::Gre,
        Flavor::Ip6gre,
        Flavor::Gretap,
        Flavor::Ip6gretap,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Flavor::Ipip => "ipip",
            Flavor::Sit => "sit",
            Flavor::Ip6tnl => "ip6tnl",
            Flavor::Gre => "gre",
            Flavor::Ip6gre => "ip6gre",
            Flavor::Gretap => "gretap",
            Flavor::Ip6gretap => "ip6gretap",
        }
    }

    /// The name of an interface that is given none.
    pub fn pattern(self) -> &'static [u8] {
        match self {
            Flavor::Ipip => b"ipip%d",
            Flavor::Sit => b"sit%d",
            Flavor::Ip6tnl => b"ip6tnl%d",
            Flavor::Gre => b"gre%d",
            Flavor::Ip6gre => b"ip6gre%d",
            Flavor::Gretap => b"gretap%d",
            Flavor::Ip6gretap => b"ip6gretap%d",
        }
    }

    pub fn sort(self) -> Sort {
        match self {
            Flavor::Ipip => Sort::Ipip,
            Flavor::Sit => Sort::Sit,
            Flavor::Ip6tnl => Sort::Ip6,
            Flavor::Gre | Flavor::Ip6gre => Sort::Gre,
            Flavor::Gretap | Flavor::Ip6gretap => Sort::GreFrames,
        }
    }

    /// The `ARPHRD_*` hardware type.
    fn hardware_type(self) -> u16 {
        match self {
            Flavor::Ipip => 768,
            Flavor::Sit => 776,
            Flavor::Ip6tnl => 769,
            Flavor::Gre => 778,
            Flavor::Ip6gre => 823,
            Flavor::Gretap | Flavor::Ip6gretap => 1,
        }
    }

    /// The protocol it carries unless something else is asked for, zero for
    /// all that it can.
    pub fn usual_protocol(self) -> u8 {
        match self {
            Flavor::Ipip => protocol::IPIP,
            Flavor::Sit => protocol::IPV6,
            _ => 0,
        }
    }

    /// Whether its outer packets are of IPv6.
    pub fn is_over_v6(self) -> bool {
        matches!(self, Flavor::Ip6tnl | Flavor::Ip6gre | Flavor::Ip6gretap)
    }

    /// Whether what it carries is behind a header of GRE.
    pub fn is_gre(self) -> bool {
        matches!(self.sort(), Sort::Gre | Sort::GreFrames)
    }

    /// Whether frames go in, and not the packets in them.
    pub fn carries_frames(self) -> bool {
        self.sort() == Sort::GreFrames
    }

    /// The TTL of the outer packets of one that is told none, zero for that
    /// of the packet inside.
    pub fn usual_ttl(self) -> u8 {
        match self {
            Flavor::Sit => 64,
            _ => 0,
        }
    }
}

/// What can be set of a tunnel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    pub ends: Ends,
    pub wrapping: Wrapping,
    /// The mark that the route of the outer packets is chosen by.
    pub mark: u32,
    /// The protocol number of what goes in, zero for all that can.
    pub protocol: u8,
    /// Which other end an IPv6 address is behind, for a tunnel with many.
    pub embedding: Embedding,
    /// The [`ip6_flags`] that `wrapping` has no place for.
    pub flags: u32,
    pub gre: Gre,
    pub udp: Udp,
}

/// The header of UDP between the outer one and what is behind that, for
/// machines on the way that spread or pass nothing else: `ip link add ... encap
/// fou`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Udp {
    /// `TUNNEL_ENCAP_*`: whether there is one.
    pub kind: u16,
    /// Zero for one that each connection has of its own.
    pub source: u16,
    pub destination: u16,
    /// `TUNNEL_ENCAP_FLAG_*`
    pub flags: u16,
}

impl Udp {
    /// The packet follows the header at once, `TUNNEL_ENCAP_FOU`.
    pub const DIRECT: u16 = 1;
    /// It follows a header of its own, `TUNNEL_ENCAP_GUE`.
    pub const GUE: u16 = 2;
    /// It has a checksum, over IPv4 and over IPv6.
    const CHECKSUM: u16 = 0x1;
    const CHECKSUM_V6: u16 = 0x2;

    fn is_on(&self) -> bool {
        self.kind != 0
    }

    fn len(&self) -> usize {
        match self.is_on() {
            true => udp::HEADER,
            false => 0,
        }
    }

    /// Whether what goes out is in datagrams with the source and destination
    /// `ports`, or in none for `None`.
    pub fn sends(&self, ports: Option<(u16, u16)>) -> bool {
        match ports {
            None => !self.is_on(),
            Some((source, destination)) => {
                self.is_on()
                    && destination == self.destination
                    && [0, source].contains(&self.source)
            }
        }
    }

    fn is_summed(&self, v6: bool) -> bool {
        self.flags
            & if v6 {
                Self::CHECKSUM_V6
            } else {
                Self::CHECKSUM
            }
            != 0
    }
}

/// What the headers of GRE have, in and out: flags of [`net::tunnel`], and
/// the keys that count if those say so.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Gre {
    pub flags_in: u16,
    pub flags_out: u16,
    pub key_in: u32,
    pub key_out: u32,
}

impl Gre {
    /// Whether the headers of two packets that are alike differ.
    fn differs(&self) -> bool {
        self.flags_out & (tunnel::GRE_CHECKSUM | tunnel::GRE_SEQUENCE) != 0
    }

    /// The header of a packet that has something of the ethertype `protocol`
    /// inside, with the number `sequence` if those are numbered.
    fn header(&self, protocol: u16, sequence: u32) -> tunnel::Gre {
        let has = |flag| self.flags_out & flag != 0;
        tunnel::Gre {
            protocol,
            checksum: has(tunnel::GRE_CHECKSUM),
            key: has(tunnel::GRE_KEY).then_some(self.key_out),
            sequence: has(tunnel::GRE_SEQUENCE).then_some(sequence),
        }
    }
}

/// `IP6_TNL_F_*` of `IFLA_IPTUN_FLAGS`.
pub mod ip6_flags {
    /// Packets have no encapsulation limit unless the one inside has.
    pub const IGNORE_LIMIT: u32 = 0x1;
    /// The class, the flow label and the mark are those of the packet inside.
    pub const INHERIT_CLASS: u32 = 0x2;
    pub const INHERIT_FLOW_LABEL: u32 = 0x4;
    pub const INHERIT_MARK: u32 = 0x20;
    /// What comes out gets the class of the packet around it.
    pub const COPY_CLASS: u32 = 0x10;
    /// Both ends may be this machine.
    pub const LOCAL_REMOTE: u32 = 0x40;
    /// What the ends can do, which is only told: see
    /// [`net::tunnel::Abilities`].
    pub const SENDS: u32 = 0x1_0000;
    pub const RECEIVES: u32 = 0x2_0000;
    pub const OPEN: u32 = 0x4_0000;
}

impl Settings {
    /// The bytes in front of each packet that has the encapsulation limit
    /// `limit`.
    fn headers(&self, limit: Option<u8>) -> usize {
        let outer = match (self.ends.local, limit) {
            (IpAddr::V4(_), _) => ipv4::HEADER,
            (IpAddr::V6(_), None) => ipv6::HEADER,
            (IpAddr::V6(_), Some(_)) => ipv6::HEADER + tunnel::LIMIT,
        };
        outer + self.udp.len() + self.headers_inside()
    }

    /// Those of them that follow the outer ones.
    fn headers_inside(&self) -> usize {
        match self.ends.sort {
            Sort::Gre => self.gre.header(0, 0).len(),
            Sort::GreFrames => self.gre.header(0, 0).len() + ethernet::HEADER,
            _ => 0,
        }
    }

    fn has(&self, flag: u32) -> bool {
        self.flags & flag != 0
    }

    /// Whether IPv6 goes in, and nothing else, which wants a longer MTU.
    fn is_for_v6(&self) -> bool {
        matches!(self.ends.sort, Sort::Sit) || self.protocol == protocol::IPV6
    }

    /// What a tunnel over IPv6 can do between its ends.
    pub fn abilities(&self) -> Abilities {
        let Ends {
            local,
            remote,
            link,
            ..
        } = self.ends;
        tunnel::abilities(local, remote, link != 0)
    }

    /// The class as it is set and told, for a tunnel over IPv4: the lowest bit
    /// stands for that of the packet inside.
    pub fn class_byte(&self) -> u8 {
        let class = self.wrapping.class;
        class.value | u8::from(class.inherit)
    }

    /// The class and the flow label where a header of IPv6 has them.
    pub fn flow_info(&self) -> u32 {
        u32::from(self.wrapping.class.value) << 20 | self.wrapping.flow_label.value
    }

    /// The [`ip6_flags`] that are set, and what the ends can do.
    pub fn told_flags(&self) -> u32 {
        let able = self.abilities();
        let told = [
            (able.sends, ip6_flags::SENDS),
            (able.receives, ip6_flags::RECEIVES),
            (able.open, ip6_flags::OPEN),
        ];
        let told = told.into_iter().filter(|(able, _)| *able);
        told.fold(self.flags & (ip6_flags::SENDS - 1), |all, (_, flag)| {
            all | flag
        })
    }

    fn takes(&self, protocol: u8) -> bool {
        self.protocol == 0 || self.protocol == protocol
    }

    /// What a packet to `remote` takes its route by, with the mark `mark` of
    /// the one inside.
    fn flow(&self, remote: IpAddr, class: u8, protocol: u8, mark: u32) -> Flow {
        Flow {
            src: Some(self.ends.local).filter(|local| !local.is_unspecified()),
            oif: self.ends.link,
            mark: match self.has(ip6_flags::INHERIT_MARK) {
                true => mark,
                false => self.mark,
            },
            tos: class & !3,
            protocol,
            ..Flow::to(remote)
        }
    }
}

/// How often routers said lately that the other end cannot be reached.
#[derive(Default)]
struct Losses {
    left: u32,
    last: Option<Instant>,
}

pub struct Tunnel {
    own: Once<Weak<Port>>,
    pub flavor: Flavor,
    /// Where the outer packets are sent and arrive.
    pub net: Net,
    settings: Published<Settings>,
    losses: IrqSpinLock<Losses>,
    /// Stands for the MAC address that others make their link-local address
    /// of. It is made up.
    identity: Mac,
    /// The number of the next packet of GRE that goes out, and the one that
    /// is to come next, if they have some.
    sequence_out: AtomicU32,
    sequence_in: IrqSpinLock<Option<u32>>,
}

impl Tunnel {
    pub fn settings(&self) -> Settings {
        let settings = self.settings.get();
        *settings.expect("a tunnel is made with settings")
    }

    /// Takes the tunnel as `settings` say: `EEXIST` if another one has these
    /// ends.
    pub fn change(&self, settings: Settings) -> Result<(), Errno> {
        let port = self.own.get().and_then(Weak::upgrade);
        let port = port.ok_or(Errno::ENODEV)?;
        let mut published = self.settings.lock();
        let held = published.current().map(|held| held.ends);
        let tunnels = &self.net.inet.tunnels;
        // One that is gone from the table is about to be deleted.
        if held.is_none_or(|held| tunnels.get(&held).is_none()) {
            return Err(Errno::ENODEV);
        }
        if held != Some(settings.ends) {
            tunnels.add(settings.ends, &port)?;
        }
        published.publish(settings);
        if let Some(held) = held.filter(|held| *held != settings.ends) {
            tunnels.remove(&held);
        }
        Ok(())
    }

    /// Has the packets for `port`, which is this one's, come here.
    pub(super) fn begin(&self, port: &Arc<Port>) -> Result<(), Errno> {
        self.net.inet.tunnels.add(self.settings().ends, port)
    }

    /// The interface is gone.
    pub(super) fn end(&self) {
        let _settled = self.settings.lock();
        self.net.inet.tunnels.remove(&self.settings().ends);
    }

    pub fn hardware_type(&self) -> u16 {
        self.flavor.hardware_type()
    }

    /// What the link-local address of an interface without a MAC address ends
    /// in, for a tunnel that has something for it.
    pub fn interface_id(&self) -> Option<[u8; 8]> {
        match self.settings().ends.local {
            _ if self.flavor.is_over_v6() => Some(slaac::interface_id(self.identity)),
            IpAddr::V4(local) if self.flavor == Flavor::Gre && !local.is_unspecified() => {
                Some(slaac::interface_id_of_v4(local))
            }
            _ => None,
        }
    }

    /// Whether the IPv6 addresses of the interface of `link`, which is this
    /// one's, are made of those of IPv4.
    pub fn has_addresses_of_ends(&self, link: &Link) -> bool {
        match self.flavor {
            Flavor::Sit => true,
            Flavor::Gre => self.interface_id().is_none() && link.conf6.get(V6::AddrGenMode) == 0,
            _ => false,
        }
    }

    /// The smallest MTU it takes.
    pub fn min_mtu(&self) -> usize {
        match self.settings().is_for_v6() {
            true => ipv6::MIN_MTU,
            false => MIN_MTU,
        }
    }

    /// The flags of an interface that it alone knows of.
    pub fn flags(&self) -> u32 {
        let settings = self.settings();
        let able = settings.abilities();
        let leads = match self.flavor.is_over_v6() {
            true => able.sends && able.receives,
            false => !settings.ends.remote.is_unspecified(),
        };
        flags::NOARP | if leads { flags::POINTOPOINT } else { 0 }
    }

    /// The addresses of the two ends as those of a link, `IFLA_ADDRESS` and
    /// `IFLA_BROADCAST`.
    pub fn addresses(&self) -> [Address; 2] {
        let ends = self.settings().ends;
        [ends.local, ends.remote].map(Address::from)
    }

    /// The MTU that fits the way to the other end.
    pub fn usual_mtu(&self) -> usize {
        let settings = self.settings();
        let config = self.net.config();
        let Ends { remote, link, .. } = settings.ends;
        let class = match settings.wrapping.class.inherit {
            true => 0,
            false => settings.wrapping.class.value,
        };
        let way = (!remote.is_unspecified())
            .then(|| Way::find(&self.net, settings.flow(remote, class, 0, 0)).ok())
            .flatten();
        let below = way.map_or(link, |way| way.interface());
        let mtu = config.link(below).map_or(ETHERNET_MTU, |link| link.mtu);
        let mtu = mtu.min(MAX_MTU);
        let v6 = settings.is_for_v6() || self.flavor.is_over_v6();
        tunnel::own_mtu(v6, mtu, settings.headers(settings.wrapping.limit))
    }

    /// The MTU for `interface`, which is this one's, after a change from the
    /// settings `before`; `None` if that has nothing to do with it.
    pub fn mtu_after(&self, before: &Settings, interface: &Interface) -> Option<usize> {
        let after = self.settings();
        if self.flavor.is_over_v6() {
            return after.abilities().sends.then(|| self.usual_mtu());
        }
        let way = |settings: &Settings| (settings.ends.link, settings.mark);
        if way(before) != way(&after) {
            return Some(self.usual_mtu());
        }
        // Linux does not look at a header of UDP here.
        let [had, has] = [before, &after].map(Settings::headers_inside);
        let mtu = interface.link()?.mtu;
        (had != has).then(|| (mtu + had).saturating_sub(has).max(MIN_MTU))
    }

    /// Whether who sends is to hear that the other end cannot be reached, as
    /// often as a router said so.
    fn is_lost(&self) -> bool {
        let mut losses = self.losses.lock();
        if losses.left == 0 {
            return false;
        }
        let lasts = losses
            .last
            .is_some_and(|last| time::now().saturating_duration_since(last) < LOSS_LASTS);
        losses.left = if lasts { losses.left - 1 } else { 0 };
        lasts
    }

    /// Hears what `report` says of the outer packet of `quoted`, in which
    /// `inside` is. How long one may be is known of the path. The sender of
    /// what was inside is told at once if enough of that came back, and if not
    /// the next one is; for IPv4 in IPv4, and most of what is behind a header
    /// of GRE, it always is the next.
    pub fn returned(&self, quoted: &Quoted, inside: &outer::Inside, report: &Report) {
        let gre = inside.gre.as_ref();
        let settings = self.settings();
        let over_v6 = quoted.dst.is_ipv6();
        let heard = tunnel::hear(&report.header, report.quote, over_v6);
        // The other end takes no packets of GRE.
        let port_unreachable = if over_v6 { 4 } else { 3 };
        if gre.is_some() && heard == Heard::Gone && report.header.code == port_unreachable {
            return;
        }
        let headers = inside.at + gre.map_or(0, tunnel::Gre::len);
        let error = match heard {
            Heard::TooBig(mtu) if over_v6 => {
                let mtu = mtu.saturating_sub(headers).max(ipv6::MIN_MTU);
                let len = report.quote.get(4..6);
                let len = len.map_or(0, |len| usize::from(u16::from_be_bytes([len[0], len[1]])));
                (ipv6::HEADER + len > mtu).then_some(Error::TooBig(mtu))
            }
            Heard::Gone | Heard::Expired | Heard::TooDeep if over_v6 => Some(Error::Host),
            Heard::Gone => Some(Error::Host),
            Heard::Expired => Some(Error::HopLimit),
            _ => None,
        };
        let relays = match gre {
            Some(gre) => !over_v6 && gre.protocol == ethertype::IPV6,
            None => over_v6 || inside.protocol == protocol::IPV6,
        };
        if relays {
            let Some(error) = error else {
                return;
            };
            // Who sent a packet of IPv6 is told of the router on the way.
            let from = match report.from {
                IpAddr::V4(router) => Some(router.to_ipv6_mapped().into()),
                IpAddr::V6(_) => None,
            };
            let port = self.own.get().and_then(Weak::upgrade);
            let inside = report.quote.get(headers..).unwrap_or_default();
            let told = port.is_some_and(|port| outer::relay(&port, inside, error, from));
            if told || over_v6 {
                return;
            }
        }
        let lost = match heard {
            Heard::Gone => true,
            // With the TTL of the packet inside, that one's sender is tracing
            // the way.
            Heard::Expired => over_v6 || settings.wrapping.ttl != 0,
            _ => false,
        };
        if !lost || settings.ends.remote.is_unspecified() {
            return;
        }
        let mut losses = self.losses.lock();
        let now = time::now();
        let recent = losses
            .last
            .is_some_and(|last| now.saturating_duration_since(last) < LOSS_LASTS);
        losses.left = if recent { losses.left + 1 } else { 1 };
        losses.last = Some(now);
    }

    /// The other end for a packet to `dst` that `port` sends, of a tunnel with
    /// many: the one that an IPv6 address has in it, or else the router of
    /// the route or `dst` itself.
    fn next(&self, port: &Port, settings: &Settings, dst: IpAddr) -> Option<IpAddr> {
        let over_v6 = self.flavor.is_over_v6();
        if let (IpAddr::V6(dst), false) = (dst, over_v6) {
            if let Some(end) = settings.embedding.find(dst) {
                return Some(end.into()).filter(|end: &IpAddr| !end.is_unspecified());
            }
        }
        let place = port.place()?;
        let config = place.net.config();
        let flow = Flow {
            oif: place.index,
            ..Flow::to(dst)
        };
        let path = config.path(&flow).ok()?;
        match path.gateway.unwrap_or(dst) {
            IpAddr::V6(next) if !over_v6 => tunnel::compatible(next).map(IpAddr::from),
            next => Some(next).filter(|next| next.is_ipv6() == over_v6),
        }
    }

    /// Whether a packet may go over IPv6 to `remote`, or come from there if
    /// it `came`: between the addresses of two machines, unless something
    /// else is set.
    fn is_allowed(&self, settings: &Settings, local: IpAddr, remote: IpAddr, came: bool) -> bool {
        let mut able = settings.abilities();
        if able.open {
            able = tunnel::abilities(local, remote, settings.ends.link != 0);
        }
        let config = self.net.config();
        let own = |address| config.routes.local(address, None) == Some(RouteKind::Local);
        let far = settings.has(ip6_flags::LOCAL_REMOTE) || !own(remote);
        match came {
            true => able.receives && far,
            false => able.sends && far && own(local),
        }
    }

    /// Whether an IPv6 packet that came from `end` names other ends in its
    /// addresses than the outer one has. A router that gives `port` another
    /// address of IPv4 leaves those of IPv6 as they are.
    fn is_spoofed(
        &self,
        port: &Port,
        settings: &Settings,
        inner: &Inner,
        outer: &Datagram,
    ) -> bool {
        let (IpAddr::V6(src), IpAddr::V6(dst)) = (inner.src, inner.dst) else {
            return false;
        };
        let (IpAddr::V4(from), IpAddr::V4(to)) = (outer.src, outer.dst) else {
            return false;
        };
        if !settings.ends.remote.is_unspecified() {
            return false;
        }
        let embedding = &settings.embedding;
        embedding.is_spoofed(src, from)
            || embedding.is_spoofed(dst, to) && !is_translated(port, embedding, dst)
    }

    /// Sends `frame`, or the packet in it, to the other end; `None` if it
    /// cannot.
    fn wrap(&self, port: &Port, frame: Frame) -> Option<()> {
        let mark = frame.filter.as_ref().map_or(0, |meta| meta.mark);
        let Frame {
            header: link,
            mut packet,
            ..
        } = frame;
        if packet.nested >= MOST_NESTED {
            return None;
        }
        let settings = self.settings();
        let Ends { remote, local, .. } = settings.ends;
        let over_v6 = self.flavor.is_over_v6();
        let inner = match link.ethertype {
            ethertype::IPV4 | ethertype::IPV6 => Some(Inner::read(packet.front())?),
            _ => None,
        };
        let protocol = match &inner {
            _ if self.flavor.is_gre() => protocol::GRE,
            Some(inner) if settings.takes(inner.protocol()) => inner.protocol(),
            _ => return None,
        };
        let is_v6 = inner.is_some_and(|inner| inner.v6);
        if over_v6 && inner.is_some_and(|inner| inner.src == remote) {
            return None;
        }
        let mut limit = settings.wrapping.limit;
        if over_v6 && is_v6 {
            match tunnel::find_limit(packet.front()) {
                Some((at, 0)) => {
                    outer::refuse(port, packet, Error::TooDeep(at + 2));
                    return None;
                }
                Some((_, left)) => limit = Some(left - 1),
                None => {}
            }
        }
        let outer = settings.wrapping.outer(inner.as_ref());
        let find = || {
            let remote = match remote {
                remote if remote.is_unspecified() => self.next(port, &settings, inner?.dst)?,
                remote => remote,
            };
            if over_v6 && !self.is_allowed(&settings, local, remote, false) {
                return None;
            }
            let flow = settings.flow(remote, outer.class, protocol, mark);
            Some((remote, Way::find(&self.net, flow).ok()?))
        };
        let Some((remote, way)) = find() else {
            // Linux says nothing in the other cases.
            if self.flavor == Flavor::Sit && is_v6 || over_v6 {
                outer::refuse(port, packet, Error::Host);
            }
            return None;
        };
        if way.leads_to(&self.net, port) {
            return None;
        }
        let source = settings
            .udp
            .is_on()
            .then(|| self.port_for(&settings, &packet));
        let headers = settings.headers(limit);
        let own = port.link()?.mtu;
        let fit = match &inner {
            // Whether it does shows when it leaves.
            None => Fit::Goes {
                dont_fragment: outer.dont_fragment,
            },
            Some(inner) => {
                let len = ip::packet_size(&packet);
                match self.flavor {
                    _ if over_v6 => tunnel::fits_v6(is_v6, len, way.mtu(), headers),
                    Flavor::Sit if is_v6 => tunnel::fits_sit(&outer, len, way.mtu(), headers),
                    _ => tunnel::fits_v4(&outer, inner, len, way.mtu(), headers, own),
                }
            }
        };
        let dont_fragment = match fit {
            Fit::Goes { dont_fragment } => dont_fragment,
            Fit::TooBig(mtu) => {
                outer::refuse(port, packet, Error::TooBig(mtu));
                return None;
            }
            Fit::Never => return None,
        };
        // What comes from a bridge was not routed here, and its sender knows of
        // no tunnel.
        if self.is_lost() && port.bridge().is_none() {
            outer::refuse(port, packet.clone(), Error::Host);
        }
        let outer = Outer {
            dont_fragment,
            ..outer
        };
        let mut sender = way.sender();
        sender.transmit = packet.transmit;
        let mut out = Queue::new(&self.net);
        // Ahead of the sums over the whole of it.
        let tag = link.len().saturating_sub(ethernet::HEADER);
        let longest = usize::from(u16::MAX) + if over_v6 { ipv6::HEADER } else { 0 };
        let longest = longest.saturating_sub(headers + tag);
        // Pieces that a router may cut need an id each that no other packet
        // has.
        let whole = (packet.gso.is_none() || over_v6 || dont_fragment)
            && !settings.gre.differs()
            && gso::can_enclose(&mut packet, headers + tag);
        let mut send = |mut packet: Packet| {
            if packet.len() > longest {
                return None;
            }
            if !whole {
                gso::finish_checksum(&mut packet).ok()?;
            }
            if self.flavor.is_gre() {
                self.add_gre(&mut packet, &settings, &link);
            }
            let protocol = match source {
                Some(source) => {
                    add_udp(&mut packet, &settings.udp, source, (way.source(), remote));
                    protocol::UDP
                }
                None => protocol,
            };
            match remote {
                IpAddr::V4(remote) => {
                    self.add_header(&mut packet, &outer, &way, remote, protocol)?;
                }
                IpAddr::V6(remote) => {
                    self.add_header_v6(&mut packet, (&outer, limit), &way, remote, protocol)?;
                }
            }
            packet.nested += 1;
            packet.tx_queue = None;
            out.send_from(packet, sender.clone());
            Some(())
        };
        let mut pieces = match packet.gso {
            Some(mss) if !whole => gso::segment(&packet, usize::from(mss)).ok()?,
            Some(_) if packet.len() > longest => gso::split(&packet, longest).ok()?,
            _ => {
                send(packet)?;
                out.flush();
                return Some(());
            }
        };
        packet.leave_charge_to(&mut pieces);
        for packet in pieces {
            send(packet)?;
        }
        out.flush();
        Some(())
    }

    /// Puts the header of GRE in front of `packet`, and before that `link` if
    /// frames go in.
    fn add_gre(&self, packet: &mut Packet, settings: &Settings, link: &Header) {
        let inside = match self.flavor.carries_frames() {
            true => {
                let mut bytes = [0; ethernet::HEADER + ethernet::TAG];
                link.emit(&mut bytes);
                packet.enclose(&bytes[..link.len()]);
                tunnel::FRAME
            }
            false => link.ethertype,
        };
        let mut header = settings.gre.header(inside, 0);
        if header.sequence.is_some() {
            header.sequence = Some(self.sequence_out.fetch_add(1, Ordering::Relaxed));
        }
        let mut bytes = [0; tunnel::GRE_MOST];
        let len = header.emit(&mut bytes, |sum| sum.add_view(&View::new(&[], packet)));
        packet.enclose(&bytes[..len]);
    }

    /// The port that `packet` is sent from in a header of UDP. Those of a
    /// connection have the same, so that they take the same way.
    fn port_for(&self, settings: &Settings, packet: &Packet) -> u16 {
        if settings.udp.source != 0 {
            return settings.udp.source;
        }
        let (low, high) = self.net.inet.range.get();
        let hash = tunnel::flow(packet.front()).map_or(0, |(from, to)| {
            inet::sent_hash(from, to, inet::Sent::Tunnel)
        });
        low + (((hash >> 32) * u64::from(high - low)) >> 32) as u16
    }

    /// Whether a packet with the header `gre` has what those of the other end
    /// are to have, and none that was sent after it came before.
    fn is_next(&self, settings: &Gre, gre: &tunnel::Gre) -> bool {
        let wants = |flag| settings.flags_in & flag != 0;
        if gre.checksum != wants(tunnel::GRE_CHECKSUM) {
            return false;
        }
        if !wants(tunnel::GRE_SEQUENCE) {
            return true;
        }
        let mut expected = self.sequence_in.lock();
        let next = gre.sequence;
        let Some(next) = next.and_then(|next| tunnel::in_order(*expected, next)) else {
            return false;
        };
        *expected = Some(next);
        true
    }

    /// Puts the outer header in front of `packet`; `None` if that gets too
    /// long.
    fn add_header(
        &self,
        packet: &mut Packet,
        outer: &Outer,
        way: &Way,
        dst: Ipv4Addr,
        protocol: u8,
    ) -> Option<()> {
        let total_len = ipv4::HEADER + packet.len();
        let IpAddr::V4(src) = way.source() else {
            return None;
        };
        if total_len > usize::from(u16::MAX) {
            return None;
        }
        let mut header = [0; ipv4::HEADER];
        ipv4::Header {
            tos: outer.class,
            header_len: ipv4::HEADER,
            total_len,
            // One that nobody cuts needs none.
            id: match outer.dont_fragment {
                true => 0,
                false => inet::next_id(),
            },
            dont_fragment: outer.dont_fragment,
            more_fragments: false,
            fragment_offset: 0,
            ttl: outer.ttl.unwrap_or_else(|| way.ttl(&self.net)),
            protocol,
            src,
            dst,
        }
        .emit(&mut header);
        packet.enclose(&header);
        Some(())
    }

    /// The same for a header of IPv6, with the encapsulation limit behind it
    /// if there is one.
    fn add_header_v6(
        &self,
        packet: &mut Packet,
        (outer, limit): (&Outer, Option<u8>),
        way: &Way,
        dst: Ipv6Addr,
        protocol: u8,
    ) -> Option<()> {
        let mut headers = [0; ipv6::HEADER + tunnel::LIMIT];
        let (header, option) = headers.split_at_mut(ipv6::HEADER);
        let (next, options) = match limit {
            Some(limit) => {
                option.copy_from_slice(&tunnel::emit_limit(protocol, limit));
                (protocol::DEST_OPTIONS, tunnel::LIMIT)
            }
            None => (protocol, 0),
        };
        let payload_len = packet.len() + options;
        let IpAddr::V6(src) = way.source() else {
            return None;
        };
        if payload_len > usize::from(u16::MAX) {
            return None;
        }
        ipv6::Header {
            traffic_class: outer.class,
            flow_label: outer.flow_label,
            payload_len,
            hop_limit: outer.ttl.unwrap_or_else(|| way.ttl(&self.net)),
            src,
            dst,
            protocol: next,
            upper_offset: ipv6::HEADER,
            fragmented: false,
        }
        .emit(header);
        packet.enclose(&headers[..ipv6::HEADER + options]);
        Some(())
    }

    /// What is in `datagram`, behind the header `gre` if there is one, as it
    /// goes on; `None` if it is not to.
    fn take_out(
        &self,
        port: &Port,
        settings: &Settings,
        datagram: &Datagram,
        gre: Option<&tunnel::Gre>,
    ) -> Option<Frame> {
        let at = datagram.upper + gre.map_or(0, tunnel::Gre::len);
        if at > datagram.end {
            return None;
        }
        let mut packet = datagram.packet.take_out(at..datagram.end);
        // Who reads headers finds them in one piece.
        let front = packet.len().min(FRONT);
        if packet.front().len() < front {
            packet.front_mut(front);
        }
        let header = match gre {
            Some(_) if self.flavor.carries_frames() => {
                let header = Header::parse(packet.front()).ok()?;
                packet.advance(header.len());
                header
            }
            _ => {
                let kind = match (gre, datagram.protocol) {
                    (Some(gre), _) => gre.protocol,
                    (None, protocol::IPV6) => ethertype::IPV6,
                    _ => ethertype::IPV4,
                };
                Header::new(Mac::ZERO, Mac::ZERO, kind)
            }
        };
        if packet.inner() != 0 {
            // Something else than this tunnel makes.
            return None;
        }
        let v6 = match header.ethertype {
            ethertype::IPV4 => false,
            ethertype::IPV6 => true,
            _ => return Some(Frame::new(header, packet)),
        };
        let inner = Inner::read(packet.front()).filter(|inner| inner.v6 == v6);
        let Some(inner) = inner else {
            // Whoever a frame is for sees that it is none.
            let frame = Frame::new(header, packet);
            return self.flavor.carries_frames().then_some(frame);
        };
        if self.is_spoofed(port, settings, &inner, datagram) {
            return None;
        }
        let copies = settings.has(ip6_flags::COPY_CLASS);
        if datagram.tos & 3 != 0 || copies {
            let front = packet.front_mut(match v6 {
                true => ipv6::HEADER,
                false => ipv4::HEADER,
            });
            if copies {
                tunnel::copy_class(datagram.tos, front);
            }
            if !tunnel::leave_class(datagram.tos, front) {
                return None;
            }
        }
        Some(Frame::new(header, packet))
    }
}

/// Puts the header of UDP that `settings` ask for in front of `packet`, which
/// is sent from the port `source` and between the addresses `ends`.
fn add_udp(packet: &mut Packet, settings: &Udp, source: u16, ends: (IpAddr, IpAddr)) {
    let length = udp::HEADER + packet.len();
    let mut header = udp::Header {
        src_port: source,
        dst_port: settings.destination,
        length,
        checksum: 0,
    };
    let mut bytes = [0; udp::HEADER];
    header.emit(&mut bytes);
    let is_summed = settings.is_summed(ends.0.is_ipv6());
    if is_summed && packet.checksum == Checksum::Missing {
        // It is due when that of the packet inside is.
        header.checksum = u16::MAX;
        header.emit(&mut bytes);
    } else if is_summed {
        let mut sum = Sum::new();
        sum.add_pseudo(ends.0, ends.1, protocol::UDP, length);
        sum.add_view(&View::new(&bytes, packet));
        // Zero says that there is none.
        header.checksum = match sum.finish() {
            0 => u16::MAX,
            sum => sum,
        };
        header.emit(&mut bytes);
    }
    packet.enclose(&bytes);
}

/// Whether the interface of `port` has an address behind the same end as
/// `address`.
fn is_translated(port: &Port, embedding: &Embedding, address: Ipv6Addr) -> bool {
    let Some(place) = port.place() else {
        return false;
    };
    let config = place.net.config();
    let own = config
        .addresses_of(place.index)
        .any(|own| matches!(own.addr, IpAddr::V6(own) if embedding.is_same_site(own, address)));
    own
}

/// An address of a tunnel's end as that of a link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Address {
    bytes: [u8; 16],
    len: usize,
}

impl Address {
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl From<IpAddr> for Address {
    fn from(address: IpAddr) -> Address {
        let mut bytes = [0; 16];
        let len = match address {
            IpAddr::V4(v4) => {
                bytes[..4].copy_from_slice(&v4.octets());
                4
            }
            IpAddr::V6(v6) => {
                bytes = v6.octets();
                16
            }
        };
        Address { bytes, len }
    }
}

impl Device for Tunnel {
    fn transmit(&self, frame: Frame) {
        if let Some(port) = self.own.get().and_then(Weak::upgrade) {
            backlog::wrap(&port, frame);
        }
    }

    fn state_changed(&self) {
        if let Some(port) = self.own.get().and_then(Weak::upgrade) {
            // No other ends meanwhile.
            let _settled = self.settings.lock();
            self.net.inet.tunnels.turned(&self.settings().ends, &port);
        }
    }

    fn offloads(&self) -> Offloads {
        Offloads::ALL
    }

    fn set_receive_mode(&self, _promiscuous: bool, _all_multicast: bool) {}

    fn what(&self) -> What<'_> {
        What::Tunnel(self)
    }
}

/// Sends `frame` through the tunnel of `port`.
pub(super) fn send(port: &Port, frame: Frame) {
    let What::Tunnel(tunnel) = port.what() else {
        return;
    };
    if tunnel.wrap(port, frame).is_none() {
        port.count(Count::SendError);
    }
}

/// Takes `datagram`, which belongs to the tunnel of `port` and has the header
/// `gre` if it is one of GRE, and has what is in it arrive there.
pub fn receive(port: &Arc<Port>, datagram: &Datagram, gre: Option<&tunnel::Gre>, meta: &Meta) {
    let What::Tunnel(tunnel) = port.what() else {
        return;
    };
    let settings = tunnel.settings();
    let fits = match gre {
        Some(gre) => tunnel.is_next(&settings.gre, gre),
        None => {
            let (local, remote) = (datagram.dst, datagram.src);
            if !settings.takes(datagram.protocol)
                || remote.is_ipv6() && !tunnel.is_allowed(&settings, local, remote, true)
            {
                return;
            }
            true
        }
    };
    let frame = fits
        .then(|| tunnel.take_out(port, &settings, datagram, gre))
        .flatten();
    let Some(mut frame) = frame else {
        return port.count(Count::ReceiveError);
    };
    if meta.mark != 0 {
        // Another namespace does not take it over.
        frame.filter = Some(alloc::boxed::Box::new(Meta {
            mark: meta.mark,
            namespace: tunnel.net.origin.inode,
            ..Meta::default()
        }));
    }
    backlog::receive_as(port, frame, !tunnel.flavor.carries_frames());
}

/// A new tunnel for the outer packets of `net`, in no namespace yet itself.
pub fn port(net: &Net, flavor: Flavor, settings: Settings) -> Arc<Port> {
    let tunnel = Arc::new(Tunnel {
        own: Once::new(),
        flavor,
        net: net.clone(),
        settings: Published::new(),
        losses: IrqSpinLock::default(),
        identity: super::veth::random_mac(),
        sequence_out: AtomicU32::new(0),
        sequence_in: IrqSpinLock::default(),
    });
    tunnel.settings.lock().publish(settings);
    let most = match flavor {
        Flavor::Sit => MAX_MTU_V6,
        _ if flavor.is_over_v6() => MAX_MTU_V6,
        _ => MAX_MTU,
    };
    let max_mtu = most - settings.headers(None);
    let kind = match flavor.carries_frames() {
        true => Kind::Ethernet,
        false => Kind::Bare,
    };
    let port = Port::new(kind, max_mtu, Some(tunnel.clone()));
    port.set_carrier(true);
    tunnel.own.call_once(|| Arc::downgrade(&port));
    port
}
