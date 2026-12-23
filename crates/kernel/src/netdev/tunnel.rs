//! Tunnels: interfaces whose packets go to another machine inside others.
//!
//! What is sent by one gets a header in front and is a packet of this machine
//! from there on, [`outer`] has its way. What comes for one is handed over by
//! the input path of IP, loses the header and arrives like a packet from a
//! wire. Both are hops of the [`backlog`], so that no number of tunnels in
//! each other runs out of stack, and one who sends a packet that was wrapped
//! a thousand times gets no more of the CPU than others do.
//!
//! A tunnel cuts super-segments and finishes checksums itself: what it sends
//! is no TCP to the interface below.

use alloc::sync::{Arc, Weak};
use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};

use abi::Errno;
use net::{
    gso,
    icmp::{Error, Quoted},
    ip::{self, Datagram},
    route::{Flow, Kind as RouteKind},
    slaac,
    tunnel::{self, Abilities, Embedding, Ends, Fit, Heard, Inner, Outer, Sort, Wrapping},
    wire::{
        ethernet::{ethertype, Header, Mac},
        ipv4, ipv6, protocol,
    },
    Packet,
};
use spin::Once;

use super::{
    backlog, flags, Count, Device, Frame, Kind, Offloads, Port, What, ETHERNET_MTU, MIN_MTU,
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
}

impl Flavor {
    pub const ALL: [Flavor; 3] = [Flavor::Ipip, Flavor::Sit, Flavor::Ip6tnl];

    pub fn name(self) -> &'static str {
        match self {
            Flavor::Ipip => "ipip",
            Flavor::Sit => "sit",
            Flavor::Ip6tnl => "ip6tnl",
        }
    }

    /// The name of an interface that is given none.
    pub fn pattern(self) -> &'static [u8] {
        match self {
            Flavor::Ipip => b"ipip%d",
            Flavor::Sit => b"sit%d",
            Flavor::Ip6tnl => b"ip6tnl%d",
        }
    }

    pub fn sort(self) -> Sort {
        match self {
            Flavor::Ipip => Sort::Ipip,
            Flavor::Sit => Sort::Sit,
            Flavor::Ip6tnl => Sort::Ip6,
        }
    }

    /// The `ARPHRD_*` hardware type.
    fn hardware_type(self) -> u16 {
        match self {
            Flavor::Ipip => 768,
            Flavor::Sit => 776,
            Flavor::Ip6tnl => 769,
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
        self == Flavor::Ip6tnl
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
        match (self.ends.local, limit) {
            (IpAddr::V4(_), _) => ipv4::HEADER,
            (IpAddr::V6(_), None) => ipv6::HEADER,
            (IpAddr::V6(_), Some(_)) => ipv6::HEADER + tunnel::LIMIT,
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
        let has = self.flavor.is_over_v6();
        has.then(|| slaac::interface_id(self.identity))
    }

    /// Whether the IPv6 addresses of its interface are made of those of IPv4.
    pub fn has_addresses_of_ends(&self) -> bool {
        self.flavor == Flavor::Sit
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

    /// The MTU after a change from the settings `before`; `None` if that has
    /// nothing to do with it.
    pub fn mtu_after(&self, before: &Settings) -> Option<usize> {
        let after = self.settings();
        if self.flavor.is_over_v6() {
            return after.abilities().sends.then(|| self.usual_mtu());
        }
        let way = |settings: &Settings| (settings.ends.link, settings.mark);
        (way(before) != way(&after)).then(|| self.usual_mtu())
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
    /// the next one is; for IPv4 in IPv4 it always is the next.
    pub fn returned(&self, quoted: &Quoted, inside: &outer::Inside, report: &Report) {
        let settings = self.settings();
        let over_v6 = quoted.dst.is_ipv6();
        let heard = tunnel::hear(&report.header, report.quote, over_v6);
        let headers = inside.at;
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
        if over_v6 || inside.protocol == protocol::IPV6 {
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
        let mut packet = frame.packet;
        if packet.nested >= MOST_NESTED {
            return None;
        }
        let settings = self.settings();
        let Ends { remote, local, .. } = settings.ends;
        let over_v6 = self.flavor.is_over_v6();
        let inner = Inner::read(packet.front())?;
        let protocol = inner.protocol();
        if !settings.takes(protocol) || over_v6 && inner.src == remote {
            return None;
        }
        let mut limit = settings.wrapping.limit;
        if over_v6 && inner.v6 {
            match tunnel::find_limit(packet.front()) {
                Some((at, 0)) => {
                    outer::refuse(port, packet, Error::TooDeep(at + 2));
                    return None;
                }
                Some((_, left)) => limit = Some(left - 1),
                None => {}
            }
        }
        let outer = settings.wrapping.outer(Some(&inner));
        let find = || {
            let remote = match remote {
                remote if remote.is_unspecified() => self.next(port, &settings, inner.dst)?,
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
            if self.flavor == Flavor::Sit && inner.v6 || over_v6 {
                outer::refuse(port, packet, Error::Host);
            }
            return None;
        };
        if way.leads_to(&self.net, port) {
            return None;
        }
        let headers = settings.headers(limit);
        let own = port.link()?.mtu;
        let len = ip::packet_size(&packet);
        let fit = match self.flavor {
            _ if over_v6 => tunnel::fits_v6(inner.v6, len, way.mtu(), headers),
            Flavor::Sit if inner.v6 => tunnel::fits_sit(&outer, len, way.mtu(), headers),
            _ => tunnel::fits_v4(&outer, &inner, len, way.mtu(), headers, own),
        };
        let dont_fragment = match fit {
            Fit::Goes { dont_fragment } => dont_fragment,
            Fit::TooBig(mtu) => {
                outer::refuse(port, packet, Error::TooBig(mtu));
                return None;
            }
            Fit::Never => return None,
        };
        if self.is_lost() {
            outer::refuse(port, packet.clone(), Error::Host);
        }
        let outer = Outer {
            dont_fragment,
            ..outer
        };
        let mut sender = way.sender();
        sender.transmit = packet.transmit;
        let mut out = Queue::new(&self.net);
        let mut send = |mut packet: Packet| {
            gso::finish_checksum(&mut packet).ok()?;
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
        match packet.gso.take() {
            None => send(packet)?,
            Some(mss) => {
                for packet in gso::segment(&packet, usize::from(mss)).ok()? {
                    send(packet)?;
                }
            }
        }
        out.flush();
        Some(())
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
        packet.prepend(&header);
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
        packet.prepend(&headers[..ipv6::HEADER + options]);
        Some(())
    }

    /// What is in `datagram`, as it goes on; `None` if it is not to.
    fn take_out(&self, port: &Port, settings: &Settings, datagram: &Datagram) -> Option<Frame> {
        let at = datagram.upper;
        let mut payload = datagram.packet.tail(at.min(datagram.packet.len()));
        payload.truncate(datagram.end.checked_sub(at)?);
        let mut packet = Packet::from_pieces(payload);
        // Who reads headers finds them in one piece.
        let front = packet.len().min(FRONT);
        if packet.front().len() < front {
            packet.front_mut(front);
        }
        let v6 = datagram.protocol == protocol::IPV6;
        let inner = Inner::read(packet.front()).filter(|inner| inner.v6 == v6)?;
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
        let kind = if v6 { ethertype::IPV6 } else { ethertype::IPV4 };
        Some(Frame::new(Header::new(Mac::ZERO, Mac::ZERO, kind), packet))
    }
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

/// Takes `datagram`, which belongs to the tunnel of `port`, and has what is in
/// it arrive there.
pub fn receive(port: &Arc<Port>, datagram: &Datagram, meta: &Meta) {
    let What::Tunnel(tunnel) = port.what() else {
        return;
    };
    let settings = tunnel.settings();
    let (local, remote) = (datagram.dst, datagram.src);
    if !settings.takes(datagram.protocol)
        || remote.is_ipv6() && !tunnel.is_allowed(&settings, local, remote, true)
    {
        return;
    }
    let frame = tunnel.take_out(port, &settings, datagram);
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
    backlog::receive_as(port, frame, true);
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
    });
    tunnel.settings.lock().publish(settings);
    let most = match flavor {
        Flavor::Sit => MAX_MTU_V6,
        _ if flavor.is_over_v6() => MAX_MTU_V6,
        _ => MAX_MTU,
    };
    let max_mtu = most - settings.headers(None);
    let port = Port::new(Kind::Bare, max_mtu, Some(tunnel.clone()));
    port.set_carrier(true);
    let port = Arc::new(port);
    tunnel.own.call_once(|| Arc::downgrade(&port));
    port
}
