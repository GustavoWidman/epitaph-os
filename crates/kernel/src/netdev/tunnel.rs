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
    net::{IpAddr, Ipv6Addr},
    time::Duration,
};

use abi::Errno;
use net::{
    gso,
    icmp::Error,
    ip::{self, Datagram},
    route::Flow,
    tunnel::{self, Embedding, Ends, Fit, Heard, Inner, Outer, Sort, Wrapping},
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
}

impl Flavor {
    pub const ALL: [Flavor; 2] = [Flavor::Ipip, Flavor::Sit];

    pub fn name(self) -> &'static str {
        match self {
            Flavor::Ipip => "ipip",
            Flavor::Sit => "sit",
        }
    }

    /// The name of an interface that is given none.
    pub fn pattern(self) -> &'static [u8] {
        match self {
            Flavor::Ipip => b"ipip%d",
            Flavor::Sit => b"sit%d",
        }
    }

    pub fn sort(self) -> Sort {
        match self {
            Flavor::Ipip => Sort::Ipip,
            Flavor::Sit => Sort::Sit,
        }
    }

    /// The `ARPHRD_*` hardware type.
    fn hardware_type(self) -> u16 {
        match self {
            Flavor::Ipip => 768,
            Flavor::Sit => 776,
        }
    }

    /// The protocol it carries unless something else is asked for.
    pub fn usual_protocol(self) -> u8 {
        match self {
            Flavor::Ipip => protocol::IPIP,
            Flavor::Sit => protocol::IPV6,
        }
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
}

impl Settings {
    /// Whether IPv6 goes in, and nothing else, which wants a longer MTU.
    fn is_for_v6(&self) -> bool {
        matches!(self.ends.sort, Sort::Sit) || self.protocol == protocol::IPV6
    }

    /// The class as it is set and told: the lowest bit stands for that of the
    /// packet inside.
    pub fn class_byte(&self) -> u8 {
        let class = self.wrapping.class;
        class.value | u8::from(class.inherit)
    }

    fn takes(&self, protocol: u8) -> bool {
        self.protocol == 0 || self.protocol == protocol
    }

    /// What a packet to `remote` takes its route by.
    fn flow(&self, remote: IpAddr, class: u8, protocol: u8) -> Flow {
        Flow {
            src: Some(self.ends.local).filter(|local| !local.is_unspecified()),
            oif: self.ends.link,
            mark: self.mark,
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

    /// The smallest MTU it takes.
    pub fn min_mtu(&self) -> usize {
        match self.settings().is_for_v6() {
            true => ipv6::MIN_MTU,
            false => MIN_MTU,
        }
    }

    /// The flags of an interface that it alone knows of.
    pub fn flags(&self) -> u32 {
        let leads = !self.settings().ends.remote.is_unspecified();
        flags::NOARP | if leads { flags::POINTOPOINT } else { 0 }
    }

    /// The addresses of the two ends as those of a link, `IFLA_ADDRESS` and
    /// `IFLA_BROADCAST`.
    pub fn addresses(&self) -> [[u8; 4]; 2] {
        let ends = self.settings().ends;
        [ends.local, ends.remote].map(|end| match end {
            IpAddr::V4(end) => end.octets(),
            IpAddr::V6(_) => [0; 4],
        })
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
            .then(|| Way::find(&self.net, settings.flow(remote, class, 0)).ok())
            .flatten();
        let below = way.map_or(link, |way| way.interface());
        let mtu = config.link(below).map_or(ETHERNET_MTU, |link| link.mtu);
        let mtu = mtu.min(MAX_MTU);
        tunnel::own_mtu(settings.is_for_v6(), mtu, ipv4::HEADER)
    }

    /// The MTU after a change from the settings `before`; `None` if that has
    /// nothing to do with it.
    pub fn mtu_after(&self, before: &Settings) -> Option<usize> {
        let after = self.settings();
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

    /// Hears what `report` says of an outer packet, in which `inside` is. How
    /// long one may be is known of the path. The sender of what was inside is
    /// told at once if enough of that came back, and if not the next one is;
    /// for IPv4 in IPv4 it always is the next.
    pub fn returned(&self, inside: &outer::Inside, report: &Report) {
        let settings = self.settings();
        let heard = tunnel::hear(&report.header, report.quote, false);
        let error = match heard {
            Heard::Gone => Some(Error::Host),
            Heard::Expired => Some(Error::HopLimit),
            _ => None,
        };
        if inside.protocol == protocol::IPV6 {
            let Some(error) = error else {
                return;
            };
            // Who sent a packet of IPv6 is told of the router on the way.
            let from = match report.from {
                IpAddr::V4(router) => Some(router.to_ipv6_mapped().into()),
                IpAddr::V6(_) => None,
            };
            let port = self.own.get().and_then(Weak::upgrade);
            let inside = report.quote.get(inside.at..).unwrap_or_default();
            let told = port.is_some_and(|port| outer::relay(&port, inside, error, from));
            if told {
                return;
            }
        }
        let lost = match heard {
            Heard::Gone => true,
            // With the TTL of the packet inside, that one's sender is tracing
            // the way.
            Heard::Expired => settings.wrapping.ttl != 0,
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
        if let IpAddr::V6(dst) = dst {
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
            IpAddr::V6(next) => tunnel::compatible(next).map(IpAddr::from),
            next => Some(next),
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
        let mut packet = frame.packet;
        if packet.nested >= MOST_NESTED {
            return None;
        }
        let settings = self.settings();
        let remote = settings.ends.remote;
        let inner = Inner::read(packet.front())?;
        let protocol = inner.protocol();
        if !settings.takes(protocol) {
            return None;
        }
        let outer = settings.wrapping.outer(Some(&inner));
        let find = || {
            let remote = match remote {
                remote if remote.is_unspecified() => self.next(port, &settings, inner.dst)?,
                remote => remote,
            };
            let flow = settings.flow(remote, outer.class, protocol);
            Some((remote, Way::find(&self.net, flow).ok()?))
        };
        let Some((remote, way)) = find() else {
            // Linux says nothing in the other case.
            if self.flavor == Flavor::Sit && inner.v6 {
                outer::refuse(port, packet, Error::Host);
            }
            return None;
        };
        if way.leads_to(&self.net, port) {
            return None;
        }
        let own = port.link()?.mtu;
        let len = ip::packet_size(&packet);
        let fit = match self.flavor {
            Flavor::Sit if inner.v6 => tunnel::fits_sit(&outer, len, way.mtu(), ipv4::HEADER),
            _ => tunnel::fits_v4(&outer, &inner, len, way.mtu(), ipv4::HEADER, own),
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
            self.add_header(&mut packet, &outer, &way, remote, protocol)?;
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
        dst: IpAddr,
        protocol: u8,
    ) -> Option<()> {
        let total_len = ipv4::HEADER + packet.len();
        let (IpAddr::V4(src), IpAddr::V4(dst)) = (way.source(), dst) else {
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
        if datagram.tos & 3 != 0 {
            let front = packet.front_mut(match v6 {
                true => ipv6::HEADER,
                false => ipv4::HEADER,
            });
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
    if !settings.takes(datagram.protocol) {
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
    });
    tunnel.settings.lock().publish(settings);
    let most = match flavor {
        Flavor::Sit => MAX_MTU_V6,
        Flavor::Ipip => MAX_MTU,
    };
    let max_mtu = most - ipv4::HEADER;
    let port = Port::new(Kind::Bare, max_mtu, Some(tunnel.clone()));
    port.set_carrier(true);
    let port = Arc::new(port);
    tunnel.own.call_once(|| Arc::downgrade(&port));
    port
}
