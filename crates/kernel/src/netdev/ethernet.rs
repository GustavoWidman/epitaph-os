//! IP over Ethernet: frames in from a card and out to it, ARP for IPv4
//! neighbors, Neighbor Discovery for IPv6 ones, and the router
//! solicitations and advertisements that configure IPv6 addresses.
//!
//! A frame a card receives goes to packet sockets, then by its ethertype
//! to the IP input path, which finds the socket it is for, or to ARP. A
//! packet the stack sends to another machine has its route; the next hop,
//! the gateway or the destination itself, resolves to a MAC through the
//! neighbor cache, and the card's selected transmit queue takes the
//! frame. What the card cannot do for a packet, its checksum or cutting a
//! TCP super-segment, is done here.

use alloc::{
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::atomic::Ordering,
    time::Duration,
};

use net::{
    bytes::{Checksum, PIECES},
    conf::{V4, V6},
    gso,
    ip::Datagram,
    merge::Merger,
    neighbor::Update,
    route::{scope, Flow, Found, Kind as RouteKind},
    slaac, vnet,
    wire::{
        arp,
        ethernet::{ethertype, Header, Mac},
        ndp::{self, AdvertFlags, Message},
        Malformed,
    },
    Bytes, Packet, Payload,
};

use super::{
    above,
    config::{
        self,
        address_flags::{OPTIMISTIC, TENTATIVE},
        scope_of, Link, Path,
    },
    doorbell, flags, neighbor,
    packet::{self, PacketSocket},
    Count, Device, Direction, Frame, Interface, Kind, Offloads, Port,
};
use crate::{
    inet::{self, netfilter::frame as filter},
    irq,
    namespace::Net,
    sched::timer::{self, Expiry, TimerKey},
    smp,
};

/// A frame `port`'s card received, without its frame check sequence, and
/// what the card says of its checksum. Its first piece has all headers.
pub fn receive(port: &Port, frame: Payload, offload: &vnet::Header) {
    if let Some(frame) = parsed(port, frame, offload) {
        receive_frame(port, frame);
    }
}

/// [`receive`] for all frames that one poll of the card found, in order. The
/// segments of a TCP stream among them are merged. None is held once this
/// returns.
///
/// Everything from here on sees the merged packet: packet sockets, filters, who
/// stands on the interface, and the machine that it is sent on to, for which it
/// is cut into the same segments again. Only the counters of the interface have
/// the frames as they came. Nobody can tell from a merged packet that the
/// checksum of one of its segments was wrong, so [`Merger`] has none in it that
/// it did not check, or the card. A frame with a wrong one arrives by itself.
///
/// Each goes all the way to its socket on the CPU's interrupt stack, also from
/// the thread of a card, and interrupts come in between them. A program on
/// another CPU that they wake is told once of all.
pub fn receive_all(port: &Port, frames: impl ExactSizeIterator<Item = (Payload, vnet::Header)>) {
    let _kicks = smp::gather_kicks();
    if frames.len() < 2 || !port.merges() {
        for (frame, offload) in frames {
            irq::with_room(|| receive(port, frame, &offload));
        }
        return;
    }
    let mut merger = Merger::default();
    let mut enter =
        |header, packet| irq::with_room(|| enter(port, Frame::new(header, packet), false));
    for (frame, offload) in frames {
        if let Some(mut frame) = parsed(port, frame, &offload) {
            port.count(Count::Received(port.length_of(&frame)));
            frame.header.take_tag(&mut frame.packet);
            merger.take(frame.header, frame.packet, &mut enter);
        }
    }
    merger.finish(&mut enter);
}

/// The frame that a card received, if it is one.
fn parsed(port: &Port, mut frame: Payload, offload: &vnet::Header) -> Option<Frame> {
    let front = frame.pieces().first().map_or(&[][..], Bytes::as_slice);
    let Ok(header) = Header::parse(front) else {
        port.count(Count::ReceiveError);
        return None;
    };
    frame.advance(header.len());
    let mut packet = Packet::from_pieces(frame);
    if offload.apply(header.len(), &mut packet).is_err() {
        port.count(Count::ReceiveError);
        return None;
    }
    Some(Frame::new(header, packet))
}

/// A frame that came to `port`, wherever its interface is.
pub fn receive_frame(port: &Port, frame: Frame) {
    arrive(port, frame, false);
}

/// [`receive_frame`] for a frame that is known to be for this machine if
/// `ours` says so, whatever address it has.
pub fn arrive(port: &Port, mut frame: Frame, ours: bool) {
    port.count_frame(Count::Received(port.length_of(&frame)));
    frame.packet.nested = 0;
    frame.header.take_tag(&mut frame.packet);
    enter(port, frame, ours);
}

/// Hands a frame that is counted to the interface of `port`, if it has one.
fn enter(port: &Port, mut frame: Frame, ours: bool) {
    let Some(place) = port.place.get() else {
        return;
    };
    frame.enter(&place.net);
    let config = place.net.config();
    if let Some(link) = config.link(place.index) {
        input(&config, link, frame, ours);
    }
}

/// A frame arriving on `link`: packet sockets see it, then who stands on the
/// interface, then the protocol it is for.
fn input(config: &config::Config, link: &Link, mut frame: Frame, ours: bool) {
    let interface = &link.interface;
    if !link.is_open() {
        interface.count(Count::ReceiveDropped);
        return;
    }
    let header = &frame.header;
    let direction = if ours || header.dst == interface.mac {
        Direction::Host
    } else if header.dst.is_broadcast() {
        Direction::Broadcast
    } else if header.dst.is_multicast() {
        interface.count(Count::Multicast);
        Direction::Multicast
    } else {
        Direction::OtherHost
    };
    let above = interface.above();
    // It arrived, unless it goes on from here. Whoever reads a packet socket's
    // copy finds that it no longer takes anything of the sender's buffer.
    if above.is_none() {
        frame.packet.charge = None;
    }
    packet::tap(interface, header, &frame.packet, frame.mark(), direction);
    if !filter::incoming(link, &mut frame, direction) {
        return;
    }
    let mut frame = match above {
        None => frame,
        Some(above) => match above::take(&interface.port, &above, frame) {
            None => return,
            Some(frame) => frame,
        },
    };
    if frame.header.ethertype == ethertype::ARP && !filter::arp(link, &mut frame, true) {
        return;
    }
    let Frame {
        header,
        packet,
        filter,
        ..
    } = frame;
    let elsewhere = header.tag.is_some_and(|tag| tag.vid() != 0);
    if direction == Direction::OtherHost || elsewhere {
        return;
    }
    match header.ethertype {
        ethertype::IPV6 if link.conf6.disabled() => interface.count(Count::ReceiveDropped),
        ethertype::IPV4 | ethertype::IPV6 => {
            let host = direction == Direction::Host;
            inet::receive(
                &interface.net,
                config,
                packet,
                link,
                &header,
                host,
                filter.map(|meta| *meta).unwrap_or_default(),
            );
        }
        ethertype::ARP if interface.kind == Kind::Ethernet => {
            arp_input(link, config, packet.front());
        }
        _ => {}
    }
}

/// Sends a frame `sender` made, as it is, over `link`: on `lo`, straight
/// back in.
pub fn send_frame(config: &config::Config, link: &Link, mut frame: Frame, sender: &PacketSocket) {
    let interface = &link.interface;
    match interface.kind {
        Kind::Ethernet | Kind::Bare => transmit(interface, &mut frame, Some(sender)),
        Kind::Loopback => {
            packet::tap_from(Some(sender), interface, &frame);
            if interface.traffic.active() {
                return schedule(interface, &mut frame);
            }
            interface.count(Count::Received(frame.packet.len()));
            input(config, link, frame, false);
        }
    }
}

/// Takes `packet` and sends it to `dst` over Ethernet `link`, as `path` says.
/// Whatever sees it from there on knows it by `mark`.
pub fn output(link: &Link, path: &Path, dst: IpAddr, packet: &mut Packet, mark: u32) {
    let interface = &link.interface;
    if packet.gso.is_none() && packet.len() > link.mtu {
        interface.count(Count::SendError);
        return;
    }
    let mac = match dst {
        _ if interface.kind == Kind::Bare => Mac::ZERO,
        _ if path.kind == RouteKind::Broadcast => Mac::BROADCAST,
        IpAddr::V4(v4) if v4.is_multicast() => Mac::ipv4_multicast(v4),
        IpAddr::V6(v6) if v6.is_multicast() => Mac::ipv6_multicast(v6),
        _ => {
            let next_hop = path.gateway.unwrap_or(dst);
            if link.flags & flags::NOARP != 0 {
                // Nobody is asked. As with Linux's `NUD_NOARP`, a frame has
                // the link's own MAC unless somebody set the neighbor's.
                let set = neighbor::known(&interface.net, interface.index, next_hop);
                set.unwrap_or(interface.mac)
            } else {
                let Some(mac) = neighbor::resolve(interface, next_hop, packet, mark) else {
                    return;
                };
                mac
            }
        }
    };
    send_marked(interface, mac, packet, mark);
}

/// The ethertype of an IP packet.
pub fn ethertype_of(packet: &Packet) -> u16 {
    match packet.front().first().map(|byte| byte >> 4) {
        Some(6) => ethertype::IPV6,
        _ => ethertype::IPV4,
    }
}

/// Sends the IP packet `packet` to `dst` on `interface`.
pub fn send(interface: &Interface, dst: Mac, mut packet: Packet) {
    send_marked(interface, dst, &mut packet, 0);
}

/// [`send`] for a packet that it takes, and that is known by `mark` from there
/// on. Only one with a mark needs memory for that: rules find its priority in
/// the packet.
pub fn send_marked(interface: &Interface, dst: Mac, packet: &mut Packet, mark: u32) {
    let header = Header::new(dst, interface.mac, ethertype_of(packet));
    let mut frame = Frame::new(header, packet.take());
    if mark != 0 {
        frame.set_mark(mark, &interface.net);
    }
    transmit(interface, &mut frame, None);
}

/// Hands `frame` to the device of `interface`, with what the device cannot
/// do for it done: a super-segment cut, a missing checksum computed. The
/// packet sockets see it, except `sender`, who made it.
///
/// It takes the frame out of where it is only for the device: each copy of the
/// few hundred bytes would be on the stack for as long as the device sends.
pub fn transmit(interface: &Interface, frame: &mut Frame, sender: Option<&PacketSocket>) {
    frame.enter(&interface.net);
    if !filter::outgoing(interface, frame) {
        return;
    }
    let Some(device) = interface.device().map(Arc::as_ref) else {
        return;
    };
    let mut offloads = device.offloads();
    if interface.traffic.active() {
        offloads.tso4 = false;
        offloads.tso6 = false;
        offloads.uso = false;
        offloads.tunnel = false;
    }
    let fits = offloads.long || frame.packet.payload.pieces().len() <= PIECES;
    let whole = !has_to_sum(&frame.packet, offloads) && cut(frame, offloads).is_none();
    if !fits || !whole && frame.packet.checksum == Checksum::Missing {
        // This is over before the frame goes on, which may take much stack.
        match finish_whole(frame, offloads) {
            Ok(None) => {}
            Ok(Some(packets)) => {
                return transmit_each(interface, device, frame, packets, offloads, sender);
            }
            Err(_) => return interface.count(Count::SendError),
        }
    }
    hand_over(interface, device, frame, sender);
}

/// The end of [`transmit`] for a frame that is cut into `packets`. It is never
/// inlined, as most frames need none of its stack.
#[inline(never)]
fn transmit_each(
    interface: &Interface,
    device: &dyn Device,
    frame: &mut Frame,
    packets: Vec<Packet>,
    offloads: Offloads,
    sender: Option<&PacketSocket>,
) {
    let mut send = |mut frame| hand_over(interface, device, &mut frame, sender);
    if finish_each(frame, packets, offloads, &mut send).is_err() {
        interface.count(Count::SendError);
    }
}

/// Gives `device` a frame that it takes as it is, or the discipline of its
/// `interface`.
#[inline]
fn hand_over(
    interface: &Interface,
    device: &dyn Device,
    frame: &mut Frame,
    sender: Option<&PacketSocket>,
) {
    packet::tap_from(sender, interface, frame);
    if interface.traffic.active() {
        return schedule(interface, frame);
    }
    interface.count_frame(Count::Sent(interface.length_of(frame)));
    device.transmit(frame.take());
}

/// Has the discipline of `interface` say when `frame` leaves.
#[inline(never)]
fn schedule(interface: &Interface, frame: &mut Frame) {
    let frame = frame.take();
    super::qdisc::send(interface, super::qdisc::Outgoing { frame, local: None });
}

/// Hands `send` the frame, or the frames it is cut into, that a device with
/// `offloads` takes: a super-segment is cut and a missing checksum computed
/// if the device does not. One in many pieces is cut into some that it takes.
pub fn finish(
    mut frame: Frame,
    offloads: Offloads,
    send: &mut impl FnMut(Frame),
) -> Result<(), Malformed> {
    match finish_whole(&mut frame, offloads)? {
        Some(packets) => finish_each(&mut frame, packets, offloads, send),
        None => {
            send(frame);
            Ok(())
        }
    }
}

/// [`finish`] for a frame that stays whole, but for sending it. Otherwise it
/// returns the packets that `frame` is cut into.
#[inline(never)]
fn finish_whole(frame: &mut Frame, offloads: Offloads) -> Result<Option<Vec<Packet>>, Malformed> {
    let pieces = frame.packet.payload.pieces().len();
    let packets = match (cut(frame, offloads), frame.packet.gso) {
        (Some(mss), _) => gso::segment(&frame.packet, usize::from(mss))?,
        (None, Some(mss)) if pieces > PIECES && !offloads.long => {
            gso::shorten(&frame.packet, usize::from(mss))?
        }
        _ => return finish_one(frame, offloads).map(|()| None),
    };
    Ok(Some(packets))
}

/// [`finish`] for the `packets` that `frame` is cut into.
#[inline(never)]
fn finish_each(
    frame: &mut Frame,
    mut packets: Vec<Packet>,
    offloads: Offloads,
    send: &mut impl FnMut(Frame),
) -> Result<(), Malformed> {
    frame.packet.leave_charge_to(&mut packets);
    // The card finds all of them at once.
    let _held = doorbell::hold();
    for packet in packets {
        let mut frame = Frame {
            header: frame.header,
            packet,
            hooks: frame.hooks,
            filter: frame.filter.clone(),
        };
        finish_one(&mut frame, offloads)?;
        send(frame);
    }
    Ok(())
}

/// [`finish`] for a frame that is short enough, but for sending it.
#[inline(never)]
fn finish_one(frame: &mut Frame, offloads: Offloads) -> Result<(), Malformed> {
    if has_to_sum(&frame.packet, offloads) {
        gso::finish_checksum(&mut frame.packet)?;
    }
    if !offloads.long {
        frame.packet.payload.gather();
    }
    Ok(())
}

/// Whether a device with `offloads` leaves a checksum of `packet` that is
/// missing to others.
fn has_to_sum(packet: &Packet, offloads: Offloads) -> bool {
    !offloads.checksum || packet.inner() != 0 && !offloads.inner_checksum
}

/// The payload of each segment that a super-segment is cut into for a device
/// with `offloads`, if it does not cut it itself.
fn cut(frame: &Frame, offloads: Offloads) -> Option<u16> {
    let mss = frame.packet.gso?;
    let able = match frame.header.ethertype {
        _ if frame.packet.inner() != 0 => offloads.tunnel,
        _ if gso::is_udp(&frame.packet) => offloads.uso,
        ethertype::IPV6 => offloads.tso6,
        _ => offloads.tso4,
    };
    (!able).then_some(mss)
}

/// Sends an ARP message from this interface through the output hooks.
pub(crate) fn send_arp(interface: &Interface, dst: Mac, message: &arp::Message) {
    let mut body = [0u8; arp::LEN];
    message.emit(&mut body);
    let packet = Packet::new(&body, Payload::new(), Checksum::Unchecked);
    let header = Header::new(dst, message.sender_mac, ethertype::ARP);
    let mut frame = Frame::new(header, packet);
    if filter::arp_output(interface, &mut frame) {
        transmit(interface, &mut frame, None);
    }
}

fn arp_input(link: &Link, config: &config::Config, body: &[u8]) {
    let interface = &link.interface;
    if link.flags & flags::NOARP != 0 {
        return;
    }
    let Ok(message) = arp::Message::parse(body) else {
        interface.count(Count::ReceiveError);
        return;
    };
    if message.sender_mac == interface.mac {
        return;
    }
    // Another station claiming one of this host's addresses is not
    // believed.
    if config.is_local(IpAddr::V4(message.sender_ip)) {
        return;
    }
    let target = IpAddr::V4(message.target_ip);
    let here = config.address(interface.index, target).is_some();
    // The addresses of other interfaces are this machine's too, unless the
    // administrator has each answer for its own.
    let for_us = here
        || config.is_local(target)
            && !message.target_ip.is_loopback()
            && !config.conf4.on(&link.conf4, V4::ArpIgnore);
    if !message.sender_ip.is_unspecified() {
        let update = match (message.operation, for_us) {
            (arp::Operation::Request, true) => Update::SOLICITATION,
            (arp::Operation::Reply, true) => Update::ARP_REPLY,
            _ => Update::GRATUITOUS,
        };
        let sender = IpAddr::V4(message.sender_ip);
        neighbor::update(interface, sender, Some(message.sender_mac), update);
    }
    if message.operation != arp::Operation::Request {
        return;
    }
    if for_us || answers_for(config, link, message.sender_ip, message.target_ip) {
        let reply = arp::Message::reply_to(&message, interface.mac);
        send_arp(interface, message.sender_mac, &reply);
    }
}

/// Whether a router answers for `target` as if it were its own: it is asked
/// to for that one, or for all that it reaches by other interfaces.
fn answers_for(config: &config::Config, link: &Link, sender: Ipv4Addr, target: Ipv4Addr) -> bool {
    if !link.conf4.forwards() {
        return false;
    }
    let flow = Flow {
        src: Some(sender.into()),
        iif: link.index(),
        ..Flow::to(target.into())
    };
    let elsewhere =
        |found: Found| found.route.kind == RouteKind::Unicast && found.hop.oif != link.index();
    config.find(&flow).is_ok_and(elsewhere)
        && (config.conf4.on(&link.conf4, V4::ProxyArp)
            || config.proxies.contains(&(link.index(), target.into())))
}

/// Announces `addr` on `interface` with a gratuitous ARP, as Linux does
/// when an address comes up.
pub fn announce(interface: &Interface, addr: Ipv4Addr) {
    if interface.kind == Kind::Ethernet {
        send_arp(
            interface,
            Mac::BROADCAST,
            &arp::Message::gratuitous(interface.mac, addr),
        );
    }
}

/// Asks for neighbor `addr`'s MAC: an ARP request or a neighbor
/// solicitation, to every station or, to confirm a known neighbor, to `to`.
pub fn solicit(interface: &Interface, addr: IpAddr, to: Option<Mac>) {
    let config = interface.net.config();
    match addr {
        IpAddr::V4(target) => {
            let sender = match config.select_source(interface.index, addr) {
                Some(IpAddr::V4(sender)) => sender,
                _ => Ipv4Addr::UNSPECIFIED,
            };
            let request = arp::Message::request(interface.mac, sender, target);
            send_arp(interface, to.unwrap_or(Mac::BROADCAST), &request);
        }
        IpAddr::V6(target) => {
            let Some(IpAddr::V6(src)) = config.select_source(interface.index, addr) else {
                return;
            };
            let packet = ndp::solicitation(src, interface.mac, target, to.map(|_| target));
            let dst = to.unwrap_or_else(|| Mac::ipv6_multicast(ndp::solicited_node(target)));
            inet::count_output(&interface.net, &packet);
            send(interface, dst, packet);
        }
    }
}

/// Ask from the unspecified address, without a source link-layer option.
pub(super) fn probe(net: &Net, index: u32, target: Ipv6Addr, nonce: Option<ndp::Nonce>) {
    let config = net.config();
    let Some(link) = config.link(index) else {
        return;
    };
    if !link.interface.carrier()
        || !config
            .address(index, target.into())
            .is_some_and(|a| a.flags & TENTATIVE != 0)
    {
        return;
    }
    let packet = ndp::dad_probe(target, nonce);
    inet::count_output(net, &packet);
    send(
        &link.interface,
        Mac::ipv6_multicast(ndp::solicited_node(target)),
        packet,
    );
}

/// Sends a router solicitation from `interface`, and arms the next one until a
/// router answers or `router_solicitations` went unanswered.
pub fn solicit_routers(interface: Arc<Interface>) {
    solicit_routers_again(interface, None);
}

/// [`solicit_routers`], `last` after the solicitation before it.
fn solicit_routers_again(interface: Arc<Interface>, last: Option<Duration>) {
    if interface.kind != Kind::Ethernet || interface.advertised.load(Ordering::Relaxed) {
        return;
    }
    let config = interface.net.config();
    let listens =
        |link: &&Link| link.is_up() && link.conf6.hears_routers() && !link.conf6.disabled();
    let Some(link) = config.link(interface.index).filter(listens) else {
        return;
    };
    let link_local = config
        .addresses_of(interface.index)
        .find(|a| scope_of(a.addr) == scope::LINK && a.flags & TENTATIVE == 0);
    let Some(&config::Address {
        addr: IpAddr::V6(src),
        ..
    }) = link_local
    else {
        return;
    };
    let limit = link.conf6.get(V6::RouterSolicitations);
    let sent = interface.solicitations.fetch_add(1, Ordering::Relaxed) + 1;
    if u32::try_from(limit).is_ok_and(|limit| sent > limit) {
        return;
    }
    let solicitation = Message::RouterSolicitation {
        source: Some(interface.mac),
    };
    let packet = solicitation.packet(src, ndp::ALL_ROUTERS);
    inet::count_output(&interface.net, &packet);
    send(&interface, Mac::ipv6_multicast(ndp::ALL_ROUTERS), packet);
    let mut random = [0; 4];
    crate::random::fill(&mut random);
    let random = u32::from_ne_bytes(random);
    if let Some(wait) = slaac::next_solicitation(sent, limit, last, random) {
        let next = Resolicit {
            interface: Arc::downgrade(&interface),
            sent,
            wait,
        };
        timer::arm(crate::time::now() + wait, Arc::new(next));
    }
}

/// The timer of the router solicitation `wait` after the `sent`th. An interface
/// that is gone needs none, and one that came up again has a timer of its own.
struct Resolicit {
    interface: Weak<Interface>,
    sent: u32,
    wait: Duration,
}

impl Expiry for Resolicit {
    fn expire(self: Arc<Self>, _key: TimerKey) {
        let interface = self.interface.upgrade();
        let is_latest = |it: &Arc<Interface>| it.solicitations.load(Ordering::Relaxed) == self.sent;
        if let Some(interface) = interface.filter(is_latest) {
            solicit_routers_again(interface, Some(self.wait));
        }
    }
}

/// A Neighbor Discovery message that arrived on interface `index` of `net`,
/// its ICMPv6 checksum checked.
pub fn ndp_input(net: &Net, index: u32, datagram: &Datagram) {
    let (IpAddr::V6(src), IpAddr::V6(dst)) = (datagram.src, datagram.dst) else {
        return;
    };
    let config = net.config();
    let Some(link) = config.link(index) else {
        return;
    };
    let interface = &link.interface;
    if interface.kind != Kind::Ethernet {
        return;
    }
    let bytes = datagram.upper_payload().to_vec();
    let Ok((message, nonce)) = Message::parse_with_nonce(&bytes, src, dst, datagram.ttl) else {
        interface.count(Count::ReceiveError);
        return;
    };
    match message {
        Message::NeighborSolicitation { target, source } => {
            let address = config.address(index, target.into());
            let own = address.is_some();
            let flags = address.map_or(0, |a| a.flags);
            let optimistic = flags & OPTIMISTIC != 0;
            if flags & TENTATIVE != 0 {
                if src.is_unspecified() {
                    let _ = net.change(|draft| draft.duplicate(index, target, nonce));
                    return;
                }
                if !optimistic {
                    return;
                }
            }
            let anycast = config
                .addresses_of(index)
                .any(|a| a.anycast(link) == Some(target));
            if !own && !anycast && !proxied(&config, link, target) {
                return;
            }
            if let (false, Some(mac)) = (src.is_unspecified(), source) {
                neighbor::update(interface, IpAddr::V6(src), Some(mac), Update::SOLICITATION);
            }
            // An anycast or proxy target cannot be the source of its reply.
            let destination = if src.is_unspecified() {
                ndp::ALL_NODES
            } else {
                src
            };
            let sender = if own {
                target
            } else {
                let Some(IpAddr::V6(addr)) = config.select_source(index, destination.into()) else {
                    return;
                };
                addr
            };
            let advert = Message::NeighborAdvertisement {
                flags: AdvertFlags {
                    router: link.conf6.get(V6::Forwarding) != 0,
                    solicited: !src.is_unspecified(),
                    override_: own && !optimistic && dst.is_multicast(),
                },
                target,
                target_mac: dst.is_multicast().then_some(interface.mac),
            };
            let mut packet = advert.packet(sender, destination);
            inet::count_output(net, &packet);
            if src.is_unspecified() {
                send(interface, Mac::ipv6_multicast(ndp::ALL_NODES), packet);
                return;
            }
            match source {
                Some(mac) => send(interface, mac, packet),
                None => {
                    let src = IpAddr::V6(src);
                    if let Some(mac) = neighbor::resolve(interface, src, &mut packet, 0) {
                        send(interface, mac, packet);
                    }
                }
            }
        }
        Message::NeighborAdvertisement {
            flags,
            target,
            target_mac,
        } => {
            // A multicast advertisement must not claim to be solicited.
            if dst.is_multicast() && flags.solicited {
                return;
            }
            if let Some(address) = config.address(index, target.into()) {
                // A competing advertisement fails DAD even for an
                // optimistic address. Never learn a neighbor for ourselves.
                if address.flags & TENTATIVE != 0 {
                    let _ = net.change(|draft| draft.duplicate(index, target, None));
                }
                return;
            }
            let is_default = link.conf6.hears_routers() && config.is_default_router(index, target);
            let target = IpAddr::V6(target);
            let update = Update::advertisement(flags.solicited, flags.override_, flags.router);
            neighbor::update(interface, target, target_mac, update);
            if is_default && !flags.router && neighbor::is_host(interface, target) {
                let _ = net.change(|draft| {
                    draft.forget_router(index, target);
                    Ok::<_, abi::Errno>(())
                });
            }
        }
        Message::RouterAdvertisement(advert) => {
            if scope_of(IpAddr::V6(src)) != scope::LINK || !link.conf6.hears_routers() {
                return;
            }
            interface.advertised.store(true, Ordering::Relaxed);
            if let Some(mac) = advert.source {
                let update = Update {
                    solicited: false,
                    override_: true,
                    create: true,
                    router: Some(true),
                };
                neighbor::update(interface, IpAddr::V6(src), Some(mac), update);
            }
            let now = inet::now();
            let _ = net.change(|draft| {
                draft.router_advert(index, src, &advert, now);
                Ok::<_, abi::Errno>(())
            });
        }
        Message::RouterSolicitation { .. } => {}
    }
}

/// Whether a router answers on `link` for the neighbor `target`.
fn proxied(config: &config::Config, link: &Link, target: Ipv6Addr) -> bool {
    config.conf6.all.get(V6::Forwarding) != 0
        && (link.conf6.get(V6::ProxyNdp) != 0 || config.conf6.all.get(V6::ProxyNdp) != 0)
        && config.proxies.contains(&(link.index(), target.into()))
}

/// Whether `addr` is a link-scoped IPv6 multicast group this host is in:
/// all nodes, all routers when it is one, or the solicited-node group of an
/// address it has or answers for.
pub fn joined(config: &config::Config, index: u32, addr: Ipv6Addr) -> bool {
    addr == ndp::ALL_NODES
        || addr == ndp::ALL_ROUTERS && config.link(index).is_some_and(Link::is_among_routers)
        || config.link(index).is_some_and(|link| {
            config
                .addresses_of(index)
                .filter_map(|a| a.anycast(link))
                .any(|a| ndp::solicited_node(a) == addr)
        })
        || config
            .addresses_of(index)
            .map(|a| a.addr)
            .chain(config.proxies.iter().filter(|p| p.0 == index).map(|p| p.1))
            .any(|a| matches!(a, IpAddr::V6(v6) if ndp::solicited_node(v6) == addr))
}
