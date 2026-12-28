//! Hooks before a frame is handed to an upper device, at the bridge and
//! before a device transmits it. The frame keeps the connection and mark
//! across these hooks, including when a bridge floods copies to many ports.

use super::{Machine, Reject};
use crate::netdev::{backlog, bridge::Layout, neighbor, Config, Direction, Frame, Interface, Link};
use core::{net::IpAddr, sync::atomic::Ordering};
use filter::{
    context::{family, Bridge, Context, Device, Hook, Origin},
    hooks::{self, Outcome},
};
use net::{
    ip::{self, Datagram},
    wire::ethernet::{ethertype, Header, TAG},
};

/// The first read of the hook mask also tells the bridge whether a frame
/// needs to carry anything between its ports.
#[inline]
pub fn incoming(link: &Link, frame: &mut Frame, direction: Direction) -> bool {
    let mask = link.interface.net.netfilter.active.load(Ordering::Acquire);
    frame.hooks = mask;
    mask & hooks::INGRESS == 0
        || single(link, frame, family::NETDEV, Hook::Ingress, Some(direction))
}

/// The egress hook runs before any software segmentation.
#[inline]
pub fn outgoing(interface: &Interface, frame: &mut Frame) -> bool {
    let mask = interface.net.netfilter.active.load(Ordering::Acquire);
    frame.hooks = mask;
    mask & hooks::EGRESS == 0
        || interface
            .link()
            .is_some_and(|link| single(&link, frame, family::NETDEV, Hook::Egress, None))
}

/// ARP input, once a frame has reached the receiving interface.
pub fn arp(link: &Link, frame: &mut Frame, input: bool) -> bool {
    let mask = link.interface.net.netfilter.active.load(Ordering::Acquire);
    let (bit, hook) = if input {
        (hooks::ARP_INPUT, Hook::Input)
    } else {
        (hooks::ARP_OUTPUT, Hook::Output)
    };
    mask & bit == 0 || single(link, frame, family::ARP, hook, None)
}

/// ARP output, for ARP messages this machine generates.
pub fn arp_output(interface: &Interface, frame: &mut Frame) -> bool {
    interface.net.netfilter.active.load(Ordering::Acquire) & hooks::ARP_OUTPUT == 0
        || interface
            .link()
            .is_some_and(|link| arp(&link, frame, false))
}

fn single(
    link: &Link,
    frame: &mut Frame,
    family: u8,
    hook: Hook,
    direction: Option<Direction>,
) -> bool {
    let input = matches!(hook, Hook::Input | Hook::Ingress);
    let path = Path {
        family,
        bridge: None,
        input: input.then_some(link),
        output: (!input).then_some(link),
        direction,
    };
    path.pass(&link.interface.net.config(), frame, hook, None)
}

/// The ports a frame came and goes by. Neither is the bridge interface.
struct Path<'a> {
    family: u8,
    bridge: Option<Bridge>,
    input: Option<&'a Link>,
    output: Option<&'a Link>,
    direction: Option<Direction>,
}

/// Whether a bridge hook or the postrouting hook that follows it has
/// work. Only IP prerouting decides whether to carry IP state onward.
#[inline]
pub fn needed(frame: &Frame, hook: Hook) -> bool {
    let mask = frame.hooks;
    if mask == 0 {
        return false;
    }
    let post = matches!(hook, Hook::Forward | Hook::Output);
    let bridge = hook.bit() | if post { Hook::Postrouting.bit() } else { 0 };
    mask & hooks::bridge_bits(bridge) != 0
        || (hook == Hook::Prerouting && mask & hooks::IP_MASK != 0)
        || (hook == Hook::Forward
            && frame
                .filter
                .as_ref()
                .is_some_and(|meta| meta.bridge_input != 0))
}

/// What a frame passes on arrival, delivery to the bridge, or departure
/// through a port. A locally generated frame starts at output.
pub fn bridge(
    config: &Config,
    own: &Link,
    layout: &Layout,
    from: Option<usize>,
    to: Option<usize>,
    frame: &mut Frame,
    hook: Hook,
) -> bool {
    let carries_ip = super::bridge::enabled(own, layout, frame, hook);
    if !carries_ip && frame.hooks & hooks::BRIDGE_MASK == 0 {
        return true;
    }
    let link = |index: usize| layout.members[index].port.link_in(config);
    let input = from.and_then(link);
    let output = to.and_then(link);
    if from.is_some() != input.is_some() || to.is_some() != output.is_some() {
        return false;
    }
    let switch = &layout.switch;
    let vlan = from
        .filter(|_| switch.vlan_filtering)
        .map(|at| (switch.ports[at].vlans.pvid, switch.vlan_protocol));
    let bridge = Bridge {
        index: own.index(),
        name: own.name(),
        mac: own.interface.mac.0,
        vlan,
    };
    let dst = frame.header.dst;
    let direction = if from.is_none() || dst == own.interface.mac {
        Direction::Host
    } else if dst.is_broadcast() {
        Direction::Broadcast
    } else if dst.is_multicast() {
        Direction::Multicast
    } else {
        Direction::OtherHost
    };
    let mut path = Path {
        family: family::BRIDGE,
        bridge: Some(bridge),
        input,
        output,
        direction: Some(direction),
    };
    // A neighbour resolved while DNAT was waiting. The packet already
    // crossed IP prerouting and the earlier bridge chains.
    if hook == Hook::Prerouting
        && frame
            .filter
            .as_mut()
            .is_some_and(|meta| core::mem::take(&mut meta.resume_bridge))
    {
        return path.pass(config, frame, hook, Some(true));
    }
    let mut pass = |path: &Path, hook| {
        if frame.hooks & hooks::BRIDGE_MASK == 0 {
            return super::bridge::pass(config, own, input, output, frame, hook);
        }
        if !carries_ip {
            return path.pass(config, frame, hook, None);
        }
        path.pass(config, frame, hook, Some(false))
            && super::bridge::pass(config, own, input, output, frame, hook)
            && path.pass(config, frame, hook, Some(true))
    };
    if !pass(&path, hook) {
        return false;
    }
    if to.is_some() {
        path.input = None;
        return pass(&path, Hook::Postrouting);
    }
    true
}

impl Path<'_> {
    fn pass(&self, config: &Config, frame: &mut Frame, hook: Hook, after: Option<bool>) -> bool {
        let Some(link) = self.input.or(self.output) else {
            return false;
        };
        let net = &link.interface.net;
        let Some(rules) = net.netfilter.published.get() else {
            return true;
        };
        if self.family == family::BRIDGE
            && (!rules.hooks.has_bridge(hook, after)
                || rules.hooks.misses_bridge(hook, frame.packet.front()))
        {
            return true;
        }
        let machine = Machine::of(net, config);
        let mut bytes = [0; 14 + TAG];
        frame.header.emit(&mut bytes);
        let bytes = &mut bytes[..frame.header.len()];
        let mut datagram = datagram(frame);
        let meta = frame.filter.get_or_insert_default();
        meta.namespace = net.origin.inode;
        let mut context = Context {
            hook,
            ethertype: frame.header.ethertype,
            ethernet: Some(bytes),
            bridge: self.bridge,
            packet_type: self.direction.map(|kind| kind as u8),
            datagram: &mut datagram,
            iif: self.input.map(|link| link as &dyn Device),
            oif: self.output.map(|link| link as &dyn Device),
            meta,
            origin: Origin::Nobody,
            groups: &[],
            host: &machine,
            space: &net.netfilter.space,
            nfproto: 0,
            reject: None,
        };
        let outcome = match after {
            Some(after) => rules.hooks.bridge(&mut context, after),
            None => rules.hooks.frame(self.family, &mut context),
        };
        match outcome {
            // Nobody can listen.
            Outcome::Drop | Outcome::Queue(_) => return false,
            Outcome::Reject(reject) => {
                if let Some(input) = self.input {
                    answer(input, frame.header, &datagram, reject);
                }
                return false;
            }
            Outcome::Accept | Outcome::Reroute => {}
        }
        let Ok(header) = Header::parse(bytes) else {
            return false;
        };
        frame.header = header;
        frame.packet = datagram.packet;
        true
    }
}

/// A bridge can reject a packet even when it has no address or route
/// of its own. Return the reply over the link it came by.
fn answer(input: &Link, mut header: Header, datagram: &Datagram, reject: Reject) {
    if !header.dst.is_unicast() || !net::icmp::may_answer(datagram) {
        return;
    }
    let packet = match reject {
        Reject::Reset => super::reset(datagram),
        Reject::Icmp { kind, code } => net::icmp::message(
            datagram,
            net::icmp::Error::Filtered { kind, code },
            datagram.dst,
        )
        .map(|(packet, _)| packet),
    };
    if let Some(packet) = packet {
        core::mem::swap(&mut header.src, &mut header.dst);
        backlog::send(&input.interface.port, Frame::new(header, packet));
    }
}

/// Non-IP frames still have a network payload, but no transport header.
fn datagram(frame: &Frame) -> Datagram {
    if matches!(frame.header.ethertype, ethertype::IPV4 | ethertype::IPV6) {
        if let Ok(packet) = ip::parse(frame.packet.clone()) {
            if packet.dst.is_ipv6() == (frame.header.ethertype == ethertype::IPV6) {
                return packet;
            }
        }
    }
    Datagram {
        src: [0; 4].into(),
        dst: [0; 4].into(),
        protocol: 0,
        ttl: 0,
        tos: 0,
        upper: 0,
        end: frame.packet.len(),
        dont_fragment: false,
        fragment: false,
        longest: 0,
        packet: frame.packet.clone(),
    }
}

/// A netdev dup or fwd. Bound recursive sends, including ones that
/// the per-CPU backlog defers.
pub(super) fn transmit(config: &Config, index: u32, context: &Context, next: Option<IpAddr>) {
    let Some(link) = config.link(index) else {
        return;
    };
    if context.meta.redirects >= 2 || !link.is_up() {
        return;
    }
    let Some(bytes) = context.ethernet.as_deref() else {
        return;
    };
    let Ok(mut header) = Header::parse(bytes) else {
        return;
    };
    let mut packet = context.datagram.packet.clone();
    if let Some(address) = next {
        let Some((mac, resolved)) = neighbor::resolve(&link.interface, address, packet) else {
            return;
        };
        header.dst = mac;
        header.src = link.interface.mac;
        packet = resolved;
    }
    let mut frame = Frame::new(header, packet);
    let meta = frame.filter.get_or_insert_default();
    **meta = context.meta.clone();
    meta.redirects += 1;
    backlog::send(&link.interface.port, frame);
}
