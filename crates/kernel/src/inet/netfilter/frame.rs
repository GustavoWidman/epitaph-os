//! Hooks before a frame is handed to an upper device, at the bridge and
//! before a device transmits it. The frame keeps the connection and mark
//! across these hooks, including when a bridge floods copies to many ports.

use super::{queue::comes_to, LetGo, Machine, Next, Passage, Queue, Reject};
use crate::netdev::{
    above, backlog, bridge::Layout, neighbor, Config, Direction, Frame, Interface, Link,
};
use alloc::boxed::Box;
use core::{net::IpAddr, sync::atomic::Ordering};
use filter::{
    context::{family, Bridge, Context, Device, Hook, Meta, Origin},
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
    mask & hooks::EGRESS == 0 || egress(interface, frame)
}

/// The hook of [`outgoing`]. It is never inlined: the copy of the link would be
/// on the stack of whoever sends a frame, with a hook there or without.
#[inline(never)]
fn egress(interface: &Interface, frame: &mut Frame) -> bool {
    interface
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
    let config = link.interface.net.config();
    path.pass(&config, frame, hook, None, None, None).goes_on()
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

/// Where a frame is at a bridge.
pub struct Way<'a> {
    pub layout: &'a Layout,
    /// The places of the ports that it came by and leaves by.
    pub from: Option<usize>,
    pub to: Option<usize>,
    /// The first hook that comes. That of departure may follow it.
    pub hook: Hook,
    /// It is for this machine.
    pub ours: bool,
}

/// What a frame needs to go on that waits at a bridge.
#[derive(Clone)]
pub struct Held {
    /// The interface of the bridge.
    pub(super) bridge: u32,
    /// The numbers of the ports.
    pub from: Option<u16>,
    pub to: Option<u16>,
    pub hook: Hook,
    pub ours: bool,
    pub(super) carries_ip: bool,
    /// What else there is of a packet that waits in a hook of IP.
    pub(super) inner: Option<super::bridge::Inner>,
}

impl Held {
    fn of(own: &Link, way: &Way, carries_ip: bool) -> Held {
        let number = |at: usize| way.layout.switch.ports[at].number;
        Held {
            bridge: own.index(),
            from: way.from.map(number),
            to: way.to.map(number),
            hook: way.hook,
            ours: way.ours,
            carries_ip,
            inner: None,
        }
    }

    /// Takes `frame` on from where it waited, if the bridge is still there.
    pub(super) fn go_on(self, config: &Config, frame: Frame, let_go: LetGo) {
        let own = config.link(self.bridge);
        if let Some(bridge) = own.and_then(|own| above::bridge_of(&own.interface.port)) {
            bridge.go_on(frame, Again { held: self, let_go });
        }
    }
}

/// A frame goes on that waited.
pub struct Again {
    pub held: Held,
    pub(super) let_go: LetGo,
}

/// The parts of a bridge's hook, with that of IP in the middle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Part {
    /// What does not go through IP takes both sides at once.
    Whole,
    Before,
    Ip,
    Behind,
}

impl Part {
    fn of(let_go: &LetGo) -> Part {
        match (let_go.spot.family, let_go.spot.queued.behind_ip) {
            (family::BRIDGE, None) => Part::Whole,
            (family::BRIDGE, Some(false)) => Part::Before,
            (family::BRIDGE, Some(true)) => Part::Behind,
            _ => Part::Ip,
        }
    }

    fn behind_ip(self) -> Option<bool> {
        match self {
            Part::Whole | Part::Ip => None,
            Part::Before => Some(false),
            Part::Behind => Some(true),
        }
    }
}

/// What a frame passes on arrival, delivery to the bridge, or departure
/// through a port. A locally generated frame starts at output, and one that
/// waited goes on `again` from there.
pub fn bridge(
    config: &Config,
    own: &Link,
    way: &Way,
    frame: &mut Frame,
    mut again: Option<Again>,
) -> Passage {
    let &Way {
        layout, from, to, ..
    } = way;
    let carries_ip = match &again {
        Some(again) => again.held.carries_ip,
        None => super::bridge::enabled(own, layout, frame, way.hook),
    };
    if again.is_none() && !carries_ip && frame.hooks & hooks::BRIDGE_MASK == 0 {
        return Passage::On;
    }
    let link = |index: usize| layout.members[index].port.link_in(config);
    let input = from.and_then(link);
    let output = to.and_then(link);
    if from.is_some() != input.is_some() || to.is_some() != output.is_some() {
        return Passage::Stopped;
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
    let meta = frame.filter.as_mut();
    let is_translated = way.hook == Hook::Prerouting
        && meta.is_some_and(|meta| core::mem::take(&mut meta.resume_bridge));
    let held = Held::of(own, way, carries_ip);
    let hooks = [Some(way.hook), to.map(|_| Hook::Postrouting)];
    for hook in hooks.into_iter().flatten() {
        let let_go = again.as_ref().map(|again| again.let_go);
        if !comes_to(hook, &let_go) {
            continue;
        }
        if hook == Hook::Postrouting {
            path.input = None;
        }
        let parts: &[Part] = match frame.hooks & hooks::BRIDGE_MASK {
            _ if !carries_ip => &[Part::Whole],
            0 => &[Part::Ip],
            _ => &[Part::Before, Part::Ip, Part::Behind],
        };
        let first = match let_go {
            Some(let_go) => Part::of(&let_go),
            None if is_translated => Part::Behind,
            None => parts[0],
        };
        for &part in parts.iter().filter(|&&part| part >= first) {
            let again = again.take();
            let passage = match part {
                Part::Ip => {
                    super::bridge::pass(config, own, (input, output), frame, hook, &held, again)
                }
                _ => {
                    let let_go = again.map(|again| again.let_go);
                    path.pass(config, frame, hook, part.behind_ip(), let_go, Some(&held))
                }
            };
            if !passage.goes_on() {
                return passage;
            }
        }
        // The part that it waited in is not there any more.
        if again.is_some() {
            return Passage::Stopped;
        }
    }
    Passage::On
}

impl Path<'_> {
    /// Takes a frame through a hook, or at a bridge through a side of it, from
    /// the start or from where a program `let_go` of it. It can only wait there
    /// when it is `held` for that.
    fn pass(
        &self,
        config: &Config,
        frame: &mut Frame,
        hook: Hook,
        behind_ip: Option<bool>,
        let_go: Option<LetGo>,
        held: Option<&Held>,
    ) -> Passage {
        let Some(link) = self.input.or(self.output) else {
            return Passage::Stopped;
        };
        let net = &link.interface.net;
        let Some(rules) = net.netfilter.published.get() else {
            return match let_go {
                None => Passage::On,
                Some(_) => Passage::Stopped,
            };
        };
        if self.family == family::BRIDGE
            && let_go.is_none()
            && (!rules.hooks.has_bridge(hook, behind_ip)
                || rules.hooks.misses_bridge(hook, frame.packet.front()))
        {
            return Passage::On;
        }
        let machine = Machine::of(net, config);
        let mut bytes = [0; 14 + TAG];
        frame.header.emit(&mut bytes);
        let bytes = &mut bytes[..frame.header.len()];
        let mut datagram = datagram(frame);
        let priority = frame.packet.transmit.priority;
        let meta = frame.filter.get_or_insert_with(|| {
            Box::new(Meta {
                priority,
                ..Default::default()
            })
        });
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
        let mut outcome = match (let_go, behind_ip) {
            (Some(let_go), _) => let_go.go_on(&rules.hooks, &mut context),
            (None, Some(behind)) => rules.hooks.bridge(&mut context, behind),
            (None, None) => rules.hooks.frame(self.family, &mut context),
        };
        // A frame that only crosses a bridge gets to no queue that would.
        super::tell(net);
        if let (Outcome::Queue(_), Some(held)) = (outcome, held) {
            let mut out = Queue::new(net);
            let next = || Next::Bridge(Box::new(held.clone()));
            match out.settle(&rules.hooks, &mut context, outcome, &next) {
                Some(settled) => outcome = settled,
                None => {
                    drop(rules);
                    out.flush();
                    return Passage::Taken;
                }
            }
        }
        match outcome {
            Outcome::Drop | Outcome::Queue(_) => return Passage::Stopped,
            Outcome::Reject(reject) => {
                if let Some(input) = self.input {
                    answer(input, frame.header, &datagram, reject);
                }
                return Passage::Stopped;
            }
            Outcome::Accept | Outcome::Reroute => {}
        }
        let Ok(header) = Header::parse(bytes) else {
            return Passage::Stopped;
        };
        frame.header = header;
        frame.packet = datagram.packet;
        Passage::On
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
        let mark = context.meta.mark;
        let Some(mac) = neighbor::resolve(&link.interface, address, &mut packet, mark) else {
            return;
        };
        header.dst = mac;
        header.src = link.interface.mac;
    }
    let mut frame = Frame::new(header, packet);
    let meta = frame.filter.get_or_insert_default();
    **meta = context.meta.clone();
    meta.redirects += 1;
    backlog::send(&link.interface.port, frame);
}
