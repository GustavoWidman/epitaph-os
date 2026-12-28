//! The IP hooks inside the bridge hooks. A packet keeps its original
//! Ethernet header and does not lose a hop merely by crossing a bridge.

use alloc::boxed::Box;
use core::{
    net::IpAddr,
    sync::atomic::{AtomicU32, Ordering},
};
use filter::context::{Hook, Meta, Origin};
use net::{
    ip,
    netlink::ifla_br,
    wire::ethernet::{ethertype, Header},
};

use super::{
    frame::{Again, Held},
    Crossing, LetGo, Next, Passage, Queue,
};
use crate::netdev::{bridge::Layout, neighbor, Config, Frame, Link};

/// Send bridged IPv4 through IP hooks.
pub const IPV4: u32 = 1;
/// Send bridged IPv6 through IP hooks.
pub const IPV6: u32 = 2;
/// Request the ARP forward hook.
pub const ARP: u32 = 4;
/// Include packets inside VLAN tags.
pub const VLAN: u32 = 8;
/// Include packets inside PPPoE sessions.
pub const PPPOE: u32 = 16;
/// Prefer a matching VLAN interface for IP input.
pub const VLAN_INPUT: u32 = 32;

/// All switches start off, as on a machine without the module.
#[derive(Default)]
pub struct Settings(AtomicU32);

impl Settings {
    /// Whether the namespace enables this bridge sysctl.
    pub fn enabled(&self, bit: u32) -> bool {
        self.0.load(Ordering::Relaxed) & bit != 0
    }

    /// Changes one switch without affecting the others.
    pub fn set(&self, bit: u32, enabled: bool) {
        if enabled {
            self.0.fetch_or(bit, Ordering::Relaxed);
        } else {
            self.0.fetch_and(!bit, Ordering::Relaxed);
        }
    }
}

const SESSION: u16 = 0x8864;
const PPP_HEADER: usize = 8;

/// The protocol in a PPPoE session frame.
fn protocol(frame: &Frame) -> Option<u16> {
    if frame.header.ethertype != SESSION {
        return Some(frame.header.ethertype);
    }
    let header = frame.packet.front().get(..PPP_HEADER)?;
    let length = usize::from(u16::from_be_bytes([header[4], header[5]]));
    if header[..2] != [0x11, 0] || length < 2 || length + 6 > frame.packet.len() {
        return None;
    }
    match header[6..8] {
        [0, 0x21] => Some(ethertype::IPV4),
        [0, 0x57] => Some(ethertype::IPV6),
        _ => None,
    }
}

/// Only prerouting makes the choice. In particular, stripping a tag on
/// egress cannot change which hooks the frame passes.
pub(super) fn enabled(own: &Link, layout: &Layout, frame: &Frame, hook: Hook) -> bool {
    if hook != Hook::Prerouting {
        return hook == Hook::Forward
            && frame
                .filter
                .as_ref()
                .is_some_and(|meta| meta.bridge_input != 0);
    }
    let settings = &own.interface.net.netfilter.bridge;
    if frame.header.tag.is_some() && !settings.enabled(VLAN)
        || frame.header.ethertype == SESSION && !settings.enabled(PPPOE)
    {
        return false;
    }
    match protocol(frame) {
        Some(ethertype::IPV4) => {
            settings.enabled(IPV4) || layout.get(ifla_br::NF_CALL_IPTABLES) != 0
        }
        Some(ethertype::IPV6) => {
            settings.enabled(IPV6) || layout.get(ifla_br::NF_CALL_IP6TABLES) != 0
        }
        _ => false,
    }
}

/// Chooses the VLAN standing on the bridge when the administrator asked
/// for it and such a link exists.
fn logical<'a>(config: &'a Config, own: &Link, header: &Header) -> Option<&'a Link> {
    let tag = header.tag?;
    let above = own.interface.above()?;
    above.vlan(tag.protocol, tag.vid())?.link_in(config)
}

/// What there is of a packet besides itself while a bridge has it out of its
/// frame, for a hook of IP.
#[derive(Clone, Copy)]
pub struct Inner {
    /// The header of the PPPoE session that it is in.
    session: [u8; PPP_HEADER],
    /// Where it was to go before.
    dst: IpAddr,
}

/// A packet out of its frame, and how it goes on if it waited.
type Taken = (ip::Datagram, Inner, Option<LetGo>);

/// Runs the corresponding IP hook with the bridge as the logical device, or
/// what is left of it for a packet that waited there and goes on `again`.
pub(super) fn pass(
    config: &Config,
    own: &Link,
    (input, output): (Option<&Link>, Option<&Link>),
    frame: &mut Frame,
    hook: Hook,
    held: &Held,
    again: Option<Again>,
) -> Passage {
    let net = &own.interface.net;
    let mut out = Queue::new(net);
    let taken = match again {
        None => take_out(config, own, (input, output), frame, hook, &mut out),
        Some(Again { held, let_go }) => {
            let datagram = ip::parse_unsummed(take(&mut frame.packet)).ok();
            let taken = datagram.zip(held.inner);
            let taken = taken.map(|(datagram, inner)| (datagram, inner, Some(let_go)));
            taken.ok_or(Passage::Stopped)
        }
    };
    let passage = match taken {
        Ok(taken) => cross(config, own, frame, hook, taken, held, &mut out),
        Err(passage) => passage,
    };
    out.flush();
    passage
}

fn take(packet: &mut net::Packet) -> net::Packet {
    core::mem::replace(packet, net::Packet::from_pieces(net::Payload::new()))
}

/// Takes the packet out of a frame that comes to a hook of IP, or says at once
/// what becomes of it.
fn take_out(
    config: &Config,
    own: &Link,
    (input, output): (Option<&Link>, Option<&Link>),
    frame: &mut Frame,
    hook: Hook,
    out: &mut Queue,
) -> Result<Taken, Passage> {
    let net = &own.interface.net;
    let Some(proto) = protocol(frame) else {
        return Err(Passage::Stopped);
    };
    let filtered = out.is_filtered(hook, proto == ethertype::IPV6);
    if hook != Hook::Prerouting && !filtered {
        if let Some(meta) = &mut frame.filter {
            meta.physical_out = output.map_or(0, Link::index);
        }
        return Err(Passage::On);
    }
    let mut packet = take(&mut frame.packet);
    let mut session = [0; PPP_HEADER];
    if frame.header.ethertype == SESSION {
        session.copy_from_slice(&packet.front()[..PPP_HEADER]);
        packet.advance(PPP_HEADER);
    }
    let Ok(mut datagram) = ip::parse(packet) else {
        return Err(Passage::Stopped);
    };
    if datagram.dst.is_ipv6() != (proto == ethertype::IPV6) {
        return Err(Passage::Stopped);
    }
    let meta = frame.filter.get_or_insert_default();
    if hook == Hook::Prerouting {
        let vlan = net
            .netfilter
            .bridge
            .enabled(VLAN_INPUT)
            .then(|| logical(config, own, &frame.header))
            .flatten();
        meta.namespace = net.origin.inode;
        meta.bridge_index = own.index();
        meta.bridge_input = vlan.unwrap_or(own).index();
        meta.physical_in = input.map_or(0, Link::index);
        meta.physical_out = 0;
        if datagram.fragment && out.is_tracked() {
            let Some(whole) = super::super::reassemble(datagram, own, out) else {
                return Err(Passage::Stopped);
            };
            datagram = whole;
            meta.longest = datagram.longest;
        }
    } else {
        meta.physical_out = output.map_or(0, Link::index);
    }
    if !filtered {
        frame.packet = datagram.packet;
        if frame.header.ethertype == SESSION {
            frame.packet.prepend(&session);
        }
        return Err(Passage::On);
    }
    let dst = datagram.dst;
    Ok((datagram, Inner { session, dst }, None))
}

/// Takes a packet through a hook of IP and puts it in its frame again.
fn cross(
    config: &Config,
    own: &Link,
    frame: &mut Frame,
    hook: Hook,
    (mut datagram, inner, let_go): Taken,
    held: &Held,
    out: &mut Queue,
) -> Passage {
    let meta = frame.filter.get_or_insert_default();
    let logical = config.link(meta.bridge_input).unwrap_or(own);
    let crossing = Crossing {
        hook,
        iif: (hook != Hook::Postrouting).then_some(logical),
        oif: (hook != Hook::Prerouting).then_some(own),
        ethernet: Some(&frame.header),
        origin: Origin::Nobody,
        groups: &[],
        sender: None,
    };
    let next = || {
        Next::Bridge(Box::new(Held {
            inner: Some(inner),
            ..held.clone()
        }))
    };
    let passage = out.pass(config, crossing, &mut datagram, meta, let_go, &next);
    if !passage.goes_on() {
        return passage;
    }
    let Inner {
        session: mut ppp,
        dst,
    } = inner;
    if frame.header.ethertype == SESSION {
        let Ok(length) = u16::try_from(datagram.packet.len() + 2) else {
            return Passage::Stopped;
        };
        ppp[4..6].copy_from_slice(&length.to_be_bytes());
    }
    if hook == Hook::Prerouting
        && dst != datagram.dst
        && !translated(
            config,
            own,
            logical,
            &datagram,
            meta,
            &mut frame.header,
            &ppp,
        )
    {
        return Passage::Stopped;
    }
    if frame.header.ethertype == SESSION {
        datagram.packet.prepend(&ppp);
    }
    frame.packet = datagram.packet;
    Passage::On
}

/// A destination on the same bridge needs only another destination MAC.
/// A local or routed one enters the IP stack at the bridge interface.
fn translated(
    config: &Config,
    own: &Link,
    logical: &Link,
    datagram: &ip::Datagram,
    meta: &Meta,
    header: &mut Header,
    ppp: &[u8; PPP_HEADER],
) -> bool {
    let mut flow = datagram.flow(logical.index());
    flow.mark = meta.mark;
    let Ok(route) = config.path(&flow) else {
        return false;
    };
    if route.oif != logical.index() || route.is_local() {
        header.dst = own.interface.mac;
        return true;
    }
    if !super::super::forward::forwards(config, logical, datagram.dst.is_ipv6()) {
        return false;
    }
    let address = route.gateway.unwrap_or(datagram.dst);
    let mut packet = datagram.packet.clone();
    if header.ethertype == SESSION {
        packet.prepend(ppp);
    }
    let mut waiting = Box::new(meta.clone());
    waiting.resume_bridge = true;
    let pending = Frame {
        header: *header,
        packet,
        hooks: 0,
        filter: Some(waiting),
    };
    let Some(mac) = neighbor::resolve_bridge(&logical.interface, address, pending) else {
        return false;
    };
    header.dst = mac;
    true
}
