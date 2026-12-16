//! What stands above an interface: the bridge it is a port of, the VLANs of
//! its link and the stations that share it. They take the frames that are
//! theirs before the interface's own stack sees them, and follow when it
//! goes up or down.
//!
//! A frame reads one flag of the port it came to, and this CPU's copy of
//! [`Above`] only when the flag is set. [`super::links`] alone changes what
//! stands where, and keeps the pile low.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::Ordering;

use abi::Errno;

use super::{
    backlog, bridge::Bridge, config::Membership, ethernet, flags, macvlan, vlan::Vlan, Count,
    Frame, Port, What,
};

/// The most interfaces that stand on each other, Linux's `MAX_NEST_DEV`.
pub const MOST_LAYERS: usize = 8;

/// What stands on a port.
#[derive(Clone, Default)]
pub struct Above {
    /// The interface of the bridge it is a port of, and its number there.
    pub bridge: Option<(Arc<Port>, u16)>,
    pub vlans: Vec<Arc<Port>>,
    pub macvlans: Vec<Arc<Port>>,
}

impl Above {
    /// The interface of the VLAN `vid` of `protocol`.
    pub fn vlan(&self, protocol: u16, vid: u16) -> Option<&Arc<Port>> {
        let is = |vlan: &Vlan| (vlan.protocol, vlan.id) == (protocol, vid);
        self.vlans
            .iter()
            .find(|port| matches!(port.what(), What::Vlan(vlan) if is(vlan)))
    }

    /// Every interface that stands on the port.
    pub fn all(&self) -> impl Iterator<Item = &Arc<Port>> {
        let bridge = self.bridge.iter().map(|(bridge, _)| bridge);
        bridge.chain(&self.vlans).chain(&self.macvlans)
    }
}

impl Port {
    /// What stands on the port, if anything does.
    #[inline]
    pub fn above(&self) -> Option<Arc<Above>> {
        if !self.topped.load(Ordering::Relaxed) {
            return None;
        }
        self.above.get()
    }

    /// The bridge the port belongs to, and its number there.
    pub fn bridge(&self) -> Option<(Arc<Port>, u16)> {
        self.above()?.bridge.clone()
    }

    pub(super) fn change_above(&self, change: impl FnOnce(&mut Above)) {
        let mut above = self.above.lock();
        let mut next = above
            .current()
            .map_or_else(Above::default, |a| (**a).clone());
        change(&mut next);
        self.topped
            .store(next.all().next().is_some(), Ordering::Relaxed);
        above.publish(next);
        drop(above);
        // Upper interfaces can belong to other network namespaces.
        // A physical port must see their groups too.
        if matches!(self.what(), What::Card) {
            if let Some(interface) = self.interface() {
                super::config::set_receive_mode(&interface);
            }
        }
    }

    /// The ports this one stands on.
    pub(super) fn below(&self) -> Vec<Arc<Port>> {
        match self.what() {
            What::Vlan(vlan) => alloc::vec![vlan.lower.clone()],
            What::Macvlan(macvlan) => alloc::vec![macvlan.lower.clone()],
            What::Bridge(bridge) => bridge.members(),
            _ => Vec::new(),
        }
    }
}

/// Hands `frame`, which came to an interface, to who stands on it; gives it back if
/// it is for the interface itself.
pub fn take(above: &Above, mut frame: Frame) -> Option<Frame> {
    if let Some(tag) = frame.header.tag {
        if let Some(vlan) = above.vlan(tag.protocol, tag.vid()) {
            frame.header.tag = None;
            backlog::receive(vlan, frame);
            return None;
        }
    }
    if let Some((port, number)) = &above.bridge {
        if let What::Bridge(bridge) = port.what() {
            bridge.input(*number, frame);
        }
        return None;
    }
    match above.macvlans.is_empty() {
        true => Some(frame),
        false => macvlan::take(above, frame),
    }
}

/// Sends `frame` by the interface of `port`, for one that stands on it.
pub(super) fn send_by(port: &Port, frame: Frame) {
    let Some(place) = port.place.get() else {
        return;
    };
    let config = place.net.config();
    let Some(link) = config.link(place.index) else {
        return;
    };
    if !link.is_up() || !port.carrier() {
        port.count(Count::SendDropped);
        return;
    }
    if frame.packet.gso.is_none() && frame.packet.len() > link.mtu {
        port.count(Count::SendError);
        return;
    }
    ethernet::transmit(&link.interface, frame, None);
}

/// Has who stands on `port` follow it: its link, its address or its MTU
/// changed, and it came up or went down if `turned` says so.
pub fn follow(port: &Port, turned: Option<bool>) {
    let Some(above) = port.above() else {
        return;
    };
    if let Some((bridge, _)) = &above.bridge {
        if let What::Bridge(bridge) = bridge.what() {
            bridge.refresh();
        }
    }
    let Some(link) = port.link() else {
        return;
    };
    for upper in above.vlans.iter().chain(&above.macvlans) {
        upper.set_carrier(link.is_up() && port.carrier());
        let Some(held) = upper.link() else {
            continue;
        };
        let (index, net) = (held.index(), held.interface.net.clone());
        let _ = net.change(|draft| {
            if held.mtu > link.mtu {
                draft.take_mtu(index, link.mtu)?;
            }
            let What::Vlan(vlan) = upper.what() else {
                return Ok(());
            };
            if vlan.follows_mac() {
                draft.take_mac(index, link.interface.mac)?;
            }
            match turned {
                Some(up) if !vlan.is_loose() => {
                    let others = held.flags & !flags::UP;
                    draft.set_flags(index, others | if up { flags::UP } else { 0 })
                }
                _ => Ok::<_, Errno>(()),
            }
        });
    }
}

/// Asks the interface of `port` for more frames, or for no more of them.
pub(super) fn ask_below(port: &Port, membership: Membership, more: bool) {
    if let Some(interface) = port.interface() {
        let _ = interface
            .net
            .change(|draft| draft.ask(interface.index, membership, more));
    }
}

/// How many interfaces are below `port` at the deepest, itself included.
pub(super) fn depth(port: &Port) -> usize {
    let below = port.below();
    1 + below.iter().map(|port| depth(port)).max().unwrap_or(0)
}

/// How many interfaces are above `port` at the highest.
pub(super) fn height(port: &Port) -> usize {
    let above = port.above();
    let above = above.iter().flat_map(|above| above.all());
    above.map(|port| 1 + height(port)).max().unwrap_or(0)
}

/// Whether `port` is `other` or stands on it.
pub(super) fn stands_on(port: &Port, other: &Port) -> bool {
    core::ptr::eq(port, other) || port.below().iter().any(|port| stands_on(port, other))
}

/// The bridge `port` is the interface of.
pub fn bridge_of(port: &Port) -> Option<&Bridge> {
    match port.what() {
        What::Bridge(bridge) => Some(bridge),
        _ => None,
    }
}
