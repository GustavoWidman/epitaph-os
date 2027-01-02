//! What stands above an interface: the bridge it is a port of, the VLANs of
//! its link and the stations that share it. They take the frames that are
//! theirs before the interface's own stack sees them, and follow when it
//! goes up or down.
//!
//! A frame reads one flag of the port it came to, and this CPU's copy of
//! [`Above`] only when the flag is set. [`super::links`] alone changes what
//! stands where, and keeps the pile low.

use alloc::{sync::Arc, vec::Vec};
use core::{sync::atomic::Ordering, time::Duration};

use abi::Errno;
use net::pile::Reach;

use super::{
    backlog, bridge::Bridge, config::Membership, ethernet, flags, macvlan, vlan::Vlan, Count,
    Frame, Port, What,
};
use crate::time::{self, Instant};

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

    /// Whether an interface has the port as the one below.
    pub(super) fn is_lower(&self) -> bool {
        !self.vlans.is_empty() || !self.macvlans.is_empty()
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

    /// Shows `visit` the ports this one stands on.
    fn each_below(&self, visit: &mut dyn FnMut(&Port)) {
        match self.what() {
            What::Vlan(vlan) => visit(&vlan.lower),
            What::Macvlan(macvlan) => visit(&macvlan.lower),
            What::Bridge(bridge) => {
                let layout = bridge.layout();
                layout.members.iter().for_each(|m| visit(&m.port));
            }
            _ => {}
        }
    }

    /// Shows `visit` the ports that stand on this one.
    fn each_above(&self, visit: &mut dyn FnMut(&Port)) {
        if let Some(above) = self.above() {
            above.all().for_each(|port| visit(port));
        }
    }
}

/// Hands `frame`, which came to the interface of `lower`, to who stands on it; gives
/// it back if it is for the interface itself.
pub fn take(lower: &Arc<Port>, above: &Arc<Above>, mut frame: Frame) -> Option<Frame> {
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
        false => macvlan::take(lower, above, frame),
    }
}

/// Sends `frame` by the interface of `port`, for one that stands on it.
pub(super) fn send_by(port: &Port, mut frame: Frame) {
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
    ethernet::transmit(&link.interface, &mut frame, None);
}

/// How long a caller is kept who changed an interface that others follow. The
/// namespace of the interface goes on with those that are left by then.
pub(super) const LONGEST: Duration = Duration::from_millis(2);

/// Has who stands on `port` follow it: its link, its address or its MTU
/// changed, and it came up or went down if `turned` says so.
pub fn follow(port: &Port, turned: bool) {
    follow_until(port, turned, time::now() + LONGEST);
}

/// [`follow`], with those left for later that do not follow before `end`.
pub(super) fn follow_until(port: &Port, turned: bool, end: Instant) {
    let Some(above) = port.above() else {
        return;
    };
    if let Some((bridge, _)) = &above.bridge {
        if let What::Bridge(bridge) = bridge.what() {
            bridge.refresh();
        }
    }
    let Some(interface) = port.interface().filter(|_| above.is_lower()) else {
        return;
    };
    let mut following = Following {
        lower: interface.port.clone(),
        above,
        next: 0,
        turned,
    };
    if !following.go_on(end) {
        interface.net.follow_later(following);
    }
}

/// Those that stand on `lower`, from the one at `next` on, which are still to
/// follow it.
pub struct Following {
    lower: Arc<Port>,
    above: Arc<Above>,
    next: usize,
    /// It came up or went down. Which of the two it is each finds for itself,
    /// as that may be another by then.
    turned: bool,
}

impl Following {
    /// Has some follow until it is `end`; whether all have.
    pub fn go_on(&mut self, end: Instant) -> bool {
        let above = self.above.clone();
        let mut left = above.vlans.iter().chain(&above.macvlans).skip(self.next);
        while time::now() < end {
            let Some(upper) = left.next() else {
                return true;
            };
            self.follow(upper);
            self.next += 1;
        }
        left.next().is_none()
    }

    fn follow(&self, upper: &Port) {
        let Some(link) = self.lower.link() else {
            return;
        };
        upper.set_carrier(link.is_up() && self.lower.carrier());
        let Some(held) = upper.link() else {
            return;
        };
        let (index, net) = (held.index(), held.interface.net.clone());
        let has_other_mac = match upper.what() {
            What::Vlan(vlan) => vlan.follows_mac() && held.interface.mac != link.interface.mac,
            _ => false,
        };
        // A change goes through all that the namespace has, and there may be
        // many on one.
        if !self.turned && held.mtu <= link.mtu && !has_other_mac {
            return;
        }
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
            if !self.turned || vlan.is_loose() {
                return Ok::<_, Errno>(());
            }
            let others = held.flags & !flags::UP;
            let up = if self.lower.is_up() { flags::UP } else { 0 };
            draft.set_flags(index, others | up)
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

/// What `port` stands on, however far down, and itself. What stands where
/// must not change meanwhile.
pub(super) fn under(port: &Port) -> Reach<Port> {
    Reach::of(port, &Port::each_below)
}

/// What stands on `port`, however far up, and itself. What stands where must
/// not change meanwhile.
pub(super) fn over(port: &Port) -> Reach<Port> {
    Reach::of(port, &Port::each_above)
}

/// The bridge `port` is the interface of.
pub fn bridge_of(port: &Port) -> Option<&Bridge> {
    match port.what() {
        What::Bridge(bridge) => Some(bridge),
        _ => None,
    }
}
