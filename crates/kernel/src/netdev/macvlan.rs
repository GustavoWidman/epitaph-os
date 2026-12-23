//! `macvlan`: another station on the link of an interface, with a MAC
//! address, and mostly a network namespace, of its own. Frames to that
//! address go to it, those to a group to every one, and what it sends leaves
//! by the interface below.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, Ordering};

use super::{above::Above, backlog, Device, Frame, Kind, Offloads, Port, What};

/// `MACVLAN_MODE_*`: what goes between the stations of one interface.
pub mod mode {
    /// Nothing.
    pub const PRIVATE: u32 = 1;
    /// What a switch on the link sends back.
    pub const VEPA: u32 = 2;
    /// Everything, at once.
    pub const BRIDGE: u32 = 4;
    /// One station has the interface for itself.
    pub const PASSTHRU: u32 = 8;
}

pub struct Macvlan {
    pub lower: Arc<Port>,
    mode: AtomicU32,
}

impl Macvlan {
    pub fn mode(&self) -> u32 {
        self.mode.load(Ordering::Relaxed)
    }

    pub fn set_mode(&self, mode: u32) {
        self.mode.store(mode, Ordering::Relaxed);
    }
}

impl Device for Macvlan {
    fn transmit(&self, mut frame: Frame) {
        let dst = frame.header.dst;
        if self.mode() == mode::BRIDGE {
            let above = self.lower.above();
            let others = above.iter().flat_map(|above| &above.macvlans);
            for port in others.filter(|port| bridges(port)) {
                let own = matches!(port.what(), What::Macvlan(other) if core::ptr::eq(other, self));
                if own {
                    continue;
                }
                if dst.is_multicast() {
                    let mut copy = frame.clone();
                    copy.scrub();
                    backlog::receive(port, copy);
                } else if port.interface().is_some_and(|i| i.mac == dst) {
                    frame.scrub();
                    return backlog::receive(port, frame);
                }
            }
        }
        backlog::send(&self.lower, frame);
    }

    fn speed_duplex(&self) -> Option<(u32, bool)> {
        self.lower.device()?.speed_duplex()
    }

    fn offloads(&self) -> Offloads {
        Offloads::ALL
    }

    fn set_receive_mode(&self, _promiscuous: bool, _all_multicast: bool) {}

    fn what(&self) -> What<'_> {
        What::Macvlan(self)
    }
}

fn bridges(port: &Port) -> bool {
    matches!(port.what(), What::Macvlan(macvlan) if macvlan.mode() == mode::BRIDGE)
}

/// Hands `frame`, which came to the interface below, to the stations it is for; gives it
/// back if the interface itself may want it too.
pub fn take(above: &Above, frame: Frame) -> Option<Frame> {
    let Frame { header, .. } = &frame;
    let passes = |port: &Arc<Port>| matches!(port.what(), What::Macvlan(macvlan) if macvlan.mode() == mode::PASSTHRU);
    if let Some(port) = above.macvlans.iter().find(|port| passes(port)) {
        backlog::receive(port, frame);
        return None;
    }
    let station = |port: &&Arc<Port>, mac| port.interface().is_some_and(|i| i.mac == mac);
    if !header.dst.is_multicast() {
        let Some(port) = above.macvlans.iter().find(|port| station(port, header.dst)) else {
            return Some(frame);
        };
        backlog::receive(port, frame);
        return None;
    }
    // A station that speaks to a group by a switch that reflects hears
    // itself no more than one on a wire does.
    for port in &above.macvlans {
        if !station(&port, header.src) {
            backlog::receive(port, frame.clone());
        }
    }
    Some(frame)
}

/// A new one on `lower`, in no namespace yet.
pub fn port(lower: &Arc<Port>, mode: u32) -> Arc<Port> {
    let macvlan = Macvlan {
        lower: lower.clone(),
        mode: AtomicU32::new(mode),
    };
    let port = Port::new(Kind::Ethernet, lower.max_mtu, Some(Arc::new(macvlan)));
    Arc::new(port)
}
