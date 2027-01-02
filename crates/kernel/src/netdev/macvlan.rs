//! `macvlan`: another station on the link of an interface, with a MAC
//! address, and mostly a network namespace, of its own. Frames to that
//! address go to it, those to a group to every one, and what it sends leaves
//! by the interface below.

use alloc::{boxed::Box, sync::Arc};
use core::{
    ptr,
    sync::atomic::{AtomicU32, Ordering},
};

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

/// A frame on its way to all stations on an interface, as they were when it
/// came. There can be very many, and what they answer goes to all others too.
pub struct Spread {
    above: Arc<Above>,
    frame: Frame,
    /// The place of the next one.
    next: usize,
    /// The station that sent it, by its address in memory, for which it goes to
    /// those that are bridged. One from outside goes to all but the one that
    /// has the address it came from.
    sender: Option<usize>,
}

impl Spread {
    /// Goes to the next few from `lower`, and says how many those were.
    pub fn go_on(mut self, lower: &Arc<Port>) -> usize {
        const AT_ONCE: usize = 16;
        let src = self.frame.header.src;
        let stations = self.above.macvlans.iter().skip(self.next).take(AT_ONCE);
        let count = stations.len();
        for port in stations {
            let gets = match self.sender {
                Some(sender) => bridges(port) && place(port) != Some(sender),
                None => !port.interface().is_some_and(|i| i.mac == src),
            };
            if gets {
                backlog::receive(port, self.frame.clone());
            }
        }
        self.next += count;
        if self.next < self.above.macvlans.len() {
            backlog::spread(lower, Box::new(self));
        }
        count.max(1)
    }
}

/// Where the station that `port` is has its memory, which tells it from others.
fn place(port: &Port) -> Option<usize> {
    match port.what() {
        What::Macvlan(station) => Some(ptr::from_ref(station).addr()),
        _ => None,
    }
}

impl Device for Macvlan {
    fn transmit(&self, mut frame: Frame) {
        let dst = frame.header.dst;
        let above = self.lower.above();
        let above = above.filter(|_| self.mode() == mode::BRIDGE);
        if let Some(above) = above {
            let own = ptr::from_ref(self).addr();
            if dst.is_multicast() {
                let mut frame = frame.clone();
                frame.scrub();
                let spread = Spread {
                    above,
                    frame,
                    next: 0,
                    sender: Some(own),
                };
                spread.go_on(&self.lower);
            } else {
                let mut others = above.macvlans.iter();
                let is_for = |port: &&Arc<Port>| {
                    let has_address = port.interface().is_some_and(|i| i.mac == dst);
                    has_address && bridges(port) && place(port) != Some(own)
                };
                if let Some(port) = others.find(is_for) {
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
pub fn take(lower: &Arc<Port>, above: &Arc<Above>, frame: Frame) -> Option<Frame> {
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
    let spread = Spread {
        above: above.clone(),
        frame: frame.clone(),
        next: 0,
        sender: None,
    };
    spread.go_on(lower);
    Some(frame)
}

/// A new one on `lower`, in no namespace yet.
pub fn port(lower: &Arc<Port>, mode: u32) -> Arc<Port> {
    let macvlan = Macvlan {
        lower: lower.clone(),
        mode: AtomicU32::new(mode),
    };
    Port::new(Kind::Ethernet, lower.max_mtu, Some(Arc::new(macvlan)))
}
