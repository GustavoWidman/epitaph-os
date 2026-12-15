//! `veth`: two interfaces joined by a wire. What one sends the other
//! receives, wherever each of them is.
//!
//! A sender hands its frame to the other end itself, as `lo` does. What
//! that end answers would come back within the same call, and so on, so a
//! CPU queues the frames in [`BACKLOG`] and the first to send empties it.

use alloc::{
    collections::VecDeque,
    sync::{Arc, Weak},
};

use net::wire::ethernet::Mac;
use spin::Once;

use super::{above, ethernet, Count, Device, Frame, Kind, Offloads, Port, What};
use crate::{
    percpu::{self, MAX_CPUS},
    random,
    sync::IrqSpinLock,
};

/// The largest MTU an end takes, as on Linux.
const MAX_MTU: usize = 65535;

/// The most frames a CPU has on the way, Linux's `netdev_max_backlog`.
const ON_THE_WAY: usize = 1000;

#[derive(Default)]
struct Backlog {
    frames: VecDeque<(Arc<Port>, Frame)>,
    /// Someone is delivering them.
    emptied: bool,
}

static BACKLOG: [IrqSpinLock<Backlog>; MAX_CPUS] = [const {
    IrqSpinLock::new(Backlog {
        frames: VecDeque::new(),
        emptied: false,
    })
}; MAX_CPUS];

/// One end.
struct Veth {
    peer: Once<Weak<Port>>,
}

impl Device for Veth {
    fn transmit(&self, frame: Frame) {
        if let Some(peer) = self.peer() {
            deliver(peer, frame);
        }
    }

    /// The other end takes a super-segment whole.
    fn offloads(&self) -> Offloads {
        Offloads::ALL
    }

    fn set_receive_mode(&self, _promiscuous: bool, _all_multicast: bool) {}

    fn peer(&self) -> Option<Arc<Port>> {
        self.peer.get()?.upgrade()
    }

    fn what(&self) -> What<'_> {
        What::Veth
    }
}

/// Has `to` receive `frame`, once this CPU is done with the frame it is
/// delivering: for a sender that hands frames to an interface that may answer
/// at once.
pub fn deliver(to: Arc<Port>, frame: Frame) {
    let backlog = &BACKLOG[percpu::this().id];
    {
        let mut backlog = backlog.lock();
        if backlog.frames.len() == ON_THE_WAY {
            to.count(Count::ReceiveDropped);
            return;
        }
        backlog.frames.push_back((to, frame));
        if core::mem::replace(&mut backlog.emptied, true) {
            return;
        }
    }
    loop {
        let next = {
            let mut backlog = backlog.lock();
            let next = backlog.frames.pop_front();
            backlog.emptied = next.is_some();
            next
        };
        match next {
            Some((to, frame)) => ethernet::receive_frame(&to, frame),
            None => return,
        }
    }
}

/// Two ends of one wire, in no namespace yet.
pub fn pair() -> (Arc<Port>, Arc<Port>) {
    let end = || {
        let veth = Arc::new(Veth { peer: Once::new() });
        let port = Port::new(Kind::Ethernet, MAX_MTU, Some(veth.clone()));
        (veth, Arc::new(port))
    };
    let ((one, one_port), (other, other_port)) = (end(), end());
    one.peer.call_once(|| Arc::downgrade(&other_port));
    other.peer.call_once(|| Arc::downgrade(&one_port));
    (one_port, other_port)
}

/// An address for an end: a local one of one station.
pub fn random_mac() -> Mac {
    let mut bytes = [0; 6];
    random::fill(&mut bytes);
    bytes[0] = bytes[0] & 0xfe | 2;
    Mac(bytes)
}

/// Gives both ends their carrier, after `one` came up or went down or away:
/// they have it while both are up.
pub fn changed(one: &Port) {
    static TELLING: IrqSpinLock<()> = IrqSpinLock::new(());
    let Some(other) = one.peer() else {
        return;
    };
    let told = {
        let _telling = TELLING.lock();
        let up = one.is_up() && other.is_up();
        [one, &*other].map(|end| (end, end.change_carrier(up)))
    };
    for (end, _) in told.iter().filter(|(_, new)| *new) {
        above::follow(end, None);
    }
}
