//! `veth`: two interfaces joined by a wire. What one sends the other
//! receives, wherever each of them is.
//!
//! What one sends goes to the other by the [`backlog`].

use alloc::sync::{Arc, Weak};

use net::wire::ethernet::Mac;
use spin::Once;

use super::{above, backlog, Device, Frame, Kind, Offloads, Port, What};
use crate::{random, sync::IrqSpinLock};

/// The largest MTU an end takes, as on Linux.
const MAX_MTU: usize = 65535;

/// One end.
struct Veth {
    peer: Once<Weak<Port>>,
}

impl Device for Veth {
    fn transmit(&self, mut frame: Frame) {
        frame.scrub();
        if let Some(peer) = self.peer() {
            backlog::receive(&peer, frame);
        }
    }

    /// What Linux says of the wire, whose speed is that of the machine.
    fn speed_duplex(&self) -> Option<(u32, bool)> {
        Some((10_000, true))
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
