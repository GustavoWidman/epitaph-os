//! `dummy`: an interface that drops what it is sent. It holds addresses, and
//! routes that lead nowhere.

use alloc::sync::Arc;

use super::{Device, Frame, Kind, Offloads, Port, What};

/// Linux's, which takes any.
const MAX_MTU: usize = 65535;

struct Dummy;

impl Device for Dummy {
    fn transmit(&self, _frame: Frame) {}

    fn offloads(&self) -> Offloads {
        Offloads::ALL
    }

    fn set_receive_mode(&self, _promiscuous: bool, _all_multicast: bool) {}

    fn what(&self) -> What<'_> {
        What::Dummy
    }
}

/// A new one, in no namespace yet.
pub fn port() -> Arc<Port> {
    let port = Port::new(Kind::Ethernet, MAX_MTU, Some(Arc::new(Dummy)));
    port.set_carrier(true);
    Arc::new(port)
}
