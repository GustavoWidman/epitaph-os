//! Which interrupt a machine gets by the numbers that its owner gives them. The
//! owner has the controller that devices are wired to, and says what that sends
//! to the CPUs.

use alloc::vec::Vec;

use crate::{apic::Message, Refused};

/// The most that an owner has.
pub const MOST: usize = 4096;

/// What the machine gets by a number: a device that stores `data` at
/// `address`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    pub number: u32,
    pub address: u64,
    pub data: u32,
}

impl Route {
    fn message(&self) -> Option<Message> {
        Message::of_device(self.address, self.data)
    }
}

/// All of them, in order of their numbers.
#[derive(Debug, Default)]
pub struct Routes {
    all: Vec<Route>,
}

impl Routes {
    /// No two of `all` may have the same number.
    pub fn new(mut all: Vec<Route>) -> Result<Routes, Refused> {
        all.sort_unstable_by_key(|route| route.number);
        match all.is_sorted_by(|before, after| before.number < after.number) {
            true => Ok(Routes { all }),
            false => Err(Refused),
        }
    }

    /// What `number` sends.
    pub fn at(&self, number: u32) -> Option<Message> {
        let at = self.all.binary_search_by_key(&number, |route| route.number);
        self.all[at.ok()?].message()
    }

    /// Whether the owner has to hear that a CPU is through with `vector`, as
    /// the line of one of its first `pins` pins may still be up.
    pub fn wants_end(&self, pins: u32, vector: u8) -> bool {
        let pins = self.all.iter().take_while(|route| route.number < pins);
        let mut messages = pins.filter_map(Route::message);
        messages.any(|sent| sent.is_level && sent.vector == vector)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apic::{To, BASE};
    use std::vec;

    #[test]
    fn numbers_lead_to_messages() {
        let route = |number, to: u64, data| Route {
            number,
            address: BASE | to << 12,
            data,
        };
        let nowhere = Route {
            address: 0,
            ..route(31, 0, 0x60)
        };
        let all = vec![route(30, 1, 0x51), route(4, 2, 0xc041), nowhere];
        let routes = Routes::new(all.clone()).unwrap();
        let sent = |number| routes.at(number).map(|sent| (sent.vector, sent.to));
        assert_eq!(sent(4), Some((0x41, To::Physical(2))));
        assert_eq!(sent(30), Some((0x51, To::Physical(1))));
        assert_eq!((sent(6), sent(31)), (None, None));

        assert!(routes.wants_end(24, 0x41));
        // No line that stays up, and none of its pins.
        assert!(!routes.wants_end(31, 0x51));
        assert!(!routes.wants_end(4, 0x41));

        let twice = [&all[..], &[route(4, 3, 0x42)]].concat();
        assert!(Routes::new(twice).is_err());
    }
}
