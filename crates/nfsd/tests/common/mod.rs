// Each test is a crate of its own, and none uses all of this.
#![allow(dead_code, unused_imports)]

mod noise;

use std::cell::{Cell, RefCell};

use nfs::ops::Channel;
use nfsd::{
    address::Address,
    connections::{Admission, ConnectionId, Connections},
    limits::Limits,
};
pub use noise::Noise;

pub const SECOND: u64 = 1_000_000_000;

/// The limits of a machine with 1 GiB of memory.
pub fn limits() -> Limits {
    Limits::of(1 << 30)
}

pub fn address(last: u8) -> Address {
    Address::v4([192, 0, 2, last])
}

/// A number of a connection that no other one has.
pub fn connection() -> ConnectionId {
    thread_local! {
        static ALL: RefCell<Connections> = const { RefCell::new(Connections::new()) };
        static NEXT: Cell<u32> = const { Cell::new(0) };
    }
    let number = NEXT.replace(NEXT.get() + 1);
    let from = Address::v4(number.to_be_bytes());
    match ALL.with_borrow_mut(|all| all.admit(from, u64::from(number))) {
        Admission::Admitted(id, _) => id,
        Admission::Refused => panic!("no connection"),
    }
}

pub const CHANNEL: Channel = Channel {
    most_request: 1 << 20,
    most_reply: 1 << 20,
    most_kept: 2048,
    most_operations: 16,
    slots: 8,
};
