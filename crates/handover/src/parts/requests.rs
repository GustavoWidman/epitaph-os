//! Linux AIO: the contexts of `io_setup` and what they wait for.

use alloc::vec::Vec;

use crate::{
    section,
    wire::{fields, Field},
};

fields! {
    /// A context of `io_setup`. It has no request that a disk works on.
    pub struct Requests {
        /// The address space that it belongs to.
        pub space: u32,
        /// Where its ring is, by which its programs name it, or nothing if they
        /// have another one there.
        pub address: Option<u64>,
        /// The object with the ring.
        pub ring: u32,
        /// The slot in the ring that the next event goes to.
        pub tail: u32,
        /// How many requests it was made for.
        pub wanted: u32,
        /// The user who made it, and whether that one was privileged.
        pub user: u32,
        pub is_privileged: bool,
        pub polls: Vec<PollRequest>,
    }

    /// An `IOCB_CMD_POLL` that waits.
    pub struct PollRequest {
        /// The address of its `iocb`, and what that has for its event.
        pub block: u64,
        pub data: u64,
        pub file: u32,
        pub events: u32,
        /// The eventfd that hears of its end, or 0.
        pub eventfd: u32,
        /// The thread that submitted it, or 0 if that has ended.
        pub thread: i32,
    }
}

impl Requests {
    /// The most requests that wait in one context whose section has room for
    /// them.
    pub const MOST: usize = (section::MOST_BYTES - Self::LEAST - u64::LEAST) / PollRequest::LEAST;
}
