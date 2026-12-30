//! `io_uring`: rings of requests and of their results.

use alloc::vec::Vec;

use crate::{
    section,
    wire::{fields, Field},
};

fields! {
    /// A ring of `io_uring`, all of whose requests are over. Its program knows
    /// where each part of its memory lies and which features and operations
    /// there are, so a kernel that has them otherwise needs another version of
    /// this. A result that nobody took is in the memory.
    pub struct IoRing {
        pub number: u32,
        /// The flags of its setup.
        pub flags: u32,
        /// How many requests and how many results it holds.
        pub entries: u32,
        pub results: u32,
        /// Where its indexes and its results are, and where its requests.
        pub shared: RingMemory,
        pub requests: RingMemory,
        /// The index of the next request to take, and of the next result. Those
        /// in the memory are the program's to write.
        pub next_request: u32,
        pub next_result: u32,
        /// Whether it takes requests. If not, nobody may submit yet.
        pub is_enabled: bool,
        /// The only thread that may submit if its flags say that there is one,
        /// or 0 if that has ended.
        pub issuer: i32,
        /// There was a request whose success nobody hears of, after which none
        /// can wait for all before it.
        pub had_silent: bool,
        /// The user who made it, and whether that one was privileged.
        pub user: u32,
        pub is_privileged: bool,
        /// Results that found no place in the memory, in their order.
        pub kept: Vec<KeptResult>,
    }

    /// Pages in a row of an object, all of which are there.
    pub struct RingMemory {
        pub object: u32,
        pub first_page: u64,
        pub pages: u32,
    }

    pub struct KeptResult {
        pub user_data: u64,
        pub result: i32,
        pub flags: u32,
    }
}

impl IoRing {
    /// The most results that found no place whose section has room for them.
    pub const MOST: usize = (section::MOST_BYTES - Self::LEAST) / KeptResult::LEAST;
}
