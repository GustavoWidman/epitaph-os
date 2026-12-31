//! Rings that a program shares with the kernel: those of `io_uring`, of requests
//! and of their results, and those of packet sockets.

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

    /// What a packet socket has for a ring. One that has nothing of it has no
    /// such section.
    pub struct PacketRing {
        /// The number of the socket.
        pub socket: u32,
        /// `PACKET_RESERVE` and `PACKET_TIMESTAMP`.
        pub reserve: u32,
        pub times: u32,
        /// How often its ring had no block for the kernel since a program asked
        /// last.
        pub freezes: u32,
        pub ring: Option<FrameRing>,
    }

    /// A ring of `PACKET_RX_RING`, in the layout that is the socket's version.
    /// What is in the memory is not here, and the program may write there.
    pub struct FrameRing {
        pub memory: RingMemory,
        /// `struct tpacket_req3`, as it was asked for.
        pub block_size: u32,
        pub blocks: u32,
        pub frame_size: u32,
        pub frames: u32,
        pub timeout: u32,
        pub private: u32,
        pub features: u32,
        /// The slot, or the block of version 3, that takes the next frame.
        pub next: u32,
        /// How many blocks went to the program.
        pub sequence: u64,
        /// Whether the program has had every block since the last frame came.
        pub is_frozen: bool,
        /// The block that has frames already. Its time starts again with the
        /// next kernel, and if that finds that the program has it, it went there
        /// after this was written.
        pub open: Option<OpenBlock>,
    }

    /// A block of version 3 that takes frames.
    pub struct OpenBlock {
        /// How many of its bytes are used, by how many frames, and where the last
        /// of those starts.
        pub used: u32,
        pub frames: u32,
        pub last: u32,
        /// When the first and the last came, on the wall clock.
        pub times: [u64; 2],
    }
}

impl IoRing {
    /// The most results that found no place whose section has room for them.
    pub const MOST: usize = (section::MOST_BYTES - Self::LEAST) / KeptResult::LEAST;
}
