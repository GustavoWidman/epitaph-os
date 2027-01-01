//! What the calls of Epitaph's own make: queues that serve connections and
//! sockets of datagrams, and the memory that they lend programs.

use alloc::vec::Vec;

use crate::{
    section,
    wire::{choices, fields, Field},
};

fields! {
    /// Memory that a queue lends its program in blocks, of which the length of
    /// the object says how many there may be. The pages of those that something
    /// is lent of are there, and no others.
    pub struct Pool {
        /// The revision of the calls that programs use it by.
        pub revision: u16,
        /// The bytes of a block.
        pub block: u32,
    }

    /// A queue that serves connections in turns. What waits for its program is
    /// in [`QueueEvents`], and what it serves in [`Handles`].
    pub struct NativeQueue {
        pub number: u32,
        /// The object with its memory.
        pub pool: u32,
        /// Where the program that made it sees that, which its calls name bytes
        /// by.
        pub base: u64,
        /// There is a `WAKE` that nobody took.
        pub is_woken: bool,
        /// The blocks that something is lent of, in rising order.
        pub lent: Vec<LentBlock>,
    }

    pub struct LentBlock {
        pub block: u32,
        /// How many times the program has to give something back. Those of
        /// events that wait for it are among them.
        pub count: u32,
    }

    /// What the handles of a queue name, one after the other. There may be
    /// several sections for one queue, as each has [so many](Handles::MOST) at
    /// the most.
    pub struct Handles {
        pub queue: u32,
        /// The place of the first one.
        pub first: u32,
        pub handles: Vec<Handle>,
    }

    pub struct Handle {
        /// How often something had the place, which is a part of the handle. So
        /// an old one names nothing that came after it.
        pub uses: u32,
        pub serves: Option<Serves>,
    }

    /// A connection that a queue serves.
    pub struct ServedConnection {
        pub socket: u32,
        /// The open file that it has as well, or 0.
        pub file: u32,
        /// How many of its bytes the program has not given credit for.
        pub held: u32,
        /// The program was told to wait before it sends more.
        pub is_behind: bool,
        /// The program knows that no more arrives.
        pub has_ended: bool,
        /// The program knows what it failed with.
        pub has_failed: bool,
        /// What sending met, which the program hears of once it has all that
        /// arrived before.
        pub error: u32,
    }

    /// A UDP socket that a queue serves.
    pub struct ServedDatagrams {
        /// The open file that leads to it.
        pub file: u32,
        /// How many of its bytes the program has not given credit for, with the
        /// labels.
        pub held: u32,
        /// The program was told to wait before it sends more.
        pub is_behind: bool,
        /// How many datagrams the socket had dropped before the last one that
        /// the program knows of, if it knows of any.
        pub drops: Option<u32>,
        /// How many others were dropped that the program has yet to hear of.
        pub lost: u32,
    }

    /// A file that a queue tells of when it is ready.
    pub struct WatchedFile {
        /// 0 for one that is closed.
        pub file: u32,
        /// For a signalfd: the process whose signals it is told of, which is
        /// the one that added it, or 0 if that is gone. 0 for every other file.
        pub signals_of: i32,
    }

    /// Events that wait for the program, in their order. There may be several
    /// sections for one queue.
    pub struct QueueEvents {
        pub queue: u32,
        pub events: Vec<QueueEvent>,
    }

    /// An event as the program will see it.
    pub struct QueueEvent {
        pub kind: u32,
        pub handle: u32,
        pub at: u64,
        pub len: u32,
        pub value: u32,
    }
}

choices! {
    pub enum Serves {
        1 => Connection(ServedConnection),
        /// The open file of a socket that listens.
        2 => Listener(u32),
        3 => Watched(WatchedFile),
        4 => Datagrams(ServedDatagrams),
    }
}

impl Handles {
    /// The most handles that one section has room for.
    pub const MOST: usize = {
        // One of datagrams has no more, with what `drops` may have.
        assert!(ServedDatagrams::LEAST + u32::LEAST <= ServedConnection::LEAST);
        let largest = Handle::LEAST + Serves::LEAST + ServedConnection::LEAST;
        (section::MOST_BYTES - 3 * u32::LEAST) / largest
    };

    pub(super) fn needs_version(&self) -> u16 {
        // Kernels that read no more than version 1 serve no datagrams.
        let is_new = |handle: &Handle| matches!(handle.serves, Some(Serves::Datagrams(_)));
        match self.handles.iter().any(is_new) {
            true => 2,
            false => 1,
        }
    }
}

impl QueueEvents {
    /// The most events that one section has room for.
    pub const MOST: usize = (section::MOST_BYTES - 2 * u32::LEAST) / QueueEvent::LEAST;

    pub(super) fn needs_version(&self) -> u16 {
        // Kernels that read no more than version 1 refuse other kinds.
        let is_new = |event: &QueueEvent| event.kind > QueueEvent::LAST_OF_FIRST;
        match self.events.iter().any(is_new) {
            true => 2,
            false => 1,
        }
    }
}

impl QueueEvent {
    /// Bytes of a connection, which are lent.
    pub const DATA: u32 = 1;
    /// A connection that a listener took in, with its names, which are lent.
    pub const ACCEPTED: u32 = 6;
    /// Datagrams of a socket, which are lent with a label in front that `len`
    /// does not count.
    pub const RUN: u32 = 10;
    /// Kinds are numbered from 1 up to this.
    pub const LAST: u32 = 12;
    /// The last that version 1 has.
    const LAST_OF_FIRST: u32 = 9;
    /// How long the label of a run is.
    pub const LABEL: u32 = 64;

    /// How many bytes are lent from `at` on, if any are.
    pub fn lends(&self) -> Option<u64> {
        match self.kind {
            Self::DATA | Self::ACCEPTED => Some(self.len.into()),
            Self::RUN => Some(u64::from(self.len) + u64::from(Self::LABEL)),
            _ => None,
        }
    }
}
