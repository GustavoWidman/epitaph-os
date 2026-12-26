//! The log of the kernel, and where those that read it are.

use alloc::vec::Vec;

use crate::wire::{fields, Bytes};

fields! {
    /// The last messages of the kernel and of programs.
    pub struct Log {
        /// The number that the next message gets. Each has one more than that
        /// before it, and the first that the machine ever had has 0.
        pub next: u64,
        /// The oldest first, up to the one before `next`.
        pub messages: Vec<LogMessage>,
        /// `syslog` hides those before this one, which may be gone.
        pub shown_from: u64,
        /// The next one for the reader of `/proc/kmsg` and `syslog`, of which
        /// there is one for the whole machine. It may be gone.
        pub read_from: u64,
        /// How many bytes of its lines that reader has.
        pub had: u32,
    }

    pub struct LogMessage {
        /// When it came, on the monotonic clock.
        pub nanos: u64,
        /// The level, and who it is from, as `syslog(3)` numbers them.
        pub priority: u16,
        pub text: Bytes,
    }

    /// An opening of `/dev/kmsg`.
    pub struct LogReader {
        pub file: u32,
        /// The next message that it reads. If that is gone, it hears of it.
        pub next: u64,
        /// When the period began in which it may write so many messages.
        pub since: Option<u64>,
        /// How many it wrote in there, and how many nobody got.
        pub spoke: u32,
        pub missed: u32,
    }
}

impl LogMessage {
    /// The longest text.
    pub const TEXT: usize = 1024;
}
