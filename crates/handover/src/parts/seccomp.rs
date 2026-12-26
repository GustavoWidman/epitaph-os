//! What `seccomp` lets threads do.

use alloc::vec::Vec;

use crate::wire::{choices, fields, Bytes};

/// The bytes of an instruction of [`CallFilter::program`].
pub const INSTRUCTION_BYTES: usize = 8;
/// The most instructions of a filter.
pub const LONGEST_FILTER: usize = 4096;
/// The most instructions of all filters in [`CallLimit::Filters`], where each of
/// them but the last counts [`FILTER_COST`] more.
pub const MOST_INSTRUCTIONS: usize = 32768;
pub const FILTER_COST: usize = 4;

fields! {
    /// A filter that nobody answers for. Threads that inherited it have it
    /// together.
    pub struct CallFilter {
        pub number: u32,
        /// The architecture whose numbers of calls it knows.
        pub knows: CallsOf,
        /// `SECCOMP_FILTER_FLAG_LOG`.
        pub logs: bool,
        /// Instructions of classic BPF, as `struct sock_filter` has them.
        pub program: Bytes,
    }

    /// What holds the threads back that have this number.
    pub struct CallLimits {
        pub number: u32,
        pub limit: CallLimit,
    }
}

choices! {
    pub enum CallsOf {
        1 => X86_64,
        2 => Aarch64,
    }

    pub enum CallLimit {
        /// It may read, write, end, and come back from a signal.
        1 => Strict,
        /// By their numbers, the oldest first.
        2 => Filters(Vec<u32>),
    }
}
