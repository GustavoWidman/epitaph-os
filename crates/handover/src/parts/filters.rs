//! Which packets a program lets into the queue of a socket.

use alloc::vec::Vec;

use super::Holder;
use crate::wire::fields;

fields! {
    /// The filter of a socket, `SO_ATTACH_FILTER`, if it has one or lets nobody
    /// attach one.
    pub struct SocketFilter {
        pub socket: Holder,
        /// `SO_LOCK_FILTER`.
        pub is_locked: bool,
        /// Without any it lets all packets through.
        pub program: Vec<FilterInstruction>,
    }

    /// A program of `BPF_PROG_LOAD` in that place, `SO_ATTACH_BPF`. Its socket
    /// has no [`SocketFilter`].
    pub struct SocketProgram {
        pub socket: Holder,
        /// `SO_LOCK_FILTER`.
        pub is_locked: bool,
        /// The number of the program.
        pub program: u32,
    }

    /// As `struct sock_filter` has it.
    pub struct FilterInstruction {
        pub code: u16,
        pub jump_true: u8,
        pub jump_false: u8,
        pub operand: u32,
    }
}

impl SocketFilter {
    /// The most instructions that a program has, `BPF_MAXINSNS`.
    pub const MOST: usize = 4096;
}
