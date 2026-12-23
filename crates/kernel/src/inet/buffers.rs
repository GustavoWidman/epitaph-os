//! How much sockets of every family may keep, as `/proc/sys/net/core` has it
//! for the whole machine.

use core::sync::atomic::{AtomicU32, Ordering};

/// The limits of one of a socket's two buffers, including its bookkeeping.
pub struct BufferLimit {
    /// What a program may ask for.
    pub maximum: AtomicU32,
    /// What a new socket has. TCP goes by limits of its own.
    pub default: AtomicU32,
    pub minimum: u32,
}

impl BufferLimit {
    const fn new(minimum: u32) -> BufferLimit {
        BufferLimit {
            maximum: AtomicU32::new(4 << 20),
            default: AtomicU32::new(212_992),
            minimum,
        }
    }

    /// The buffer of a socket that is made at this moment.
    pub fn of_new(&self) -> u32 {
        self.default.load(Ordering::Relaxed)
    }
}

/// `wmem_max`, `wmem_default` and `SOCK_MIN_SNDBUF`.
pub static SEND_BUFFER: BufferLimit = BufferLimit::new(4608);
/// `rmem_max`, `rmem_default` and `SOCK_MIN_RCVBUF`.
pub static RECEIVE_BUFFER: BufferLimit = BufferLimit::new(2304);
