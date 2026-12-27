//! The memory that the queues of TCP sockets keep, in pages and for the whole
//! machine, as `net.ipv4.tcp_mem` and `/proc/net/sockstat` have it.
//!
//! Each socket has a [`Share`], which follows what its queues keep.

use net::budget::Budget;

use crate::{
    mm::{self, PAGE_SIZE},
    percpu::{self, MAX_CPUS},
};

static TCP: Budget<MAX_CPUS> = Budget::new();

/// Sets the marks that hold until `net.ipv4.tcp_mem` is written, once the CPUs
/// are up and before there is a socket.
pub fn init() {
    // `tcp_init_mem` of Linux: 4.7, 6.3 and 9.4 % of memory.
    let most = (mm::stats().total_bytes as usize / PAGE_SIZE / 16).max(128);
    let low = most / 4 * 3;
    set_tcp([low, most, 2 * low]);
}

pub fn tcp() -> &'static Budget<MAX_CPUS> {
    &TCP
}

/// Sets `net.ipv4.tcp_mem`.
pub fn set_tcp(marks: [usize; 3]) {
    tcp().set_marks(marks, percpu::all().count());
}

/// Whether the queues of TCP sockets may take no more. Interrupts are off.
#[inline]
pub fn tcp_is_full() -> bool {
    tcp().is_full(percpu::this().id)
}

/// The pages that one TCP socket has of the budget.
#[derive(Default)]
pub struct Share {
    pages: u32,
}

impl Share {
    /// Has as many pages as `bytes` take. Interrupts are off.
    #[inline]
    pub fn settle(&mut self, bytes: usize) {
        let pages = bytes.div_ceil(PAGE_SIZE) as u32;
        if pages != self.pages {
            let more = pages as isize - self.pages as isize;
            self.pages = pages;
            tcp().count(percpu::this().id, more);
        }
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        if self.pages > 0 {
            tcp().give_back(self.pages as usize);
        }
    }
}
