//! The send buffer of a datagram socket: what its packets take while they
//! wait on their way out, and how a sender waits for room.
//!
//! Only what can wait is charged. A packet for this machine is where it goes
//! when the send returns, unless `lo` has a queueing discipline.

use alloc::sync::{Arc, Weak};
use core::time::Duration;

use abi::Errno;
use net::charge::{self, Charge, SendMemory};
use spin::Once;

use super::socket::WRITABLE;
use crate::{
    poll::Head,
    process::signal::Restart,
    sched::timer::{self, Expiry, Slot, TimerKey},
    time,
};

pub struct SendBuffer {
    waiters: Arc<Waiters>,
    /// There from the first packet on that is charged.
    memory: Once<Arc<SendMemory>>,
}

/// Those who watch the socket.
struct Waiters {
    head: Arc<Head>,
    slot: Slot,
}

impl charge::Sender for Waiters {
    /// Packets are dropped under locks that a watcher may take, so a timer
    /// that is due at once tells them.
    fn has_room(self: Arc<Self>) {
        timer::arm_in(time::now(), &self, |waiters| &waiters.slot);
    }
}

impl Expiry for Waiters {
    fn expire(self: Arc<Self>, _key: TimerKey) {
        self.head.notify(WRITABLE);
    }
}

impl SendBuffer {
    /// The buffer of the socket whose watchers `head` has.
    pub fn new(head: &Arc<Head>) -> SendBuffer {
        SendBuffer {
            waiters: Arc::new(Waiters {
                head: head.clone(),
                slot: Slot::new(),
            }),
            memory: Once::new(),
        }
    }

    /// What packets take.
    pub fn taken(&self) -> usize {
        self.memory.get().map_or(0, |memory| memory.taken())
    }

    /// Takes `bytes` of it for a packet.
    pub fn charge(&self, bytes: usize) -> Charge {
        let new = || {
            let waiters: Weak<Waiters> = Arc::downgrade(&self.waiters);
            SendMemory::new(waiters)
        };
        self.memory.call_once(new).charge(bytes)
    }

    /// Whether a buffer of `most` bytes has room for a packet, of any length.
    /// If not, the watchers hear once half of it is free.
    pub fn has_room(&self, most: usize) -> bool {
        self.taken() < most || self.is_half_free(most)
    }

    /// Whether half of a buffer of `most` bytes is free, which is when `poll`
    /// says that a socket is writable. If not, the watchers hear once it is.
    pub fn is_half_free(&self, most: usize) -> bool {
        let memory = self.memory.get();
        memory.is_none_or(|memory| memory.is_below(most / 2))
    }

    /// Calls `send` until it sent, which it did not if it returns `false`.
    /// Between the calls it waits for `ready`, for `timeout` at most.
    pub fn send(
        &self,
        nonblocking: bool,
        timeout: impl Fn() -> Option<Duration>,
        ready: impl Fn() -> bool,
        mut send: impl FnMut() -> Result<bool, Errno>,
    ) -> Result<(), Errno> {
        let mut deadline = None;
        while !send()? {
            if nonblocking {
                return Err(Errno::EAGAIN);
            }
            let until = || timeout().map(|timeout| time::now() + timeout);
            let deadline = *deadline.get_or_insert_with(until);
            let restart = Restart::unless_timed(deadline);
            let ready = || ready().then_some(());
            let waited = self.waiters.head.wait(WRITABLE, deadline, restart, ready)?;
            waited.ok_or(Errno::EAGAIN)?;
        }
        Ok(())
    }
}
