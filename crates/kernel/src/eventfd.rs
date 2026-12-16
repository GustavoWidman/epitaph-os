//! `eventfd`: a 64-bit counter as a file. A write adds to it; a read takes
//! all of it, or one in semaphore mode, and waits while it is zero.

use alloc::{sync::Arc, vec::Vec};

use abi::Errno;
use vfs::{FileOps, OpenFile, PollEvents, PollHead};

use crate::{poll::Head, process::signal::Restart, sync::IrqSpinLock};

/// The largest value a program may write. Kernel signals can go one higher.
const MAX: u64 = u64::MAX - 1;
const READABLE: PollEvents = PollEvents(PollEvents::IN.0 | PollEvents::RDNORM.0);
const WRITABLE: PollEvents = PollEvents(PollEvents::OUT.0 | PollEvents::WRNORM.0);

pub struct EventFd {
    count: IrqSpinLock<u64>,
    semaphore: bool,
    /// Readers wait for `IN`, writers for `OUT`.
    head: Arc<Head>,
}

impl EventFd {
    pub fn new(initial: u64, semaphore: bool) -> Arc<EventFd> {
        Arc::new(EventFd {
            count: IrqSpinLock::new(initial),
            semaphore,
            head: Arc::new(Head::new()),
        })
    }

    fn take(&self) -> Option<u64> {
        let mut count = self.count.lock();
        let taken = match *count {
            0 => return None,
            _ if self.semaphore => 1,
            all => all,
        };
        *count -= taken;
        Some(taken)
    }

    /// Adds 1 to the count, which stays at its highest once it is there. May
    /// be called from an interrupt handler. `by` is `poll::BY_RING` if a ring
    /// does.
    pub fn signal(&self, by: PollEvents) {
        {
            let mut count = self.count.lock();
            *count = count.saturating_add(1);
        }
        self.head.echo(READABLE | by);
    }

    fn add(&self, value: u64) -> bool {
        let mut count = self.count.lock();
        if u64::MAX - *count <= value {
            return false;
        }
        *count += value;
        true
    }
}

impl FileOps for EventFd {
    fn read(&self, file: &OpenFile, buf: &mut [u8]) -> vfs::Result<usize> {
        let out = buf.get_mut(..8).ok_or(Errno::EINVAL)?;
        let value = match self.take() {
            Some(value) => value,
            None if file.nonblocking() => return Err(Errno::EAGAIN),
            None => self
                .head
                .wait(READABLE, None, Restart::Sys, || self.take())?
                .expect("an untimed wait ends with a value"),
        };
        out.copy_from_slice(&value.to_ne_bytes());
        self.head.notify(WRITABLE);
        Ok(8)
    }

    fn write(&self, file: &OpenFile, buf: &[u8]) -> vfs::Result<usize> {
        let value = u64::from_ne_bytes(buf.try_into().map_err(|_| Errno::EINVAL)?);
        if value == u64::MAX {
            return Err(Errno::EINVAL);
        }
        if !self.add(value) {
            if file.nonblocking() {
                return Err(Errno::EAGAIN);
            }
            self.head.wait(WRITABLE, None, Restart::Sys, || {
                self.add(value).then_some(())
            })?;
        }
        if value > 0 {
            self.head.notify(READABLE);
        }
        Ok(8)
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        let count = *self.count.lock();
        let mut events = PollEvents(0);
        if count > 0 {
            events = events | READABLE;
        }
        if count == u64::MAX {
            events = events | PollEvents::ERR;
        }
        if count < MAX {
            events = events | WRITABLE;
        }
        events
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        Some(self.head.clone())
    }

    fn name(&self) -> Vec<u8> {
        b"anon_inode:[eventfd]".to_vec()
    }
}
