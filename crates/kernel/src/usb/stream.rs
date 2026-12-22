//! An endpoint belongs to its stream until close. Only the owner advances
//! the producer or returns buffers. The interrupt publishes each answer
//! and wakes the owner once for any number of endpoints and completions.
use super::{Endpoint, Error, Peripheral, Pipe, Result, Setup, Transfer};
use crate::{
    sched::{self, WaitQueue},
    sync::MutexGuard,
    time::Instant,
};
use ::usb::xhci::{self, completion, Trb};
use alloc::{collections::VecDeque, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, Ordering};

pub(super) struct Signal {
    ready: AtomicBool,
    wait: WaitQueue,
}
impl Signal {
    pub fn new() -> Self {
        Self {
            ready: AtomicBool::new(false),
            wait: WaitQueue::new(),
        }
    }
    pub fn notify(&self) {
        if !self.ready.swap(true, Ordering::AcqRel) {
            self.wait.wake_one();
        }
    }
    /// Waits for the next answer, or for `deadline`. A busy device has one
    /// ready at every call, for which nothing sleeps. The kernel takes no CPU
    /// from its own threads, so the owner lets others have it here.
    pub fn wait(&self, deadline: Option<Instant>) {
        sched::reschedule_if_needed();
        self.wait.wait_until_deadline(deadline, || {
            self.ready.swap(false, Ordering::AcqRel).then_some(())
        });
    }
}

struct Request<T> {
    transfer: Arc<Transfer>,
    td: Vec<Trb>,
    len: usize,
    owner: T,
}

pub(super) struct Stream<'a, T> {
    dev: &'a Peripheral,
    ep: Endpoint,
    pipe: MutexGuard<'a, Pipe>,
    signal: Arc<Signal>,
    requests: VecDeque<Request<T>>,
    used: usize,
    pending: bool,
    cancelled: usize,
}

impl<'a, T> Stream<'a, T> {
    pub fn new(dev: &'a Peripheral, ep: Endpoint, signal: &Arc<Signal>) -> Result<Self> {
        Ok(Self {
            dev,
            ep,
            pipe: dev.pipe(ep.dci())?.lock(),
            signal: signal.clone(),
            requests: VecDeque::new(),
            used: 0,
            pending: false,
            cancelled: 0,
        })
    }
    pub fn len(&self) -> usize {
        self.requests.len()
    }
    pub fn room(&self) -> usize {
        self.pipe.ring.memory.len() / 16 - 2 - self.used
    }

    /// The owner keeps all the physical runs live until take or close.
    pub fn push(
        &mut self,
        owner: T,
        runs: impl Iterator<Item = (u64, u32)>,
        len: usize,
    ) -> Result<()> {
        let td = if len == 0 && !self.ep.input() {
            alloc::vec![Trb::new(xhci::trb::NORMAL, 0, 0, xhci::IOC)]
        } else {
            xhci::normal(
                runs,
                len.try_into().map_err(|_| "USB length overflow")?,
                self.ep.packet,
            )
            .ok_or("invalid USB stream transfer")?
        };
        if td.len() > self.room() {
            return Err("USB stream full".into());
        }
        let dev = self.dev;
        let _active = dev.lifecycle.lock();
        if dev.gone.load(Ordering::Acquire) {
            return Err(Error::Removed);
        }
        let transfer = dev.host.submit(
            &mut self.pipe.ring,
            dev.slot,
            self.ep.dci(),
            &td,
            super::host::Notify::Stream(self.signal.clone()),
        )?;
        self.used += td.len();
        self.requests.push_back(Request {
            transfer,
            td,
            len,
            owner,
        });
        self.pending = true;
        Ok(())
    }
    pub fn kick(&mut self) {
        if core::mem::take(&mut self.pending) {
            let _active = self.dev.lifecycle.lock();
            if !self.dev.gone.load(Ordering::Acquire) {
                self.dev.host.ring(self.dev.slot, self.ep.dci());
            }
        }
    }
    pub fn take(&mut self) -> Option<(T, Result<usize>)> {
        let result = if self.cancelled != 0 {
            self.cancelled -= 1;
            Err(Error::Invalid("cancelled USB transfer"))
        } else {
            let first = self.requests.front()?;
            let event = first.transfer.answer()?;
            if matches!(event.code(), completion::SUCCESS | completion::SHORT_PACKET) {
                first
                    .len
                    .checked_sub(first.transfer.remaining(event, &first.td))
                    .ok_or(Error::Invalid("invalid USB residue"))
            } else {
                self.stop(false);
                self.cancelled = self.len() - 1;
                if event.code() == completion::STALL {
                    let _ = self
                        .dev
                        .control(Setup::clear_halt(self.ep.address), &mut []);
                    Err(Error::Stall)
                } else {
                    Err(Error::Invalid("USB stream failed"))
                }
            }
        };
        let request = self.requests.pop_front()?;
        self.used -= request.td.len();
        Some((request.owner, result))
    }
    fn stop(&mut self, running: bool) {
        let dev = self.dev;
        let _active = dev.lifecycle.lock();
        // A disconnect holds lifecycle until Disable Slot has completed.
        if !dev.gone.load(Ordering::Acquire)
            && !dev.host.dead()
            && dev
                .host
                .recover(
                    dev.slot,
                    self.ep.dci(),
                    running,
                    self.pipe.ring.dequeue(),
                    &dev.output,
                )
                .is_err()
        {
            // Do not release any buffer while the endpoint can still run.
            dev.host.stop();
        }
        self.pending = false;
    }
}
impl<T> Drop for Stream<'_, T> {
    fn drop(&mut self) {
        if self.len() > self.cancelled {
            self.stop(true)
        }
    }
}

/// The owner of a stream that has an answer ready at every look lets the
/// other threads of its CPU run.
#[cfg(feature = "ktest")]
pub(super) fn busy() -> crate::test::TestResult {
    let hog = crate::test::sched::Hog::new();
    let owner = hog.clone();
    let answers = move || {
        let signal = Signal::new();
        while owner.work() {
            signal.notify();
            signal.wait(None);
        }
    };
    sched::spawn("busy-stream", answers).map_err(|_| "cannot spawn a thread")?;
    hog.wait()
}
