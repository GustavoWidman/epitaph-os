//! The kernel thread of a ring made with `IORING_SETUP_SQPOLL`, which takes
//! what the program writes to the submission queue without being asked to.
//!
//! It looks again and again for a while after it last found something, and
//! then says in the ring's flags that it has to be woken, and sleeps. Rings
//! that a process made to go together share one.

use alloc::{
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    sync::atomic::{fence, AtomicBool, AtomicU32, Ordering},
    time::Duration,
};

use abi::{uring::*, Errno};
use order::store_first;
use vfs::PollEvents;

use super::{Result, Ring};
use crate::{
    percpu::CpuSet,
    poll,
    process::{
        current, work,
        workers::{Helper, Identity},
        Process,
    },
    sched::{self, Task},
    sync::IrqSpinLock,
    time,
};

/// How many entries of one ring are submitted before the next has its turn.
const TURN: u32 = 64;

pub(super) struct Poller {
    /// Who made it, whose process it belongs to.
    process: Weak<Process>,
    rings: IrqSpinLock<Vec<Weak<Ring>>>,
    /// How many milliseconds it looks for more before it sleeps.
    patience: AtomicU32,
    is_stopped: AtomicBool,
    /// Somebody wants it to look again since it last began to.
    is_called: AtomicBool,
    thread: IrqSpinLock<Option<Arc<Helper>>>,
}

/// The pollers of a process.
pub struct Pollers(IrqSpinLock<Vec<Weak<Poller>>>);

impl Pollers {
    pub(crate) const fn new() -> Pollers {
        Pollers(IrqSpinLock::new(Vec::new()))
    }
}

impl Poller {
    /// One for the rings that the calling thread makes, which runs on `cpus`.
    pub fn start(cpus: CpuSet) -> Result<Arc<Poller>> {
        let current = current();
        let process = current.process();
        let poller = Arc::new(Poller {
            process: Arc::downgrade(process),
            rings: IrqSpinLock::new(Vec::new()),
            patience: AtomicU32::new(0),
            is_stopped: AtomicBool::new(false),
            is_called: AtomicBool::new(false),
            thread: IrqSpinLock::new(None),
        });
        let body = {
            let poller = poller.clone();
            move || poller.serve()
        };
        let name = alloc::format!("iou-sqp-{}", process.pid());
        let thread = Helper::start(&name, cpus, Identity::own(), body).ok_or(Errno::ENOMEM)?;
        *poller.thread.lock() = Some(thread);
        let mut pollers = process.pollers.0.lock();
        pollers.retain(|one| one.strong_count() > 0);
        pollers.push(Arc::downgrade(&poller));
        Ok(poller)
    }

    /// Whether the calling thread's process made it.
    pub fn is_own(&self) -> bool {
        core::ptr::eq(self.process.as_ptr(), Arc::as_ptr(current().process()))
    }

    /// Serves `ring` too, and looks for `patience` milliseconds at least
    /// before it sleeps.
    pub fn add(&self, ring: &Arc<Ring>, patience: u32) {
        self.patience.fetch_max(patience, Ordering::Relaxed);
        self.rings.lock().push(Arc::downgrade(ring));
        self.wake();
    }

    /// Serves `ring` no more, and ends with the last.
    pub fn forget(&self, ring: &Arc<Ring>) {
        let is_last = {
            let mut rings = self.rings.lock();
            rings.retain(|one| !core::ptr::eq(one.as_ptr(), Arc::as_ptr(ring)));
            rings.is_empty()
        };
        if is_last {
            self.stop();
        }
    }

    fn stop(&self) {
        self.is_stopped.store(true, Ordering::Release);
        self.wake();
    }

    pub fn wake(&self) {
        self.is_called.store(true, Ordering::Release);
        let thread = self.thread.lock().clone();
        if let Some(thread) = thread {
            thread.task().set_woken();
            sched::wake(thread.task());
        }
    }

    /// Whether it takes no more entries.
    pub fn is_gone(&self) -> bool {
        self.is_stopped.load(Ordering::Acquire)
    }

    /// The thread itself, once it has started.
    pub fn task(&self) -> Option<Arc<Task>> {
        let thread = self.thread.lock();
        thread.as_ref().map(|thread| thread.task().clone())
    }

    fn rings(&self) -> Vec<Arc<Ring>> {
        let rings = self.rings.lock();
        rings.iter().filter_map(Weak::upgrade).collect()
    }

    fn serve(&self) {
        let mut last = time::now();
        while !self.is_gone() {
            // Nothing is in hand here. `stop` wakes the thread.
            sched::stop_if_starved(|| self.is_gone());
            // Before the look at what there is to do.
            store_first(&self.is_called, false);
            if self.work() {
                last = time::now();
            }
            let patience = Duration::from_millis(self.patience.load(Ordering::Relaxed).into());
            if time::now() >= last + patience {
                self.sleep();
                last = time::now();
            }
            // Only when its slice is over: who yields has the others run for
            // a whole slice each, and would get one look for each of theirs.
            sched::reschedule_if_needed();
        }
        // What it submitted ends with it.
        let me = sched::current();
        for ring in self.rings() {
            ring.fail_deferred(|owner| Arc::ptr_eq(owner, &me));
            ring.cancel_everything(|request| Arc::ptr_eq(request.owner(), &me));
            ring.head.notify(PollEvents::OUT);
        }
    }

    /// Does what there is to do, and reports whether there was any.
    fn work(&self) -> bool {
        let mut some = work::run();
        let rings = self.rings();
        // One that has the thread to itself may submit all there is, as a
        // turn may end amid a chain of links.
        let most = if rings.len() > 1 { TURN } else { u32::MAX };
        for ring in rings {
            ring.make_up();
            if !ring.is_enabled.load(Ordering::Acquire) || ring.to_submit() == 0 {
                continue;
            }
            let Ok(submitted) = ring.submit(most) else {
                continue;
            };
            some |= submitted > 0;
            if ring.is_watched.load(Ordering::Relaxed) {
                ring.head.notify(PollEvents::OUT);
            }
        }
        some
    }

    /// Sleeps until somebody wakes it or leaves it work.
    fn sleep(&self) {
        let rings = self.rings();
        rings
            .iter()
            .for_each(|ring| ring.raise(IORING_SQ_NEED_WAKEUP));
        // Orders the flag before the look at the queues, against the
        // program's the other way round.
        fence(Ordering::SeqCst);
        let finds = |ring: &Arc<Ring>| {
            ring.is_enabled.load(Ordering::Acquire)
                && ring.to_submit() > 0
                && ring.check_backlog().is_ok()
        };
        let woken = poll::block(None, None, || {
            let is_called = self.is_called.load(Ordering::Acquire);
            (is_called || self.is_gone() || work::is_left() || rings.iter().any(finds))
                .then_some(())
        });
        woken.expect("nothing interrupts it");
        rings
            .iter()
            .for_each(|ring| ring.lower(IORING_SQ_NEED_WAKEUP));
    }
}

/// Ends the pollers of `process` and waits until they are gone: they hold its
/// files and its memory.
pub fn stop_all(process: &Process) {
    let pollers = core::mem::take(&mut *process.pollers.0.lock());
    let pollers: Vec<Arc<Poller>> = pollers.iter().filter_map(Weak::upgrade).collect();
    pollers.iter().for_each(|poller| poller.stop());
    for poller in pollers {
        let thread = poller.thread.lock().take();
        if let Some(thread) = thread {
            thread.join();
        }
    }
}

/// The poller of the ring that `fd` is, for a ring that is to share it.
/// `None` if that is another process's.
pub(super) fn of(ring: &Ring) -> Result<Option<Arc<Poller>>> {
    let poller = ring.poller.as_ref().ok_or(Errno::EINVAL)?;
    match poller.is_own() && !poller.is_gone() {
        true => Ok(Some(poller.clone())),
        false => Ok(None),
    }
}
