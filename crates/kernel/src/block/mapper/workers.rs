//! Threads that share out the encryption of large requests.
//!
//! There are as many as CPUs, for all disks together, from the first `crypt`
//! target on. None of them waits for memory.

use alloc::{collections::VecDeque, sync::Arc};
use core::sync::atomic::{AtomicUsize, Ordering};

use abi::Errno;

use crate::{
    percpu,
    sched::{self, WaitQueue},
    sync::{IrqSpinLock, Mutex},
};

/// Work in pieces, which each thread that helps takes until none is left.
pub(super) trait Shared: Send + Sync {
    fn help(self: Arc<Self>);
}

static QUEUE: IrqSpinLock<VecDeque<Arc<dyn Shared>>> = IrqSpinLock::new(VecDeque::new());
static READY: WaitQueue = WaitQueue::new();
static THREADS: Mutex<usize> = Mutex::new(0);

/// Starts the threads that are not there yet.
pub(super) fn start() -> Result<(), Errno> {
    let mut threads = THREADS.lock();
    while *threads < cpus() {
        let work = || {
            let next = || READY.wait_until(|| QUEUE.lock().pop_front());
            sched::serve(|| Some(next()), |work| work.help());
        };
        sched::spawn("kcryptd", work).map_err(|_| Errno::ENOMEM)?;
        *threads += 1;
    }
    Ok(())
}

pub(super) fn cpus() -> usize {
    percpu::online().iter().count()
}

/// Has up to `helpers` threads help with `work`. May be called from an
/// interrupt handler.
pub(super) fn ask(work: &Arc<impl Shared + 'static>, helpers: usize) {
    for _ in 0..helpers {
        QUEUE.lock().push_back(work.clone());
        READY.wake_one();
    }
}

/// Which pieces of some work are taken and how many are done.
pub(super) struct Pieces {
    count: usize,
    next: AtomicUsize,
    left: AtomicUsize,
}

impl Pieces {
    pub(super) fn new(count: usize) -> Pieces {
        Pieces {
            count,
            next: AtomicUsize::new(0),
            left: AtomicUsize::new(count),
        }
    }

    pub(super) fn count(&self) -> usize {
        self.count
    }

    /// Does `piece` for each that nobody has taken yet. Reports whether that
    /// was the end of the last one, which it is for one caller only.
    pub(super) fn work(&self, mut piece: impl FnMut(usize)) -> bool {
        let mut last = false;
        loop {
            let at = self.next.fetch_add(1, Ordering::Relaxed);
            if at >= self.count {
                return last;
            }
            piece(at);
            last = self.left.fetch_sub(1, Ordering::AcqRel) == 1;
        }
    }
}
