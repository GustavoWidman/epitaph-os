//! Threads that share out the encryption of large requests.
//!
//! There are as many as CPUs, for all disks together, from the first `crypt`
//! target on. None of them waits for memory.

use alloc::sync::Arc;
use core::{
    pin::Pin,
    sync::atomic::{AtomicUsize, Ordering},
};

use abi::Errno;
use line::Line;

use crate::{
    percpu,
    sched::{self, WaitQueue},
    sync::{IrqSpinLock, Mutex},
};

/// Work in pieces, which each thread that helps takes until none is left.
pub trait Shared: Send + Sync {
    fn help(self: Arc<Self>);

    /// Where it waits for those that help, so that asking takes no memory: this
    /// may be how memory is freed.
    fn place(&self) -> Pin<&Place>;
}

pub type Place = line::Place<Asked>;

/// Work, and how many threads have yet to take it.
pub type Asked = (Arc<dyn Shared>, usize);

static QUEUE: IrqSpinLock<Line<Asked>> = IrqSpinLock::new(Line::new());
static READY: WaitQueue = WaitQueue::new();
static THREADS: Mutex<usize> = Mutex::new(0);

/// Starts the threads that are not there yet.
pub fn start() -> Result<(), Errno> {
    let mut threads = THREADS.lock();
    while *threads < cpus() {
        let work = || {
            let next = || READY.wait_until(next);
            sched::serve(|| Some(next()), |work| work.help());
        };
        sched::spawn("kcryptd", work).map_err(|_| Errno::ENOMEM)?;
        *threads += 1;
    }
    Ok(())
}

pub fn cpus() -> usize {
    percpu::online().iter().count()
}

/// The work that asked first, for one more thread.
fn next() -> Option<Arc<dyn Shared>> {
    let mut queue = QUEUE.lock();
    let (work, helpers) = queue.iter_mut().next()?;
    *helpers -= 1;
    match *helpers {
        0 => queue.take_first().map(|(work, _)| work),
        _ => Some(work.clone()),
    }
}

/// Has up to `helpers` threads help with `work`, which asks once. May be called
/// from an interrupt handler.
pub fn ask(work: &Arc<impl Shared + 'static>, helpers: usize) {
    if helpers == 0 {
        return;
    }
    QUEUE.lock().push(work.place(), (work.clone(), helpers));
    for _ in 0..helpers {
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
