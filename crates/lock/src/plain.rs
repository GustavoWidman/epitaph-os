//! A byte that says whether the lock is held.

use core::sync::atomic::{AtomicBool, Ordering};

/// A lock without a value. Whoever takes it sees what its last holder wrote.
#[derive(Default)]
pub struct Raw(AtomicBool);

impl Raw {
    pub const fn new() -> Raw {
        Raw(AtomicBool::new(false))
    }

    /// Takes the lock, and calls `relax` between the looks at one that another
    /// CPU holds. Returns whether the first try did it.
    #[inline(always)]
    pub fn take(&self, relax: impl FnMut()) -> bool {
        let is_taken = self.take_once();
        if !is_taken {
            self.wait(relax);
        }
        is_taken
    }

    /// [`Raw::take`], as one step in the order of all `SeqCst` steps.
    #[inline(always)]
    pub fn take_in_order(&self, relax: impl FnMut()) -> bool {
        self.take(relax)
    }

    /// Takes the lock if nobody holds it.
    #[inline]
    pub fn try_take(&self) -> bool {
        self.0
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::Relaxed)
            .is_ok()
    }

    /// Asks that newcomers leave the lock to the caller, who tries again soon.
    #[inline]
    pub fn mark(&self) {}

    /// Takes back what [`Raw::mark`] asked, for a caller who has the lock or
    /// gives up on it.
    #[inline]
    pub fn unmark(&self) {}

    /// Whether somebody holds it, in the order of all `SeqCst` steps.
    #[inline(always)]
    pub fn is_held(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    /// Lets go of the lock.
    ///
    /// # Safety
    ///
    /// The caller holds it.
    #[inline(always)]
    pub unsafe fn free(&self) {
        self.0.store(false, Ordering::Release);
    }

    /// x86_64 has one instruction for this, whatever the order.
    #[inline(always)]
    fn take_once(&self) -> bool {
        self.0
            .compare_exchange_weak(false, true, Ordering::SeqCst, Ordering::Relaxed)
            .is_ok()
    }

    #[cold]
    #[inline(never)]
    fn wait(&self, mut relax: impl FnMut()) {
        while self.0.load(Ordering::Relaxed) || !self.take_once() {
            relax();
        }
    }
}
