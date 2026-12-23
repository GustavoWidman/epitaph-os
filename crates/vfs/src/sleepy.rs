//! The lock of what a call into a filesystem changes, which may take long: the
//! filesystem may wait for a disk, or for a program. Its waiters sleep.

use core::{
    cell::UnsafeCell,
    hint::spin_loop,
    ops::{Deref, DerefMut},
    sync::atomic::{AtomicU32, Ordering},
};

use spin::Once;

use crate::{Errno, Result};

/// Nobody holds the lock.
const FREE: u32 = 0;
/// Somebody holds it, and nobody sleeps for it.
const HELD: u32 = 1;
/// Somebody holds it, and others may sleep until it is free.
const AWAITED: u32 = 2;

/// How often a waiter looks at the lock before it sleeps. Most changes of a name
/// take less time than a sleep and a wake-up do.
const LOOKS: usize = 300;

/// How the kernel has a task sleep for a word of memory and wakes it.
#[derive(Clone, Copy)]
pub struct Sleep {
    /// Has the caller sleep until [`Sleep::wake`] is called for the address
    /// of the word, or return at once if the word is not what is passed. The
    /// look at the word and the start of the sleep are one step for `wake`.
    /// It may return early. With `killable` it does so once the caller is
    /// killed, and returns `true`.
    pub wait: fn(word: &AtomicU32, value: u32, killable: bool) -> bool,
    /// Wakes one of those that sleep for the word at the address, where there
    /// may be something else by now.
    pub wake: fn(address: usize),
}

static SLEEP: Once<Sleep> = Once::new();

/// Has the caller sleep for `word` while it is `value`. It may return early.
pub(crate) fn wait(word: &AtomicU32, value: u32) {
    match SLEEP.get() {
        Some(sleep) => _ = (sleep.wait)(word, value, false),
        None => spin_loop(),
    }
}

/// Wakes one of those that sleep for the word at `address`, where there may
/// be something else by now.
pub(crate) fn wake(address: usize) {
    if let Some(sleep) = SLEEP.get() {
        (sleep.wake)(address);
    }
}

/// Sets how the waiters of every [`SleepyMutex`] sleep. Until then they spin.
pub fn set_sleep(sleep: Sleep) {
    SLEEP.call_once(|| sleep);
}

/// A lock held across calls into a filesystem that may sleep.
///
/// No wake-up is lost. A waiter marks the lock [`AWAITED`] and sleeps only if
/// it finds that mark still there, in one step for whoever wakes. Who lets go
/// takes the mark away first and then wakes one: that one was asleep before,
/// or finds the mark gone. Whoever comes back from a sleep puts the mark on
/// again as it takes the lock or gives up, since others may sleep on.
pub struct SleepyMutex<T: ?Sized> {
    state: AtomicU32,
    value: UnsafeCell<T>,
}

// SAFETY: the guard serializes every access to the value.
unsafe impl<T: ?Sized + Send> Sync for SleepyMutex<T> {}
// SAFETY: as above.
unsafe impl<T: ?Sized + Send> Send for SleepyMutex<T> {}

impl<T> SleepyMutex<T> {
    pub const fn new(value: T) -> SleepyMutex<T> {
        SleepyMutex {
            state: AtomicU32::new(FREE),
            value: UnsafeCell::new(value),
        }
    }
}

impl<T: ?Sized> SleepyMutex<T> {
    #[inline]
    pub fn lock(&self) -> SleepyGuard<'_, T> {
        if !self.take() {
            let _ = self.wait(false);
        }
        SleepyGuard { lock: self }
    }

    /// [`SleepyMutex::lock`], but `EINTR` once the caller is killed while it
    /// waits.
    #[inline]
    pub fn lock_killable(&self) -> Result<SleepyGuard<'_, T>> {
        if !self.take() {
            self.wait(true)?;
        }
        Ok(SleepyGuard { lock: self })
    }

    /// The lock, if it is free.
    #[inline]
    pub fn try_lock(&self) -> Option<SleepyGuard<'_, T>> {
        self.take().then(|| SleepyGuard { lock: self })
    }

    #[inline]
    fn take(&self) -> bool {
        self.state
            .compare_exchange(FREE, HELD, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
    }

    /// Takes the lock once it is free.
    #[cold]
    fn wait(&self, killable: bool) -> Result<()> {
        for _ in 0..LOOKS {
            if self.state.load(Ordering::Relaxed) == FREE && self.take() {
                return Ok(());
            }
            spin_loop();
        }
        let mut killed = false;
        while self.state.swap(AWAITED, Ordering::Acquire) != FREE {
            if killed {
                return Err(Errno::EINTR);
            }
            killed = match SLEEP.get() {
                Some(sleep) => (sleep.wait)(&self.state, AWAITED, killable),
                None => {
                    spin_loop();
                    false
                }
            };
        }
        Ok(())
    }
}

impl<T: Default> Default for SleepyMutex<T> {
    fn default() -> Self {
        SleepyMutex::new(T::default())
    }
}

/// A [`SleepyMutex`], held.
pub struct SleepyGuard<'a, T: ?Sized> {
    lock: &'a SleepyMutex<T>,
}

// SAFETY: it gives out no more than a reference to the value.
unsafe impl<T: ?Sized + Sync> Sync for SleepyGuard<'_, T> {}

impl<T: ?Sized> Deref for SleepyGuard<'_, T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &T {
        // SAFETY: the guard holds the lock.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T: ?Sized> DerefMut for SleepyGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: the guard holds the lock.
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T: ?Sized> Drop for SleepyGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        // Another may free the lock as soon as it is let go of.
        let address = self.lock.state.as_ptr() as usize;
        if self.lock.state.swap(FREE, Ordering::Release) == AWAITED {
            wake(address);
        }
    }
}
