//! A contended unlock passes the obligation to wake the next waiter
//! to the thread that acquires the lock.
use crate::system::number;
use abi::Sysno;
use core::{
    cell::UnsafeCell,
    ops::{Deref, DerefMut},
    sync::atomic::{AtomicU32, Ordering},
};

pub struct Lock<T> {
    word: AtomicU32,
    value: UnsafeCell<T>,
}

// SAFETY: the acquire and release on word serialize all access to value.
unsafe impl<T: Send> Sync for Lock<T> {}

const FREE: u32 = 0;
const HELD: u32 = 1;
const WAITERS: u32 = 2;
const WAIT_PRIVATE: u64 = 128;
const WAKE_PRIVATE: u64 = 129;

impl<T> Lock<T> {
    pub const fn new(value: T) -> Self {
        Self {
            word: AtomicU32::new(FREE),
            value: UnsafeCell::new(value),
        }
    }
    pub fn lock(&self) -> Guard<'_, T> {
        if self
            .word
            .compare_exchange(FREE, HELD, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            while self.word.swap(WAITERS, Ordering::Acquire) != FREE {
                self.futex(WAIT_PRIVATE, WAITERS);
            }
        }
        Guard(self)
    }
    fn futex(&self, op: u64, value: u32) {
        let args = [self.word.as_ptr() as u64, op, u64::from(value), 0, 0, 0];
        // SAFETY: the word remains mapped and aligned throughout either call.
        unsafe {
            let _ = epitaph::call(number(Sysno::futex), args);
        }
    }
}
pub struct Guard<'a, T>(&'a Lock<T>);
impl<T> Deref for Guard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: the guard owns the lock until drop.
        unsafe { &*self.0.value.get() }
    }
}
impl<T> DerefMut for Guard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: only the owner can borrow the guard exclusively.
        unsafe { &mut *self.0.value.get() }
    }
}
impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {
        if self.0.word.swap(FREE, Ordering::Release) == WAITERS {
            self.0.futex(WAKE_PRIVATE, 1);
        }
    }
}
