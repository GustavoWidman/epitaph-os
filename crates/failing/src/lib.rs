//! Requests for memory that fail on purpose, to run what the kernel does when
//! there is none.
//!
//! A place that has a way to go on without the memory it asks for names it
//! with [`may_fail`]. Each thread has a [`Countdown`], and the request that
//! ends it fails.

#![no_std]

use core::sync::atomic::{AtomicPtr, AtomicU32, Ordering};

/// Runs `$then`, which leaves as the place does when there is no memory, if
/// the request that the caller is about to make is to fail.
///
/// ```ignore
/// failing::may_fail!(return Err(Errno::ENOMEM));
/// ```
#[cfg(feature = "on")]
#[macro_export]
macro_rules! may_fail {
    ($then:expr) => {
        if $crate::fails() {
            $then
        }
    };
}

/// Nothing, as no request fails on purpose.
#[cfg(not(feature = "on"))]
#[macro_export]
macro_rules! may_fail {
    ($then:expr) => {};
}

/// The function that [`fails`] asks, a `fn() -> bool`. Null until there is one.
static ASKED: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());

/// Has [`fails`] ask `next` from here on.
pub fn ask(next: fn() -> bool) {
    ASKED.store(next as *mut (), Ordering::Relaxed);
}

/// Whether the request that comes next is to fail.
pub fn fails() -> bool {
    let next = ASKED.load(Ordering::Relaxed);
    if next.is_null() {
        return false;
    }
    // SAFETY: `ask` alone stores here, and what it stores is such a function.
    let next = unsafe { core::mem::transmute::<*mut (), fn() -> bool>(next) };
    next()
}

/// How many requests of a thread are left until one fails.
#[derive(Default)]
pub struct Countdown(AtomicU32);

impl Countdown {
    /// One that is off.
    pub const fn new() -> Self {
        Self(AtomicU32::new(0))
    }

    /// Has the request number `nth` from here fail, or none if that is 0.
    pub fn set(&self, nth: u32) {
        self.0.store(nth, Ordering::Relaxed);
    }

    /// How many requests are left, that one among them. 0 if it has failed or
    /// none is to.
    pub fn left(&self) -> u32 {
        self.0.load(Ordering::Relaxed)
    }

    /// Counts a request, and returns whether it is the one that fails. Those
    /// after it do not.
    pub fn count(&self) -> bool {
        let less = |left: u32| left.checked_sub(1);
        self.0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, less)
            == Ok(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_request_fails() {
        let countdown = Countdown::new();
        assert!((0..3).all(|_| !countdown.count()));
        assert_eq!(countdown.left(), 0);
        countdown.set(3);
        let failed = [(); 5].map(|()| countdown.count());
        assert_eq!(failed, [false, false, true, false, false]);
        assert_eq!(countdown.left(), 0);
    }

    #[test]
    fn what_is_left_shows() {
        let countdown = Countdown::new();
        countdown.set(5);
        countdown.count();
        countdown.count();
        assert_eq!(countdown.left(), 3);
        countdown.set(0);
        assert!(!countdown.count());
        countdown.set(u32::MAX);
        assert!(!countdown.count());
        assert_eq!(countdown.left(), u32::MAX - 1);
    }

    #[test]
    fn a_place_asks_the_function() {
        static COUNTDOWN: Countdown = Countdown::new();
        fn place() -> Result<(), ()> {
            if fails() {
                return Err(());
            }
            Ok(())
        }
        COUNTDOWN.set(2);
        assert_eq!(place(), Ok(()));
        assert_eq!(COUNTDOWN.left(), 2);
        ask(|| COUNTDOWN.count());
        assert_eq!([place(), place(), place()], [Ok(()), Err(()), Ok(())]);
    }

    #[cfg(not(feature = "on"))]
    #[test]
    fn a_marked_place_is_empty_without_the_feature() {
        fn place() -> Result<(), ()> {
            crate::may_fail!(return Err(()));
            Ok(())
        }
        assert_eq!(place(), Ok(()));
    }
}
