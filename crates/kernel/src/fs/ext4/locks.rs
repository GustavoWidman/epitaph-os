//! The kernel's locks, for the filesystem's own state.

use ext4::{Lock, Locks, Rank};

use crate::sync::{Mutex, SpinLock};

pub struct Waiting;

impl Locks for Waiting {
    type Mutex<T: Send> = Mutex<T>;
    type Spin<T: Send> = SpinLock<T>;
}

impl<T: Send> Lock<T> for Mutex<T> {
    fn new(value: T, _: Rank) -> Self {
        Mutex::new(value)
    }

    fn with<R>(&self, use_it: impl FnOnce(&mut T) -> R) -> R {
        use_it(&mut self.lock())
    }
}

impl<T: Send> Lock<T> for SpinLock<T> {
    fn new(value: T, _: Rank) -> Self {
        SpinLock::new(value)
    }

    fn with<R>(&self, use_it: impl FnOnce(&mut T) -> R) -> R {
        use_it(&mut self.lock())
    }
}
