use core::{
    cell::UnsafeCell,
    hint::spin_loop,
    ops::{Deref, DerefMut},
    sync::atomic::{AtomicBool, Ordering},
};

/// Non-reentrant; do not acquire from interrupt or exception context.
pub struct KernelLock<T> {
    locked: AtomicBool,
    value: UnsafeCell<T>,
}

// SAFETY: KernelLock only exposes access through the guard returned by lock(),
// which serializes mutable access with the atomic flag.
unsafe impl<T: Send> Sync for KernelLock<T> {}

impl<T> KernelLock<T> {
    pub const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            value: UnsafeCell::new(value),
        }
    }

    pub fn lock(&self) -> KernelLockGuard<'_, T> {
        loop {
            if let Some(guard) = self.try_lock() {
                return guard;
            }
            spin_loop();
        }
    }

    pub fn try_lock(&self) -> Option<KernelLockGuard<'_, T>> {
        self.locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|_| KernelLockGuard { lock: self })
    }
}

pub struct KernelLockGuard<'a, T> {
    lock: &'a KernelLock<T>,
}

impl<T> Deref for KernelLockGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        // SAFETY: holding KernelLockGuard means this thread owns the lock.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> DerefMut for KernelLockGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: holding KernelLockGuard means this thread owns the lock.
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T> Drop for KernelLockGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::KernelLock;

    #[test]
    fn lock_updates_value() {
        let lock = KernelLock::new(41usize);

        *lock.lock() += 1;

        assert_eq!(*lock.lock(), 42);
    }

    #[test]
    fn lock_releases_after_guard_drop() {
        let lock = KernelLock::new(0usize);
        {
            let mut guard = lock.lock();
            *guard = 7;
        }

        assert_eq!(*lock.lock(), 7);
    }

    #[test]
    fn try_lock_returns_none_when_already_locked() {
        let lock = KernelLock::new(0usize);
        let _guard = lock.lock();

        assert!(lock.try_lock().is_none());
    }

    #[test]
    fn try_lock_acquires_after_guard_drop() {
        let lock = KernelLock::new(0usize);
        {
            let mut guard = lock.try_lock().unwrap();
            *guard = 11;
        }

        assert_eq!(*lock.try_lock().unwrap(), 11);
    }
}
