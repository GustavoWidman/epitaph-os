use core::{
    cell::UnsafeCell,
    hint::spin_loop,
    ops::{Deref, DerefMut},
    sync::atomic::{AtomicBool, Ordering},
};

use crate::{
    arch::{Arch, Cpu, CurrentArch},
    mm::tlb,
    percpu,
};

/// A spinlock that masks interrupts on the local CPU while held, so an
/// interrupt handler may take it too. A CPU that spins for it serves the
/// TLB shootdowns other CPUs send it meanwhile, since the holder may be
/// waiting for exactly that.
pub struct IrqSpinLock<T> {
    locked: AtomicBool,
    value: UnsafeCell<T>,
}

// SAFETY: the guard serializes every access to the value.
unsafe impl<T: Send> Sync for IrqSpinLock<T> {}

impl<T> IrqSpinLock<T> {
    pub const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            value: UnsafeCell::new(value),
        }
    }

    pub fn lock(&self) -> IrqSpinLockGuard<'_, T> {
        let interrupts_enabled = CurrentArch::cpu().disable_interrupts();
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            while self.locked.load(Ordering::Relaxed) {
                if percpu::ready() {
                    tlb::poll();
                }
                spin_loop();
            }
        }
        IrqSpinLockGuard {
            lock: self,
            interrupts_enabled,
        }
    }

    /// Takes the lock if it is free.
    pub fn try_lock(&self) -> Option<IrqSpinLockGuard<'_, T>> {
        let interrupts_enabled = CurrentArch::cpu().disable_interrupts();
        match self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        {
            Ok(_) => Some(IrqSpinLockGuard {
                lock: self,
                interrupts_enabled,
            }),
            Err(_) => {
                CurrentArch::cpu().restore_interrupts(interrupts_enabled);
                None
            }
        }
    }
}

pub struct IrqSpinLockGuard<'a, T> {
    lock: &'a IrqSpinLock<T>,
    interrupts_enabled: bool,
}

impl<T> Deref for IrqSpinLockGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> DerefMut for IrqSpinLockGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T> Drop for IrqSpinLockGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
        CurrentArch::cpu().restore_interrupts(self.interrupts_enabled);
    }
}
