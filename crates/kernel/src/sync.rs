use alloc::sync::Arc;
use core::{
    cell::UnsafeCell,
    hint::spin_loop,
    ops::{Deref, DerefMut},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use crate::{
    arch::{Arch, Cpu, CurrentArch},
    mm::tlb,
    percpu::{self, MAX_CPUS},
    sched::WaitQueue,
    time,
};

/// Far longer than any spinlock is held.
const PATIENCE: Duration = Duration::from_millis(100);

/// Waits until `locked` looks free, and serves TLB shootdowns meanwhile.
#[cold]
fn spin_while(locked: &AtomicBool) {
    while locked.load(Ordering::Relaxed) {
        relax();
    }
}

/// What a CPU does while it waits for another one to let go of a lock.
pub fn relax() {
    if percpu::ready() {
        tlb::poll();
    }
    spin_loop();
}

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

impl<T: Default> Default for IrqSpinLock<T> {
    fn default() -> Self {
        IrqSpinLock::new(T::default())
    }
}

impl<T> IrqSpinLock<T> {
    pub const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            value: UnsafeCell::new(value),
        }
    }

    #[inline(always)]
    pub fn lock(&self) -> IrqSpinLockGuard<'_, T> {
        let interrupts_enabled = CurrentArch::cpu().disable_interrupts();
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            spin_while(&self.locked);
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

    /// Takes the lock unless its holder keeps it for [`PATIENCE`], for a
    /// report on a kernel that may hang. One CPU runs before the clock
    /// does, and a lock held then is its own.
    pub fn lock_patiently(&self) -> Option<IrqSpinLockGuard<'_, T>> {
        if !time::runs() {
            return self.try_lock();
        }
        let deadline = time::now() + PATIENCE;
        loop {
            if let Some(guard) = self.try_lock() {
                return Some(guard);
            }
            if time::now() >= deadline {
                return None;
            }
            if percpu::ready() {
                tlb::poll();
            }
            spin_loop();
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
    #[inline(always)]
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
        CurrentArch::cpu().restore_interrupts(self.interrupts_enabled);
    }
}

/// A spinlock that leaves interrupts alone, for state no interrupt handler
/// touches. The kernel does not preempt a task, so its holder runs on
/// until it lets go; an interrupt that lands meanwhile returns to it.
pub struct SpinLock<T> {
    locked: AtomicBool,
    value: UnsafeCell<T>,
}

// SAFETY: the guard serializes every access to the value.
unsafe impl<T: Send> Sync for SpinLock<T> {}

impl<T> SpinLock<T> {
    pub const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            value: UnsafeCell::new(value),
        }
    }

    pub fn lock(&self) -> SpinLockGuard<'_, T> {
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            spin_while(&self.locked);
        }
        SpinLockGuard { lock: self }
    }

    /// Takes the lock if it is free.
    pub fn try_lock(&self) -> Option<SpinLockGuard<'_, T>> {
        // A guard made for a lock that another holds would free it.
        self.locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
            .then(|| SpinLockGuard { lock: self })
    }
}

pub struct SpinLockGuard<'a, T> {
    lock: &'a SpinLock<T>,
}

impl<T> Deref for SpinLockGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: the guard holds the lock.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> DerefMut for SpinLockGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: the guard holds the lock.
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T> Drop for SpinLockGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
    }
}

/// A value every CPU reads and few calls change, published as immutable
/// snapshots. Each CPU holds its own copy in a slot under a lock of its own:
/// a reader locks only its CPU's slot and takes a reference to that copy,
/// which no other CPU's reader touches. A writer takes the writer lock,
/// builds the next snapshot from the last one and stores a copy of it into
/// every CPU's slot. A reader that took the snapshot before keeps reading
/// the old one until it lets go.
pub struct Published<T> {
    /// The snapshot last published, under the lock writers take.
    writer: IrqSpinLock<Option<Arc<T>>>,
    slots: [IrqSpinLock<Option<Arc<T>>>; MAX_CPUS],
}

impl<T: Clone> Published<T> {
    /// Holds nothing until something is published.
    pub const fn new() -> Self {
        Self {
            writer: IrqSpinLock::new(None),
            slots: [const { IrqSpinLock::new(None) }; MAX_CPUS],
        }
    }

    /// The snapshot as this CPU sees it.
    pub fn get(&self) -> Option<Arc<T>> {
        self.slots[percpu::this().id].lock().clone()
    }

    /// Takes the writer lock: what is published stays until the guard goes
    /// or publishes the next.
    pub fn lock(&self) -> Publisher<'_, T> {
        Publisher {
            slots: &self.slots,
            current: self.writer.lock(),
        }
    }
}

impl<T: Clone> Default for Published<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// The right to publish the next snapshot of a [`Published`].
pub struct Publisher<'a, T> {
    slots: &'a [IrqSpinLock<Option<Arc<T>>>; MAX_CPUS],
    current: IrqSpinLockGuard<'a, Option<Arc<T>>>,
}

impl<T: Clone> Publisher<'_, T> {
    /// The snapshot last published.
    pub fn current(&self) -> Option<&Arc<T>> {
        self.current.as_ref()
    }

    /// Publishes `value`: every CPU reads it once this returns. A CPU that
    /// comes up later shares the writer's copy until the next one.
    pub fn publish(&mut self, value: T) {
        let value = Arc::new(value);
        for (cpu, slot) in self.slots.iter().enumerate() {
            let copy = match percpu::get(cpu) {
                Some(_) => Arc::new(T::clone(&value)),
                None => value.clone(),
            };
            let old = slot.lock().replace(copy);
            drop(old);
        }
        *self.current = Some(value);
    }
}

/// A lock whose waiters sleep, for state held across disk I/O. Only a
/// task may take it, never an interrupt handler.
pub struct Mutex<T> {
    locked: AtomicBool,
    waiters: WaitQueue,
    value: UnsafeCell<T>,
}

// SAFETY: the guard serializes every access to the value.
unsafe impl<T: Send> Sync for Mutex<T> {}
// SAFETY: as above.
unsafe impl<T: Send> Send for Mutex<T> {}

impl<T: Default> Default for Mutex<T> {
    fn default() -> Self {
        Mutex::new(T::default())
    }
}

impl<T> Mutex<T> {
    pub const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            waiters: WaitQueue::new(),
            value: UnsafeCell::new(value),
        }
    }

    pub fn lock(&self) -> MutexGuard<'_, T> {
        self.waiters.wait_until(|| {
            self.locked
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
                .then_some(())
        });
        MutexGuard { lock: self }
    }
}

pub struct MutexGuard<'a, T> {
    lock: &'a Mutex<T>,
}

impl<T> Deref for MutexGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: the guard holds the lock.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> DerefMut for MutexGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: the guard holds the lock.
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T> Drop for MutexGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
        self.lock.waiters.wake_one();
    }
}

#[derive(Default)]
struct RwState {
    readers: usize,
    writer: bool,
    /// Writers waiting: new readers wait behind them, so a stream of
    /// readers never starves a writer.
    queued_writers: usize,
}

/// A readers-writer lock whose waiters sleep. A task must not take it for
/// reading twice: a writer queued in between makes the second wait
/// forever.
pub struct RwLock<T> {
    state: SpinLock<RwState>,
    waiters: WaitQueue,
    value: UnsafeCell<T>,
}

// SAFETY: the guards give shared access only to readers and exclusive
// access only to the one writer.
unsafe impl<T: Send + Sync> Sync for RwLock<T> {}
// SAFETY: as above.
unsafe impl<T: Send> Send for RwLock<T> {}

impl<T> RwLock<T> {
    pub const fn new(value: T) -> Self {
        Self {
            state: SpinLock::new(RwState {
                readers: 0,
                writer: false,
                queued_writers: 0,
            }),
            waiters: WaitQueue::new(),
            value: UnsafeCell::new(value),
        }
    }

    pub fn read(&self) -> ReadGuard<'_, T> {
        self.waiters.wait_until(|| {
            let mut state = self.state.lock();
            (!state.writer && state.queued_writers == 0).then(|| state.readers += 1)
        });
        ReadGuard { lock: self }
    }

    /// Takes it for reading if that needs no wait.
    pub fn try_read(&self) -> Option<ReadGuard<'_, T>> {
        let mut state = self.state.lock();
        (!state.writer && state.queued_writers == 0).then(|| {
            state.readers += 1;
            ReadGuard { lock: self }
        })
    }

    /// Takes it for writing if that needs no wait.
    pub fn try_write(&self) -> Option<WriteGuard<'_, T>> {
        let mut state = self.state.lock();
        (!state.writer && state.readers == 0).then(|| {
            state.writer = true;
            WriteGuard { lock: self }
        })
    }

    pub fn write(&self) -> WriteGuard<'_, T> {
        self.state.lock().queued_writers += 1;
        self.waiters.wait_until(|| {
            let mut state = self.state.lock();
            (!state.writer && state.readers == 0).then(|| {
                state.writer = true;
                state.queued_writers -= 1;
            })
        });
        WriteGuard { lock: self }
    }
}

pub struct ReadGuard<'a, T> {
    lock: &'a RwLock<T>,
}

impl<T> Deref for ReadGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: no writer holds the lock while a reader does.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> Drop for ReadGuard<'_, T> {
    fn drop(&mut self) {
        let last = {
            let mut state = self.lock.state.lock();
            state.readers -= 1;
            state.readers == 0
        };
        if last {
            self.lock.waiters.wake_all();
        }
    }
}

pub struct WriteGuard<'a, T> {
    lock: &'a RwLock<T>,
}

impl<T> Deref for WriteGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: the writer holds the lock alone.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> DerefMut for WriteGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: the writer holds the lock alone.
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T> Drop for WriteGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.state.lock().writer = false;
        self.lock.waiters.wake_all();
    }
}
