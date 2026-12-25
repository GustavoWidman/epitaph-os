use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::{
    cell::UnsafeCell,
    hint::spin_loop,
    mem::{self, ManuallyDrop},
    ops::{Deref, DerefMut},
    sync::atomic::{fence, AtomicBool, AtomicU32, Ordering},
    time::Duration,
};

use lock::Raw;
use order::store_first;
use spin::Once;

use crate::{
    arch::{Arch, Cpu, CurrentArch},
    mm::tlb,
    percpu::{self, MAX_CPUS},
    sched::WaitQueue,
    time,
};

#[cfg(any(feature = "ktest", feature = "check-heap"))]
pub(crate) mod held;
#[cfg(not(any(feature = "ktest", feature = "check-heap")))]
mod held {
    /// Nothing, where nobody asks for the locks a CPU has.
    pub(super) struct Held;

    impl Held {
        #[inline(always)]
        pub(super) fn new() -> Held {
            Held
        }

        #[inline(always)]
        pub(super) fn end(&self) {}
    }
}
use held::Held;

/// Far longer than any spinlock is held.
const PATIENCE: Duration = Duration::from_millis(100);

/// What a CPU does while it waits for another one to let go of a lock.
pub fn relax() {
    if percpu::ready() {
        tlb::poll();
    }
    spin_loop();
}

/// Fails if interrupts are let in under a lock that masks them, as it is let
/// go of: a handler that takes the lock would wait for good. The guard that
/// masked them lets them in, so it has to go after those taken later.
#[inline(always)]
fn check_masked() {
    #[cfg(debug_assertions)]
    if CurrentArch::cpu().disable_interrupts() {
        came_back();
    }
}

#[cfg(debug_assertions)]
#[cold]
fn came_back() -> ! {
    panic!("interrupts came back under a lock that masks them");
}

/// A spinlock that masks interrupts on the local CPU while held, so an
/// interrupt handler may take it too. A CPU that spins for it serves the
/// TLB shootdowns other CPUs send it meanwhile, since the holder may be
/// waiting for exactly that.
pub struct IrqSpinLock<T> {
    raw: Raw,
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
            raw: Raw::new(),
            value: UnsafeCell::new(value),
        }
    }

    /// Comes after every holder that looked for what this CPU stored before
    /// this and missed it: waits until it let go, and sees what it changed.
    /// A holder looks once it let go, with a load that acquires, or after a
    /// barrier with the lock held, and pays nothing for the order.
    ///
    /// On x86_64 to take a lock is a barrier, so a holder that missed the
    /// store has the lock by the load here. On aarch64 a load that acquires
    /// comes after the release that lets go.
    pub fn pass(&self) {
        fence(Ordering::SeqCst);
        while self.raw.is_held() {
            relax();
        }
    }

    #[inline(always)]
    #[cfg_attr(any(feature = "ktest", feature = "check-heap"), track_caller)]
    pub fn lock(&self) -> IrqSpinLockGuard<'_, T> {
        let interrupts_enabled = CurrentArch::cpu().disable_interrupts();
        self.raw.take(relax);
        IrqSpinLockGuard {
            lock: self,
            held: Held::new(),
            interrupts_enabled,
        }
    }

    /// Takes the lock if it is free.
    #[cfg_attr(any(feature = "ktest", feature = "check-heap"), track_caller)]
    pub fn try_lock(&self) -> Option<IrqSpinLockGuard<'_, T>> {
        let interrupts_enabled = CurrentArch::cpu().disable_interrupts();
        if !self.raw.try_take() {
            CurrentArch::cpu().restore_interrupts(interrupts_enabled);
            return None;
        }
        Some(IrqSpinLockGuard {
            lock: self,
            held: Held::new(),
            interrupts_enabled,
        })
    }

    /// Takes the lock unless its holder keeps it for [`PATIENCE`], for a
    /// report on a kernel that may hang.
    #[cfg_attr(any(feature = "ktest", feature = "check-heap"), track_caller)]
    pub fn lock_patiently(&self) -> Option<IrqSpinLockGuard<'_, T>> {
        self.lock_within(PATIENCE)
    }

    /// Takes the lock unless its holder keeps it for `patience`. One CPU
    /// runs before the clock does, and a lock held then is its own.
    #[cfg_attr(any(feature = "ktest", feature = "check-heap"), track_caller)]
    pub fn lock_within(&self, patience: Duration) -> Option<IrqSpinLockGuard<'_, T>> {
        if !time::runs() {
            return self.try_lock();
        }
        if let Some(guard) = self.try_lock() {
            return Some(guard);
        }
        let deadline = time::now() + patience;
        let mut guard = None;
        while guard.is_none() && time::now() < deadline {
            self.raw.mark();
            if percpu::ready() {
                tlb::poll();
            }
            spin_loop();
            guard = self.try_lock();
        }
        self.raw.unmark();
        guard
    }
}

pub struct IrqSpinLockGuard<'a, T> {
    lock: &'a IrqSpinLock<T>,
    held: Held,
    interrupts_enabled: bool,
}

impl<T> IrqSpinLockGuard<'_, T> {
    /// Lets go of the lock, and calls `then` before the calling CPU takes
    /// interrupts again.
    #[inline(always)]
    pub fn release_then(self, then: impl FnOnce()) {
        let guard = ManuallyDrop::new(self);
        check_masked();
        // SAFETY: the guard holds the lock.
        guard.held.end();
        unsafe { guard.lock.raw.free() };
        then();
        CurrentArch::cpu().restore_interrupts(guard.interrupts_enabled);
    }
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
        check_masked();
        self.held.end();
        // SAFETY: the guard holds the lock.
        unsafe { self.lock.raw.free() };
        CurrentArch::cpu().restore_interrupts(self.interrupts_enabled);
    }
}

/// What there is to know about a value without its lock.
pub trait Show {
    /// Where that stands.
    type Sign: Default;

    /// Says on `sign` how the value is.
    fn show(&self, sign: &Self::Sign);
}

/// An [`IrqSpinLock`] with a sign outside, which says of the value what others
/// have to know so often that they had better not take the lock for it. Every
/// holder leaves the sign right before it lets go, whatever it changed, so a
/// change that the sign misses cannot be written.
///
/// What a CPU reads on the sign may be old by the time it goes by it, just as
/// what it found out under the lock would be once it let go. And as with the
/// lock, who hears of a change in any way finds it on the sign: the holder
/// wrote it there before it let go and told anybody.
pub struct SignedLock<T: Show> {
    value: IrqSpinLock<T>,
    sign: T::Sign,
}

impl<T: Show> SignedLock<T> {
    pub fn new(value: T) -> Self {
        let sign = T::Sign::default();
        value.show(&sign);
        Self {
            value: IrqSpinLock::new(value),
            sign,
        }
    }

    #[inline(always)]
    #[cfg_attr(any(feature = "ktest", feature = "check-heap"), track_caller)]
    pub fn lock(&self) -> SignedLockGuard<'_, T> {
        SignedLockGuard {
            value: self.value.lock(),
            sign: &self.sign,
        }
    }

    #[inline(always)]
    pub fn sign(&self) -> &T::Sign {
        &self.sign
    }
}

pub struct SignedLockGuard<'a, T: Show> {
    value: IrqSpinLockGuard<'a, T>,
    sign: &'a T::Sign,
}

impl<T: Show> Deref for SignedLockGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.value
    }
}

impl<T: Show> DerefMut for SignedLockGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.value
    }
}

impl<T: Show> Drop for SignedLockGuard<'_, T> {
    #[inline(always)]
    fn drop(&mut self) {
        // The lock goes after this, with the field.
        self.value.show(self.sign);
    }
}

/// An [`IrqSpinLock`] that CPUs may also hold together, to look at the value
/// without changing it. Each has a part of the lock to itself then, which says
/// that it holds it and where it notes what is to be done to the value, so
/// that none waits for a cache line of another. Who takes the lock alone looks
/// at every part.
///
/// Most values have one CPU at a time that wants them, so the parts are made
/// once CPUs waited for each other a few times.
pub struct SplitLock<T, P> {
    raw: Raw,
    /// How often a CPU found the lock taken, until it was split.
    waits: AtomicU32,
    parts: Once<Box<[Part<P>]>>,
    value: UnsafeCell<T>,
}

#[repr(align(128))]
#[derive(Default)]
struct Part<P> {
    held: AtomicBool,
    note: P,
}

/// How often CPUs wait for a [`SplitLock`] before it is split.
const WAITS: u32 = 16;

// SAFETY: a guard serializes the changes of the value, and every other look
// at it is by a shared reference.
unsafe impl<T: Send + Sync, P: Send + Sync> Sync for SplitLock<T, P> {}

impl<T, P: Default> SplitLock<T, P> {
    pub const fn new(value: T) -> Self {
        Self {
            raw: Raw::new(),
            waits: AtomicU32::new(0),
            parts: Once::new(),
            value: UnsafeCell::new(value),
        }
    }

    /// Takes the lock alone.
    #[inline]
    #[cfg_attr(any(feature = "ktest", feature = "check-heap"), track_caller)]
    pub fn lock(&self) -> SplitLockGuard<'_, T, P> {
        let interrupts_enabled = CurrentArch::cpu().disable_interrupts();
        // Sequentially consistent, as every step of a CPU that shares the
        // lock: either that sees it taken, or this sees that CPU's part.
        let waited = !self.raw.take_in_order(relax);
        match self.parts.get() {
            Some(parts) => parts.iter().for_each(|part| {
                while part.held.load(Ordering::SeqCst) {
                    relax();
                }
            }),
            None if waited => self.wait_again(),
            None => {}
        }
        SplitLockGuard {
            lock: self,
            held: Held::new(),
            interrupts_enabled,
        }
    }

    /// Notes that a CPU waited for the lock, which it holds by now, and splits
    /// it once that happened often.
    #[cold]
    fn wait_again(&self) {
        if self.waits.fetch_add(1, Ordering::Relaxed) == WAITS {
            let cpus = percpu::online().iter().max().map_or(1, |last| last + 1);
            let parts = || (0..cpus).map(|_| Part::default()).collect();
            self.parts.call_once(parts);
        }
    }

    /// Takes the lock together with others that share it, unless it is not
    /// split yet.
    #[inline]
    #[cfg_attr(any(feature = "ktest", feature = "check-heap"), track_caller)]
    pub fn share(&self) -> Option<SharedGuard<'_, T, P>> {
        let parts = self.parts.get()?;
        let interrupts_enabled = CurrentArch::cpu().disable_interrupts();
        let Some(part) = parts.get(percpu::this().id) else {
            CurrentArch::cpu().restore_interrupts(interrupts_enabled);
            return None;
        };
        loop {
            store_first(&part.held, true);
            if !self.raw.is_held() {
                return Some(SharedGuard {
                    lock: self,
                    held: Held::new(),
                    part,
                    interrupts_enabled,
                });
            }
            part.held.store(false, Ordering::Release);
            while self.raw.is_held() {
                relax();
            }
        }
    }
}

/// A [`SplitLock`] held alone.
pub struct SplitLockGuard<'a, T, P> {
    lock: &'a SplitLock<T, P>,
    held: Held,
    interrupts_enabled: bool,
}

impl<'a, T, P> SplitLockGuard<'a, T, P> {
    /// What CPUs noted while they shared the lock.
    #[inline]
    pub fn notes(&self) -> impl Iterator<Item = &'a P> {
        let parts = self.lock.parts.get();
        parts.into_iter().flatten().map(|part| &part.note)
    }
}

impl<T, P> Deref for SplitLockGuard<'_, T, P> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: the lock is held.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T, P> DerefMut for SplitLockGuard<'_, T, P> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: the lock is held, and nobody shares it.
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T, P> Drop for SplitLockGuard<'_, T, P> {
    #[inline]
    fn drop(&mut self) {
        check_masked();
        self.held.end();
        // SAFETY: the guard holds the lock.
        unsafe { self.lock.raw.free() };
        CurrentArch::cpu().restore_interrupts(self.interrupts_enabled);
    }
}

/// A [`SplitLock`] held together with others.
pub struct SharedGuard<'a, T, P> {
    lock: &'a SplitLock<T, P>,
    held: Held,
    part: &'a Part<P>,
    interrupts_enabled: bool,
}

impl<T, P> SharedGuard<'_, T, P> {
    /// Where this CPU alone notes something for who takes the lock alone.
    pub fn note(&self) -> &P {
        &self.part.note
    }
}

impl<T, P> Deref for SharedGuard<'_, T, P> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: nobody has the lock alone while a CPU's part is held.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T, P> Drop for SharedGuard<'_, T, P> {
    #[inline]
    fn drop(&mut self) {
        check_masked();
        self.held.end();
        self.part.held.store(false, Ordering::Release);
        CurrentArch::cpu().restore_interrupts(self.interrupts_enabled);
    }
}

/// What belongs to one thread. Nobody else changes it, so the thread reads
/// it without a lock and without a word to whom it shares the things in it
/// with, as every system call does. Others look at it with the lock held,
/// which the thread takes to change it.
pub struct Own<T> {
    value: UnsafeCell<T>,
    lock: IrqSpinLock<()>,
    /// How many times the thread has the value borrowed, or [`CHANGING`].
    /// Only the thread writes it, and an interrupt on the way leaves it as
    /// it found it.
    lent: AtomicU32,
}

const CHANGING: u32 = u32::MAX;

// SAFETY: whoever changes the value holds the lock and is the only one with
// a borrow without it, which `change` makes sure has ended.
unsafe impl<T: Send + Sync> Sync for Own<T> {}

impl<T> Own<T> {
    pub const fn new(value: T) -> Self {
        Own {
            value: UnsafeCell::new(value),
            lock: IrqSpinLock::new(()),
            lent: AtomicU32::new(0),
        }
    }

    /// Looks at it as anybody may.
    #[inline]
    #[cfg_attr(any(feature = "ktest", feature = "check-heap"), track_caller)]
    pub fn peek(&self) -> Peek<'_, T> {
        let lock = self.lock.lock();
        // SAFETY: nobody changes the value without the lock.
        let value = unsafe { &*self.value.get() };
        Peek { value, _lock: lock }
    }

    /// Whether the thread it belongs to has it borrowed.
    ///
    /// # Safety
    ///
    /// The caller is the thread it belongs to.
    #[inline]
    pub unsafe fn is_lent(&self) -> bool {
        self.lent.load(Ordering::Relaxed) != 0
    }

    /// Runs `f`, which may block, on the value.
    ///
    /// # Safety
    ///
    /// The caller is the thread it belongs to.
    #[inline]
    pub unsafe fn with<R>(&self, f: impl FnOnce(&T) -> R) -> R {
        let lent = self.lent.load(Ordering::Relaxed);
        assert!(lent < CHANGING - 1, "borrowed while it changes");
        self.lent.store(lent + 1, Ordering::Relaxed);
        // SAFETY: only the caller changes the value, and not before the
        // count is back at zero.
        let result = f(unsafe { &*self.value.get() });
        self.lent.store(lent, Ordering::Relaxed);
        result
    }

    /// Has `f` change the value. Panics if the thread has it borrowed.
    ///
    /// # Safety
    ///
    /// The caller is the thread it belongs to.
    pub unsafe fn change<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        let _lock = self.lock.lock();
        let lent = self.lent.swap(CHANGING, Ordering::Relaxed);
        assert_eq!(lent, 0, "changed while it is borrowed");
        // SAFETY: others look at the value with the lock, and the caller has
        // no borrow of it.
        let result = f(unsafe { &mut *self.value.get() });
        self.lent.store(0, Ordering::Relaxed);
        result
    }
}

/// [`Own::peek`], until it is dropped.
pub struct Peek<'a, T> {
    value: &'a T,
    _lock: IrqSpinLockGuard<'a, ()>,
}

impl<T> Deref for Peek<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        self.value
    }
}

/// A spinlock that leaves interrupts alone, for state no interrupt handler
/// touches. The kernel does not preempt a task, so its holder runs on
/// until it lets go; an interrupt that lands meanwhile returns to it.
pub struct SpinLock<T> {
    raw: Raw,
    value: UnsafeCell<T>,
}

// SAFETY: the guard serializes every access to the value.
unsafe impl<T: Send> Sync for SpinLock<T> {}

impl<T> SpinLock<T> {
    pub const fn new(value: T) -> Self {
        Self {
            raw: Raw::new(),
            value: UnsafeCell::new(value),
        }
    }

    #[cfg_attr(any(feature = "ktest", feature = "check-heap"), track_caller)]
    pub fn lock(&self) -> SpinLockGuard<'_, T> {
        self.raw.take(relax);
        SpinLockGuard::new(self)
    }

    /// Takes the lock if it is free.
    #[cfg_attr(any(feature = "ktest", feature = "check-heap"), track_caller)]
    pub fn try_lock(&self) -> Option<SpinLockGuard<'_, T>> {
        // A guard made for a lock that another holds would free it.
        self.raw.try_take().then(|| SpinLockGuard::new(self))
    }
}

pub struct SpinLockGuard<'a, T> {
    lock: &'a SpinLock<T>,
    held: Held,
    /// Whether the CPU counts it. One that was taken before the CPU had its
    /// block is not.
    #[cfg(debug_assertions)]
    is_counted: bool,
}

impl<'a, T> SpinLockGuard<'a, T> {
    /// The guard of `lock`, which the caller has taken.
    #[inline]
    #[cfg_attr(any(feature = "ktest", feature = "check-heap"), track_caller)]
    fn new(lock: &'a SpinLock<T>) -> Self {
        SpinLockGuard {
            lock,
            held: Held::new(),
            #[cfg(debug_assertions)]
            is_counted: {
                let is_counted = percpu::ready();
                if is_counted {
                    let count = &percpu::this().spinlocks;
                    count.fetch_add(1, Ordering::Relaxed);
                }
                is_counted
            },
        }
    }
}

/// Fails if the CPU has a spinlock, or masks interrupts as it does with an
/// [`IrqSpinLock`], where something goes that may wait or let another task
/// run: who then wants the lock on this CPU never gets it.
pub fn check_unlocked() {
    #[cfg(debug_assertions)]
    if percpu::ready() {
        let enabled = CurrentArch::cpu().disable_interrupts();
        check_spinlocks();
        CurrentArch::cpu().restore_interrupts(enabled);
        assert!(enabled, "a task may wait with interrupts masked");
    }
}

/// Fails if the CPU has a [`SpinLock`], where its task gives the CPU up. The
/// caller masks interrupts.
#[inline]
pub(crate) fn check_spinlocks() {
    #[cfg(debug_assertions)]
    {
        let count = percpu::this().spinlocks.load(Ordering::Relaxed);
        assert_eq!(count, 0, "a task may wait under a spinlock");
    }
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
        self.held.end();
        // SAFETY: the guard holds the lock.
        unsafe { self.lock.raw.free() };
        #[cfg(debug_assertions)]
        if self.is_counted {
            let count = &percpu::this().spinlocks;
            count.fetch_sub(1, Ordering::Relaxed);
        }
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

    /// The snapshot last published, for who makes the next from it and gives
    /// that to [`Published::replace`].
    pub fn last(&self) -> Option<Arc<T>> {
        self.writer.lock().clone()
    }

    /// Publishes a value by its `copies` if `seen` is still the snapshot last
    /// published; whether it was. The next is made without a lock this way, so
    /// that nobody waits for that and it can wait for memory. See
    /// [`Publisher::put`] for what `copies` are then.
    pub fn replace(&self, seen: &Arc<T>, copies: &mut Copies<T>) -> bool {
        let mut published = self.lock();
        let is_last = published.is_last(seen);
        if is_last {
            published.put(copies);
        }
        is_last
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

    /// Whether `seen`, which [`Published::last`] gave, is still that.
    pub fn is_last(&self, seen: &Arc<T>) -> bool {
        self.current().is_some_and(|last| Arc::ptr_eq(last, seen))
    }

    /// Publishes `value`: every CPU reads it once this returns. A CPU that
    /// comes up later shares the writer's copy until the next one.
    pub fn publish(&mut self, value: impl Into<Arc<T>>) {
        self.put(&mut Copies::new(value));
    }

    /// [`Publisher::publish`] for a value whose copies are there already.
    /// They become those of what was published before, for the caller to let
    /// go without the lock.
    pub fn put(&mut self, copies: &mut Copies<T>) {
        for (slot, copy) in self.slots.iter().zip(&mut copies.slots) {
            mem::swap(&mut *slot.lock(), copy);
        }
        mem::swap(&mut *self.current, &mut copies.writer);
    }
}

/// What a [`Published`] holds of a value: a copy for each CPU and one for who
/// writes the next. Who makes them before it takes the writer lock keeps
/// nobody waiting for that, and can wait for memory.
pub struct Copies<T> {
    writer: Option<Arc<T>>,
    /// One for each of [`MAX_CPUS`], on the heap: they are too many for a stack.
    slots: Vec<Option<Arc<T>>>,
}

impl<T: Clone> Copies<T> {
    pub fn new(value: impl Into<Arc<T>>) -> Self {
        let value = value.into();
        let copy = |cpu| {
            let mut copy = value.clone();
            if percpu::get(cpu).is_some() {
                // It clones into the heap. `Arc::new` would take the clone from
                // the stack, and a value may have a KiB and more.
                Arc::make_mut(&mut copy);
            }
            copy
        };
        Copies {
            slots: (0..MAX_CPUS).map(|cpu| Some(copy(cpu))).collect(),
            writer: Some(value),
        }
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

    /// Like `lock`, but `None` if the caller `gives_up` before it has the lock.
    /// What makes that true has to wake it.
    pub fn lock_unless(&self, gives_up: impl Fn() -> bool) -> Option<MutexGuard<'_, T>> {
        let guard = self.waiters.wait_until(|| match self.try_lock() {
            None if gives_up() => Some(None),
            guard => guard.map(Some),
        });
        if guard.is_none() {
            // Whoever let go of the lock may have woken only this one.
            self.waiters.wake_one();
        }
        guard
    }

    /// Takes the lock if that needs no wait.
    pub fn try_lock(&self) -> Option<MutexGuard<'_, T>> {
        self.locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
            .then(|| MutexGuard { lock: self })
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
