//! Per-CPU caches in front of the frame allocator and the slab heap, so
//! that most allocations and frees take no shared lock.
//!
//! Each CPU keeps a stack of free single frames and, for each heap size
//! class, a magazine of free objects. An empty cache refills half of itself
//! from the shared allocator under one lock acquisition, and a full one
//! gives half back the same way. A CPU touches only its own caches, and
//! marks them busy while it does: an interrupt handler that lands then and
//! allocates goes to the shared allocators instead, so it cannot catch a
//! cache halfway through a change. Masking interrupts would do the same,
//! at a cost on every allocation.

use core::{
    cell::UnsafeCell,
    hint::spin_loop,
    ptr::null_mut,
    sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering},
};

use cgroup::memory::Bytes;

use super::{frame, heap, tlb};
use crate::{
    cgroup::memory,
    percpu::{self, PerCpu},
    smp,
};

/// Frames a CPU keeps.
pub(super) const FRAMES: usize = 64;
/// The most objects a CPU keeps of a size class; fewer of the larger ones.
pub(super) const OBJECTS: usize = 32;
/// Heap size classes, as `heap` defines them.
pub(super) const CLASSES: usize = 26;

/// Frames sitting in some CPU's cache, which count as free.
pub(super) static CACHED_FRAMES: AtomicUsize = AtomicUsize::new(0);

pub struct CpuCaches {
    frames: UnsafeCell<Stack<u32, FRAMES>>,
    objects: UnsafeCell<[Stack<*mut u8, OBJECTS>; CLASSES]>,
    /// The bytes of a few groups' pages that their next objects take.
    bytes: Bytes,
    /// What another CPU wants this one to empty: [`OBJECTS_AND_FRAMES`], or
    /// those of the [`BYTES`] that it asked for, or both.
    drain: AtomicU8,
    /// Set while the owning CPU changes its caches.
    busy: AtomicBool,
}

// SAFETY: only the owning CPU touches its caches, and only while it holds
// `busy`, which an interrupt on the same CPU finds set.
unsafe impl Sync for CpuCaches {}

impl CpuCaches {
    pub const fn new() -> Self {
        let mut objects = [const { Stack::new(null_mut(), OBJECTS) }; CLASSES];
        let mut class = 0;
        while class < CLASSES {
            objects[class].limit = heap::kept_objects(class);
            class += 1;
        }
        Self {
            frames: UnsafeCell::new(Stack::new(0, FRAMES)),
            objects: UnsafeCell::new(objects),
            bytes: Bytes::new(),
            drain: AtomicU8::new(0),
            busy: AtomicBool::new(false),
        }
    }
}

const OBJECTS_AND_FRAMES: u8 = 1;
const BYTES: u8 = 2;

impl Default for CpuCaches {
    fn default() -> Self {
        Self::new()
    }
}

pub(super) struct Stack<T: Copy, const N: usize> {
    items: [T; N],
    len: usize,
    /// The most items it takes, up to `N`.
    limit: usize,
}

impl<T: Copy, const N: usize> Stack<T, N> {
    const fn new(empty: T, limit: usize) -> Self {
        Self {
            items: [empty; N],
            len: 0,
            limit,
        }
    }

    pub(super) fn pop(&mut self) -> Option<T> {
        self.len = self.len.checked_sub(1)?;
        Some(self.items[self.len])
    }

    /// Pushes `item` unless the stack is full, and reports whether it did.
    pub(super) fn push(&mut self, item: T) -> bool {
        if self.len == self.limit {
            return false;
        }
        self.items[self.len] = item;
        self.len += 1;
        true
    }

    /// Room for half the stack, which a refill fills.
    pub(super) fn refill_count(&self) -> usize {
        (self.limit / 2).saturating_sub(self.len)
    }

    /// Takes every item.
    fn drain_all(&mut self, give: impl FnMut(T)) {
        self.items[..self.len].iter().copied().for_each(give);
        self.len = 0;
    }

    /// Takes the oldest half, for the shared allocator.
    pub(super) fn drain_half(&mut self, mut give: impl FnMut(T)) {
        let half = self.limit / 2;
        for &item in &self.items[..half] {
            give(item);
        }
        self.items.copy_within(half..self.len, 0);
        self.len -= half;
    }
}

/// Runs `f` on this CPU's frame cache, or returns `None` before the CPU
/// has its per-CPU block.
#[inline(always)]
pub(super) fn with_frames<R>(f: impl FnOnce(&mut Stack<u32, FRAMES>) -> R) -> Option<R> {
    with(|caches| f(unsafe { &mut *caches.frames.get() }))
}

/// Runs `f` on this CPU's magazine for heap size class `class` and the bytes
/// it has charged ahead.
#[inline(always)]
pub(super) fn with_objects<R>(
    class: usize,
    f: impl FnOnce(&mut Stack<*mut u8, OBJECTS>, &Bytes) -> R,
) -> Option<R> {
    with(|caches| {
        f(
            unsafe { &mut (*caches.objects.get())[class] },
            &caches.bytes,
        )
    })
}

/// Runs `f` on the bytes that this CPU has charged ahead.
#[cfg(feature = "ktest")]
pub fn with_bytes<R>(f: impl FnOnce(&Bytes) -> R) -> Option<R> {
    with(|caches| f(&caches.bytes))
}

/// Whether any CPU has bytes ahead of account `number`.
#[cfg(feature = "ktest")]
pub fn has_bytes(number: u32) -> bool {
    percpu::all().any(|cpu| cpu.caches.bytes.has(number))
}

/// Runs `f` on this CPU's caches, or returns `None` when they are busy:
/// this is an interrupt that landed while the CPU was changing them, or an
/// allocation made from inside `f`. A task is not preempted, so it stays
/// on this CPU throughout.
#[inline(always)]
fn with<R>(f: impl FnOnce(&CpuCaches) -> R) -> Option<R> {
    if !percpu::ready() {
        return None;
    }
    let caches = &percpu::this().caches;
    // Same-CPU ordering only: an interrupt sees the flag in program order.
    if caches.busy.swap(true, Ordering::Acquire) {
        return None;
    }
    let result = f(caches);
    caches.busy.store(false, Ordering::Release);
    // A drain asked for while the caches were busy was left to now.
    if caches.drain.load(Ordering::Relaxed) != 0 {
        drain_if_asked();
    }
    Some(result)
}

pub(super) fn count_cached(delta: isize) {
    if delta >= 0 {
        CACHED_FRAMES.fetch_add(delta as usize, Ordering::Relaxed);
    } else {
        CACHED_FRAMES.fetch_sub(delta.unsigned_abs(), Ordering::Relaxed);
    }
}

/// Empties every CPU's caches into the shared allocators, so that free
/// memory reads what the caches hold as free and slab pages whose objects
/// all came back are freed. Other CPUs empty theirs from the reschedule
/// IPI; this waits for them. It allocates nothing, which would keep a slab
/// page from being freed.
pub fn drain_all() {
    let me = percpu::this().id;
    let others = || percpu::all().filter(|cpu| cpu.id != me);
    for cpu in others() {
        cpu.caches
            .drain
            .fetch_or(OBJECTS_AND_FRAMES, Ordering::Release);
        smp::kick_now(cpu);
    }
    drain(OBJECTS_AND_FRAMES);
    for cpu in others() {
        while cpu.caches.drain.load(Ordering::Acquire) & OBJECTS_AND_FRAMES != 0 {
            tlb::poll();
            spin_loop();
        }
    }
}

/// Has every CPU give back what it charged ahead to the accounts that `wanted`
/// picks by their numbers, and nothing else. Others do so a little later.
pub fn empty_bytes(wanted: impl Fn(u32) -> bool) {
    ask_for_bytes(percpu::all(), wanted, smp::kick);
}

/// [`empty_bytes`] of the CPUs but this one, which waits for them. The caller
/// has interrupts on.
pub fn collect_bytes(wanted: impl Fn(u32) -> bool) {
    let me = percpu::this().id;
    let others = || percpu::all().filter(|cpu| cpu.id != me);
    ask_for_bytes(others(), wanted, smp::kick_now);
    for cpu in others() {
        while cpu.caches.bytes.is_asked() {
            tlb::poll();
            spin_loop();
        }
    }
}

fn ask_for_bytes(
    cpus: impl Iterator<Item = &'static PerCpu>,
    wanted: impl Fn(u32) -> bool,
    kick: impl Fn(&PerCpu),
) {
    let me = percpu::this().id;
    for cpu in cpus {
        if !cpu.caches.bytes.ask(&wanted) {
            continue;
        }
        cpu.caches.drain.fetch_or(BYTES, Ordering::Release);
        match cpu.id == me {
            true => drain_if_asked(),
            false => kick(cpu),
        }
    }
}

/// Empties what another CPU asked this one to; the reschedule IPI calls it,
/// and so does every change to the caches once it is done.
pub fn drain_if_asked() {
    let caches = &percpu::this().caches;
    // Busy caches are this CPU's interrupted change, which drains them
    // once it is done.
    let asked = caches.drain.load(Ordering::Acquire);
    if asked != 0 && drain(asked) {
        caches.drain.fetch_and(!(asked & !BYTES), Ordering::Release);
    }
}

/// Empties `what` this CPU has; returns false, leaving it, when its caches are
/// busy.
fn drain(what: u8) -> bool {
    let caches = &percpu::this().caches;
    if caches.busy.swap(true, Ordering::Acquire) {
        return false;
    }
    if what & BYTES != 0 {
        // First, so that what is asked for from here on is not forgotten.
        caches.drain.fetch_and(!BYTES, Ordering::AcqRel);
        caches.bytes.empty_asked(memory::loosen);
    }
    if what & OBJECTS_AND_FRAMES != 0 {
        // SAFETY: `busy` keeps every other user of the caches away.
        let (objects, frames) = unsafe { (&mut *caches.objects.get(), &mut *caches.frames.get()) };
        for (class, magazine) in objects.iter_mut().enumerate() {
            magazine.drain_all(|object| unsafe { heap::free_to_slab(class, object) });
        }
        let mut count = 0;
        frames.drain_all(|pfn| {
            frame::free_cached(pfn as usize);
            count += 1;
        });
        count_cached(-count);
    }
    caches.busy.store(false, Ordering::Release);
    true
}
