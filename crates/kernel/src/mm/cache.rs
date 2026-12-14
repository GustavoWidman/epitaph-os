//! Per-CPU caches in front of the frame allocator and the slab heap, so
//! that most allocations and frees take no shared lock.
//!
//! Each CPU keeps a stack of free single frames and, for each heap size
//! class, a magazine of free objects. An empty cache refills half of itself
//! from the shared allocator under one lock acquisition, and a full one
//! gives half back the same way. A CPU touches only its own caches, with
//! interrupts masked, so an interrupt handler that allocates cannot catch
//! one halfway through a change.

use core::{
    cell::UnsafeCell,
    hint::spin_loop,
    ptr::null_mut,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

use super::{frame, heap, tlb};
use crate::{
    arch::{Arch, Cpu, CurrentArch},
    percpu, smp,
};

/// Frames a CPU keeps.
pub(super) const FRAMES: usize = 64;
/// Objects a CPU keeps per size class.
pub(super) const OBJECTS: usize = 32;
/// Heap size classes, as `heap` defines them.
pub(super) const CLASSES: usize = 7;

/// Frames sitting in some CPU's cache, which count as free.
pub(super) static CACHED_FRAMES: AtomicUsize = AtomicUsize::new(0);

pub struct CpuCaches {
    frames: UnsafeCell<Stack<u32, FRAMES>>,
    objects: UnsafeCell<[Stack<*mut u8, OBJECTS>; CLASSES]>,
    /// Set by another CPU that wants this one to empty its caches.
    drain: AtomicBool,
}

// SAFETY: only the owning CPU touches its caches, with interrupts masked.
unsafe impl Sync for CpuCaches {}

impl CpuCaches {
    pub const fn new() -> Self {
        Self {
            frames: UnsafeCell::new(Stack::new(0)),
            objects: UnsafeCell::new([const { Stack::new(null_mut()) }; CLASSES]),
            drain: AtomicBool::new(false),
        }
    }
}

impl Default for CpuCaches {
    fn default() -> Self {
        Self::new()
    }
}

pub(super) struct Stack<T: Copy, const N: usize> {
    items: [T; N],
    len: usize,
}

impl<T: Copy, const N: usize> Stack<T, N> {
    const fn new(empty: T) -> Self {
        Self {
            items: [empty; N],
            len: 0,
        }
    }

    pub(super) fn pop(&mut self) -> Option<T> {
        self.len = self.len.checked_sub(1)?;
        Some(self.items[self.len])
    }

    /// Pushes `item` unless the stack is full, and reports whether it did.
    pub(super) fn push(&mut self, item: T) -> bool {
        if self.len == N {
            return false;
        }
        self.items[self.len] = item;
        self.len += 1;
        true
    }

    /// Room for half the stack, which a refill fills.
    pub(super) fn refill_count(&self) -> usize {
        N / 2 - self.len.min(N / 2)
    }

    /// Takes every item.
    fn drain_all(&mut self, give: impl FnMut(T)) {
        self.items[..self.len].iter().copied().for_each(give);
        self.len = 0;
    }

    /// Takes the oldest half, for the shared allocator.
    pub(super) fn drain_half(&mut self, mut give: impl FnMut(T)) {
        let half = N / 2;
        for &item in &self.items[..half] {
            give(item);
        }
        self.items.copy_within(half..self.len, 0);
        self.len -= half;
    }
}

/// Runs `f` on this CPU's frame cache, or returns `None` before the CPU
/// has its per-CPU block.
pub(super) fn with_frames<R>(f: impl FnOnce(&mut Stack<u32, FRAMES>) -> R) -> Option<R> {
    with(|caches| f(unsafe { &mut *caches.frames.get() }))
}

/// Runs `f` on this CPU's magazine for heap size class `class`.
pub(super) fn with_objects<R>(
    class: usize,
    f: impl FnOnce(&mut Stack<*mut u8, OBJECTS>) -> R,
) -> Option<R> {
    with(|caches| f(unsafe { &mut (*caches.objects.get())[class] }))
}

fn with<R>(f: impl FnOnce(&CpuCaches) -> R) -> Option<R> {
    if !percpu::ready() {
        return None;
    }
    let interrupts = CurrentArch::cpu().disable_interrupts();
    let result = f(&percpu::this().caches);
    CurrentArch::cpu().restore_interrupts(interrupts);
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
/// IPI; this waits for them.
pub fn drain_all() {
    let me = percpu::this().id;
    let others: alloc::vec::Vec<_> = percpu::all().filter(|cpu| cpu.id != me).collect();
    for cpu in &others {
        cpu.caches.drain.store(true, Ordering::Release);
        smp::kick(cpu);
    }
    drain();
    for cpu in &others {
        while cpu.caches.drain.load(Ordering::Acquire) {
            tlb::poll();
            spin_loop();
        }
    }
}

/// Empties this CPU's caches if another CPU asked; the reschedule IPI
/// calls it.
pub fn drain_if_asked() {
    let caches = &percpu::this().caches;
    if caches.drain.load(Ordering::Acquire) {
        drain();
        caches.drain.store(false, Ordering::Release);
    }
}

fn drain() {
    for class in 0..CLASSES {
        with_objects(class, |magazine| {
            magazine.drain_all(|object| unsafe { heap::free_to_slab(class, object) })
        });
    }
    with_frames(|frames| {
        let mut count = 0;
        frames.drain_all(|pfn| {
            frame::free_cached(pfn as usize);
            count += 1;
        });
        count_cached(-count);
    });
}
