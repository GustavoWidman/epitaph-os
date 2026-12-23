//! `FIFREEZE` and `FITHAW`: a filesystem that takes no changes for a while
//! and is on the disk as if it were unmounted, for a snapshot of the disk.

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::mem::ManuallyDrop;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use abi::Errno;
use order::store_first;
use vfs::Result;

use super::{report, Node, Shared};
use crate::{
    percpu::{self, MAX_CPUS},
    sched::{self, WaitQueue},
    sync::{Mutex, MutexGuard, SpinLock},
};

/// Whether a filesystem takes changes, and who makes one.
pub(super) struct Freezing {
    /// One freeze, thaw or remount at a time.
    one: Mutex<()>,
    /// The changes made under locks of the VFS or of an overlay. They come
    /// to a gate before those locks, and a freeze closes that one first, so
    /// that none of them finds the other closed.
    outer: Gate,
    /// Every change, before the locks of the filesystem.
    inner: Gate,
    thawed: WaitQueue,
    /// Everything is on the disk, which gets no writes.
    frozen: AtomicBool,
    /// The filesystem itself, from the last unmount until the next mount if
    /// it was frozen meanwhile.
    kept: SpinLock<Option<Arc<Shared>>>,
}

/// Where changes are counted and held off.
struct Gate {
    /// The changes that are not over, by the CPU that each began on, so
    /// that CPUs do not wait for each other's cache line.
    changes: Box<[Count]>,
    over: WaitQueue,
    /// New changes wait.
    closed: AtomicBool,
}

#[repr(align(128))]
#[derive(Default)]
struct Count(AtomicUsize);

/// A change to the filesystem on its way, which a freeze waits for.
pub(super) struct Changing<'a> {
    gate: &'a Gate,
    /// The CPU it is counted for, on whichever it ends.
    cpu: usize,
}

impl Drop for Changing<'_> {
    fn drop(&mut self) {
        self.gate.end(self.cpu);
    }
}

impl Gate {
    fn new() -> Self {
        Self {
            changes: (0..MAX_CPUS).map(|_| Count::default()).collect(),
            over: WaitQueue::new(),
            closed: AtomicBool::new(false),
        }
    }

    fn try_change(&self) -> Option<Changing<'_>> {
        let cpu = percpu::this().id;
        // Counted first: a freeze sees the change or the change sees it.
        self.changes[cpu].0.fetch_add(1, Ordering::SeqCst);
        let changing = Changing { gate: self, cpu };
        (!self.is_closed()).then_some(changing)
    }

    fn end(&self, cpu: usize) {
        self.changes[cpu].0.fetch_sub(1, Ordering::SeqCst);
        if self.is_closed() {
            self.over.wake_all();
        }
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// Holds new changes off and waits for those on their way.
    fn close(&self) {
        // Before the look at the counts: a change that does not see the gate
        // closed is seen there.
        store_first(&self.closed, true);
        self.over.wait_until(|| self.is_quiet().then_some(()));
    }

    /// Whether every change is over. Only once new ones are held off does it
    /// stay so: a count found at zero then rises for no change that goes on.
    fn is_quiet(&self) -> bool {
        let is_zero = |count: &Count| count.0.load(Ordering::SeqCst) == 0;
        self.changes.iter().all(is_zero)
    }
}

impl Freezing {
    pub(super) fn new() -> Self {
        Self {
            one: Mutex::new(()),
            outer: Gate::new(),
            inner: Gate::new(),
            thawed: WaitQueue::new(),
            frozen: AtomicBool::new(false),
            kept: SpinLock::new(None),
        }
    }

    /// Counts a change at `gate` once that is open. `EAGAIN` for a caller
    /// that must not wait.
    fn start<'a>(&self, gate: &'a Gate) -> Result<Changing<'a>> {
        loop {
            if let Some(changing) = gate.try_change() {
                return Ok(changing);
            }
            if !sched::may_wait() {
                return Err(Errno::EAGAIN);
            }
            let is_over = || (!gate.is_closed()).then_some(());
            self.thawed.wait_until(is_over);
        }
    }

    /// Keeps freezes and thaws from starting. One on its way is waited for,
    /// which takes as long as the changes on theirs and the disk.
    pub(super) fn hold_still(&self) -> MutexGuard<'_, ()> {
        self.one.lock()
    }

    pub(super) fn is_frozen(&self) -> bool {
        self.frozen.load(Ordering::Acquire)
    }

    fn end(&self) {
        self.frozen.store(false, Ordering::Release);
        for gate in [&self.inner, &self.outer] {
            gate.closed.store(false, Ordering::SeqCst);
        }
        self.thawed.wake_all();
    }
}

impl Shared {
    /// Lets the caller change the filesystem once it is not frozen. Taken
    /// before every lock of the filesystem, as it may be held off for long,
    /// and once in a call, since a freeze waits for the first. `EAGAIN` for
    /// a caller that must not wait.
    pub(super) fn start_change(&self) -> Result<Changing<'_>> {
        self.freezing.start(&self.freezing.inner)
    }

    /// The change of [`vfs::FileSystem::start_change`].
    pub(super) fn start_outer_change(&self) -> Result<usize> {
        let changing = self.freezing.start(&self.freezing.outer)?;
        Ok(ManuallyDrop::new(changing).cpu)
    }

    pub(super) fn end_outer_change(&self, started: usize) {
        self.freezing.outer.end(started);
    }

    /// [`Shared::start_change`] for a change that is left out on a frozen
    /// filesystem: the time of an access.
    pub(super) fn try_change(&self) -> Option<Changing<'_>> {
        self.freezing.inner.try_change()
    }

    /// Waits for the changes on their way, holds off new ones and leaves
    /// the disk as an unmount does, but with the orphans that are still in
    /// use on its list.
    pub(super) fn freeze(&self) -> Result<()> {
        let freezing = &self.freezing;
        let _one = freezing.one.lock();
        if freezing.is_frozen() {
            return Err(Errno::EBUSY);
        }
        self.is_up()?;
        freezing.outer.close();
        freezing.inner.close();
        if !self.read_only.load(Ordering::Relaxed) {
            if let Err(err) = self.write_all_in_place() {
                freezing.end();
                return Err(err);
            }
        }
        freezing.frozen.store(true, Ordering::Release);
        Ok(())
    }

    fn write_all_in_place(&self) -> Result<()> {
        // Direct writes end without the call that started them.
        let nodes: Vec<Arc<Node>> = {
            let nodes = self.nodes.lock();
            let direct = nodes.values().filter(|node| node.has_direct());
            direct.cloned().collect()
        };
        for node in nodes {
            drop(node.alone());
        }
        self.write_out()?;
        let _one = self.turn_to_commit();
        self.reap();
        let mut fs = self.fs.write();
        match fs.writable() {
            true => fs.unmount().map_err(report),
            false => Ok(()),
        }
    }

    pub(super) fn thaw(&self) -> Result<()> {
        let _one = self.freezing.one.lock();
        if !self.freezing.is_frozen() {
            return Err(Errno::EINVAL);
        }
        self.freezing.end();
        Ok(())
    }

    /// Keeps a frozen filesystem past its last unmount, for whoever mounts
    /// the device again to thaw. Returns whether it is one.
    pub(super) fn outlives_mounts(self: &Arc<Self>) -> bool {
        let frozen = self.freezing.is_frozen();
        if frozen {
            *self.freezing.kept.lock() = Some(self.clone());
        }
        frozen
    }

    /// The filesystem is mounted again.
    pub(super) fn is_mounted_again(&self) {
        let kept = self.freezing.kept.lock().take();
        drop(kept);
    }
}
