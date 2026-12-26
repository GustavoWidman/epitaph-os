//! The mounts of a filesystem on a disk. The same device mounted again is the
//! same filesystem. The last unmount shuts it down and then lets go of the
//! device, and a mount that comes meanwhile waits for that and makes a new one.

use alloc::{
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    ops::Deref,
    ptr,
    sync::atomic::{AtomicBool, Ordering},
};

use abi::Errno;

use crate::{
    block::{BlockDevice, BlockFile},
    process, sched,
    sync::{Mutex, MutexGuard, SpinLock},
};

/// A filesystem on a disk.
pub(super) trait OnDisk: Sized + 'static {
    /// Where every mounted filesystem of this kind is. Whoever looks through
    /// them with the lock held may hold one of them for as long.
    fn all() -> &'static SpinLock<Vec<Weak<Self>>>;

    fn mounts(&self) -> &Mounts<Self>;

    fn is_read_only(&self) -> bool;

    /// Whether it stays as it is after the last unmount, for the next mount.
    fn outlives_mounts(&self) -> bool {
        false
    }

    /// Writes everything out after the last unmount. Nothing changes the
    /// filesystem any more, and the device is let go of even if this fails.
    fn shut_down(&self);
}

/// Who has a filesystem mounted, and its claim on the device.
pub(super) struct Mounts<T> {
    device: Arc<BlockDevice>,
    claim: Mutex<Option<BlockFile>>,
    state: SpinLock<State<T>>,
    /// Where mounts wait until the claim is gone.
    gone: sched::WaitQueue,
}

struct State<T> {
    count: usize,
    /// The filesystem itself while it outlives its mounts.
    kept: Option<Arc<T>>,
    is_gone: bool,
}

impl<T: OnDisk> Mounts<T> {
    /// Those of a filesystem on the device of `claim` that has none yet.
    pub(super) fn new(claim: BlockFile) -> Self {
        Self {
            device: claim.device.clone(),
            claim: Mutex::new(Some(claim)),
            state: SpinLock::new(State {
                count: 0,
                kept: None,
                is_gone: false,
            }),
            gone: sched::WaitQueue::new(),
        }
    }

    /// Lets go of the device, for a filesystem that nobody can mount any more.
    pub(super) fn let_go(&self) {
        let claim = self.claim.lock().take();
        drop(claim);
        self.state.lock().is_gone = true;
        self.gone.wake_all();
    }

    /// Whether the filesystem has let go of the device, and is only there for
    /// whoever still holds it.
    pub(super) fn is_gone(&self) -> bool {
        self.state.lock().is_gone
    }

    /// Waits until the filesystem has let go of the device. `EINTR` for a
    /// caller that is killed meanwhile.
    fn wait_until_gone(&self) -> Result<(), Errno> {
        let is_killed = || {
            let task = sched::current();
            task.user().is_some_and(process::signal::is_killed)
        };
        let ended = || match self.state.lock().is_gone {
            true => Some(Ok(())),
            false => is_killed().then_some(Err(Errno::EINTR)),
        };
        sched::io_wait(|| self.gone.wait_until(ended))
    }
}

/// One mount of a filesystem. It counts until it is over or dropped, as that
/// of a call is which fails later on.
pub(super) struct Mount<T: OnDisk> {
    of: Arc<T>,
    is_over: AtomicBool,
}

impl<T: OnDisk> Mount<T> {
    /// The first mount of `of`.
    pub(super) fn first(of: Arc<T>) -> Self {
        of.mounts().state.lock().count = 1;
        Self::counted(of)
    }

    /// Another mount of `of`, unless its last unmount shuts it down.
    pub(super) fn another(of: &Arc<T>) -> Option<Self> {
        let kept = {
            let mut state = of.mounts().state.lock();
            if state.count == 0 && state.kept.is_none() {
                return None;
            }
            state.count += 1;
            state.kept.take()
        };
        drop(kept);
        Some(Self::counted(of.clone()))
    }

    fn counted(of: Arc<T>) -> Self {
        Self {
            of,
            is_over: AtomicBool::new(false),
        }
    }

    pub(super) fn filesystem(&self) -> &Arc<T> {
        &self.of
    }

    /// Takes the mount off. With the last one the filesystem shuts down and
    /// lets go of the device.
    pub(super) fn end(&self) {
        if self.is_over.swap(true, Ordering::AcqRel) {
            return;
        }
        let mounts = self.of.mounts();
        {
            let mut state = mounts.state.lock();
            state.count -= 1;
            if state.count > 0 {
                return;
            }
            if self.of.outlives_mounts() {
                state.kept = Some(self.of.clone());
                return;
            }
        }
        self.of.shut_down();
        mounts.let_go();
        // From here on no look through all of them holds this one. A reclaim
        // is such a look, and would let go of it in the middle of an
        // allocation if it was the last to hold it.
        let mut all = T::all().lock();
        all.retain(|one| !ptr::eq(one.as_ptr(), Arc::as_ptr(&self.of)));
    }
}

impl<T: OnDisk> Deref for Mount<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.of
    }
}

impl<T: OnDisk> Drop for Mount<T> {
    fn drop(&mut self) {
        self.end();
    }
}

/// What a mount of a device finds.
pub(super) enum Found<T: OnDisk> {
    Mounted(Mount<T>),
    /// No filesystem, and none is mounted while the guard is there.
    Nothing(MutexGuard<'static, ()>),
}

/// Looks for the filesystem that has `device`, and waits for one that is
/// shutting down. `mounting` is held by whoever mounts one of these.
/// Fails with `EBUSY` if only one of the two mounts is read-only. The caller
/// holds nothing that an unmount needs.
pub(super) fn find<T: OnDisk>(
    mounting: &'static Mutex<()>,
    device: &Arc<BlockDevice>,
    read_only: bool,
) -> Result<Found<T>, Errno> {
    loop {
        let turn = mounting.lock();
        let Some(holder) = holder_of::<T>(device) else {
            return Ok(Found::Nothing(turn));
        };
        if let Some(mount) = Mount::another(&holder) {
            return match mount.is_read_only() == read_only {
                true => Ok(Found::Mounted(mount)),
                false => Err(Errno::EBUSY),
            };
        }
        // Other devices can be mounted meanwhile.
        drop(turn);
        holder.mounts().wait_until_gone()?;
    }
}

/// Whether the filesystem that has `device` is read-only, or `None`
/// if none has it.
pub(super) fn is_read_only_on<T: OnDisk>(device: &Arc<BlockDevice>) -> Option<bool> {
    holder_of::<T>(device).map(|holder| holder.is_read_only())
}

fn holder_of<T: OnDisk>(device: &Arc<BlockDevice>) -> Option<Arc<T>> {
    let filesystems: Vec<Arc<T>> = {
        let mut all = T::all().lock();
        all.retain(|filesystem| filesystem.strong_count() > 0);
        all.iter().filter_map(Weak::upgrade).collect()
    };
    filesystems.into_iter().find(|filesystem| {
        let mounts = filesystem.mounts();
        Arc::ptr_eq(&mounts.device, device) && !mounts.state.lock().is_gone
    })
}
