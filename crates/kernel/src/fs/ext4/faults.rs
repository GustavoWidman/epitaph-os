//! Damage that is found while the filesystem is in use: the console tells of
//! it, and with the next commit the superblock does, for `e2fsck`.

use core::{
    mem,
    sync::atomic::{AtomicBool, Ordering},
};

use abi::Errno;
use ext4::{Error, Fault, Faults, Filesystem};

use super::{now, report, Node, Shared, Source};
use crate::sync::SpinLock;

/// The damage that the superblock does not tell of yet. A read-only mount
/// keeps it until it may write.
pub(super) struct Found {
    any: AtomicBool,
    faults: SpinLock<Faults>,
}

impl Found {
    pub(super) const fn new() -> Self {
        Self {
            any: AtomicBool::new(false),
            faults: SpinLock::new(Faults::new()),
        }
    }

    fn add(&self, err: Error, ino: u32) {
        let time = now();
        self.faults.lock().add(Fault { err, ino, time });
        self.any.store(true, Ordering::Release);
    }
}

impl Shared {
    /// [`report`] of an error of this filesystem.
    pub(super) fn report(&self, err: Error) -> Errno {
        self.report_of(0, err)
    }

    /// [`Shared::report`] of what was done with inode `ino`.
    pub(super) fn report_of(&self, ino: u32, err: Error) -> Errno {
        self.keep_damage(ino, err);
        report(err)
    }

    /// Keeps `err`, met with inode `ino`, for the superblock if it is damage.
    pub(super) fn keep_damage(&self, ino: u32, err: Error) {
        if matches!(err, Error::Corrupt(_) | Error::Checksum(_)) {
            self.found.add(err, ino);
        }
    }

    /// [`Shared::report`] of reading inode `ino`. A disk that does not read it
    /// counts as damage, as on Linux, for `e2fsck` to write it anew.
    pub(super) fn report_inode(&self, ino: u32, err: Error) -> Errno {
        if err == Error::Io {
            self.found.add(err, ino);
        }
        self.report_of(ino, err)
    }

    /// Has the next commit of `fs` tell of the damage found. What there is no
    /// memory for now is for the one after.
    pub(super) fn tell_faults(&self, fs: &mut Filesystem<Source>) {
        if !self.found.any.swap(false, Ordering::Acquire) {
            return;
        }
        let mut faults = mem::take(&mut *self.found.faults.lock());
        if fs.tell_faults(&faults).is_err() {
            let mut found = self.found.faults.lock();
            faults.join(*found);
            *found = faults;
            self.found.any.store(true, Ordering::Release);
        }
    }
}

impl Node {
    /// [`Shared::report`] of what was done with this file.
    pub(super) fn report(&self, err: Error) -> Errno {
        self.shared.report_of(self.ino, err)
    }
}
