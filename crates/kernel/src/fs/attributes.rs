//! The owner, permission bits and times of the files of a filesystem that
//! makes its files itself.

use abi::{Errno, Timespec};
use vfs::{Clock, Dev, FileType, Metadata, Result, SetAttr, TimeSet};

use super::WallClock;
use crate::sync::IrqSpinLock;

/// What `chmod`, `chown` and `utimensat` change.
pub struct Attributes(IrqSpinLock<Changeable>);

#[derive(Clone, Copy)]
struct Changeable {
    perm: u32,
    uid: u32,
    gid: u32,
    atime: Timespec,
    mtime: Timespec,
    ctime: Timespec,
}

impl Changeable {
    fn new(perm: u32, uid: u32, gid: u32) -> Changeable {
        let now = WallClock.now();
        Changeable {
            perm,
            uid,
            gid,
            atime: now,
            mtime: now,
            ctime: now,
        }
    }
}

impl Attributes {
    pub fn new(perm: u32, uid: u32, gid: u32) -> Attributes {
        Attributes(IrqSpinLock::new(Changeable::new(perm, uid, gid)))
    }

    /// Makes them those of a new file.
    pub fn reset(&self, perm: u32, uid: u32, gid: u32) {
        *self.0.lock() = Changeable::new(perm, uid, gid);
    }

    pub fn metadata(&self, ino: u64, file_type: FileType, rdev: Dev) -> Metadata {
        let own = *self.0.lock();
        Metadata {
            ino,
            file_type,
            perm: own.perm,
            nlink: if file_type == FileType::Directory {
                2
            } else {
                1
            },
            uid: own.uid,
            gid: own.gid,
            rdev,
            size: 0,
            blocks: 0,
            atime: own.atime,
            mtime: own.mtime,
            ctime: own.ctime,
        }
    }

    pub fn set_perm(&self, perm: u32) {
        self.0.lock().perm = perm;
    }

    /// Dates a change of the contents.
    pub fn modified(&self) {
        let now = WallClock.now();
        let mut own = self.0.lock();
        own.mtime = now;
        own.ctime = now;
    }

    /// `EINVAL` for a size, which the file has none of.
    pub fn set(&self, attr: &SetAttr) -> Result<()> {
        if attr.size.is_some() {
            return Err(Errno::EINVAL);
        }
        let now = WallClock.now();
        let time = |set: Option<TimeSet>, old: Timespec| match set {
            None => old,
            Some(TimeSet::Now) => now,
            Some(TimeSet::At(time)) => time,
        };
        let mut own = self.0.lock();
        *own = Changeable {
            perm: attr.perm.unwrap_or(own.perm),
            uid: attr.uid.unwrap_or(own.uid),
            gid: attr.gid.unwrap_or(own.gid),
            atime: time(attr.atime, own.atime),
            mtime: time(attr.mtime, own.mtime),
            ctime: now,
        };
        Ok(())
    }
}
