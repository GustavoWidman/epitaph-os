//! The owner, permission bits and times of the files of a filesystem that
//! makes its files itself.

use abi::{Errno, Timespec};
use handover::parts::{FileTime, Owned};
use vfs::{Dev, FileType, Host, Metadata, Result, SetAttr, Tag, TimeSet};

use super::Kernel;
use crate::sync::IrqSpinLock;

/// What `chmod`, `chown` and `utimensat` change.
pub struct Attributes {
    own: IrqSpinLock<Changeable>,
    tag: Tag,
}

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
        let now = Kernel.now();
        Changeable {
            perm,
            uid,
            gid,
            atime: now,
            mtime: now,
            ctime: now,
        }
    }

    fn arrived(left: &Owned) -> Changeable {
        // Without `..`, as whoever adds a field has to see to it here.
        let Owned {
            mode,
            user,
            group,
            accessed,
            modified,
            changed,
        } = left;
        let time = |time: &FileTime| Timespec {
            tv_sec: time.seconds,
            tv_nsec: time.nanos.into(),
        };
        Changeable {
            perm: *mode,
            uid: *user,
            gid: *group,
            atime: time(accessed),
            mtime: time(modified),
            ctime: time(changed),
        }
    }
}

impl Attributes {
    pub fn new(perm: u32, uid: u32, gid: u32) -> Attributes {
        Attributes {
            own: IrqSpinLock::new(Changeable::new(perm, uid, gid)),
            tag: Tag::default(),
        }
    }

    /// Those that a file had under the last kernel.
    pub fn arrived(left: &Owned) -> Attributes {
        Attributes {
            own: IrqSpinLock::new(Changeable::arrived(left)),
            tag: Tag::default(),
        }
    }

    /// Makes them what [`Attributes::arrived`] would.
    pub fn go_on_as(&self, left: &Owned) {
        *self.own.lock() = Changeable::arrived(left);
    }

    /// They in the form that the next kernel reads.
    pub fn recorded(&self) -> Owned {
        // Without `..`, as whoever adds a field has to see to it here.
        let Changeable {
            perm,
            uid,
            gid,
            atime,
            mtime,
            ctime,
        } = *self.own.lock();
        let time = |time: Timespec| FileTime {
            seconds: time.tv_sec,
            nanos: time.tv_nsec as u32,
        };
        Owned {
            mode: perm,
            user: uid,
            group: gid,
            accessed: time(atime),
            modified: time(mtime),
            changed: time(ctime),
        }
    }

    /// The tag of the inode that has them.
    pub fn tag(&self) -> &Tag {
        &self.tag
    }

    /// Makes them those of a new file.
    pub fn reset(&self, perm: u32, uid: u32, gid: u32) {
        *self.own.lock() = Changeable::new(perm, uid, gid);
    }

    pub fn metadata(&self, ino: u64, file_type: FileType, rdev: Dev) -> Metadata {
        let own = *self.own.lock();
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
            may_have_acl: false,
            is_decided_elsewhere: false,
            rdev,
            size: 0,
            blocks: 0,
            atime: own.atime,
            mtime: own.mtime,
            ctime: own.ctime,
        }
    }

    /// Whether they are those of a new file, but for the times.
    pub fn are_new(&self, perm: u32, uid: u32, gid: u32) -> bool {
        let own = *self.own.lock();
        (own.perm, own.uid, own.gid) == (perm, uid, gid)
    }

    pub fn set_perm(&self, perm: u32) {
        self.own.lock().perm = perm;
    }

    /// Dates a change of the contents.
    pub fn modified(&self) {
        let now = Kernel.now();
        let mut own = self.own.lock();
        own.mtime = now;
        own.ctime = now;
    }

    /// `EINVAL` for a size, which the file has none of.
    pub fn set(&self, attr: &SetAttr) -> Result<()> {
        if attr.size.is_some() {
            return Err(Errno::EINVAL);
        }
        let now = Kernel.now();
        let time = |set: Option<TimeSet>, old: Timespec| match set {
            None => old,
            Some(TimeSet::Now) => now,
            Some(TimeSet::At(time)) => time,
        };
        let mut own = self.own.lock();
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
