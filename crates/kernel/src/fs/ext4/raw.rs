//! The copy of its inode that a node keeps.

use core::ops::Deref;

use ext4::{Inode, Newest};

use crate::sync::{SpinLock, SpinLockGuard};

/// An inode as the running transaction has it. Whoever changed the inode
/// offers the copy it got, and only a newer one takes the place of the one
/// here: there is no other way to put one in.
pub(super) struct Raw(SpinLock<Newest>);

impl Raw {
    pub(super) fn new(inode: Inode) -> Self {
        Self(SpinLock::new(Newest::new(inode)))
    }

    /// The inode, which stays as it is while the caller looks.
    pub(super) fn lock(&self) -> Look<'_> {
        Look(self.0.lock())
    }

    pub(super) fn offer(&self, copy: Inode) {
        self.0.lock().offer(copy);
    }
}

pub(super) struct Look<'a>(SpinLockGuard<'a, Newest>);

impl Deref for Look<'_> {
    type Target = Inode;

    fn deref(&self) -> &Inode {
        &self.0
    }
}
