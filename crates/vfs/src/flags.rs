//! The flags of an inode that `chattr` changes, as `FS_IOC_GETFLAGS` numbers
//! them, and what `statx` tells of them.

use crate::{Cred, Errno, Inode, Path, Result};
use abi::WatchMask;
use cred::Capability;

pub const COMPRESSED: u32 = 0x4;
/// Changes of the file are on the disk when the call returns.
pub const SYNC: u32 = 0x8;
pub const IMMUTABLE: u32 = 0x10;
pub const APPEND: u32 = 0x20;
pub const NODUMP: u32 = 0x40;
pub const NOATIME: u32 = 0x80;
/// So are those of the names in the directory.
pub const DIRSYNC: u32 = 0x1_0000;
/// The file would be mapped from persistent memory, or what is made in the
/// directory.
pub const DAX: u32 = 0x200_0000;
/// What makes a file or a directory synchronous.
pub const SYNCHRONOUS: u32 = SYNC | DIRSYNC;
/// Nobody may replace, remove or rename a file with one of these, nor change
/// its mode, owner or attributes.
pub const PROTECTED: u32 = IMMUTABLE | APPEND;
/// What every filesystem with flags has.
pub const COMMON: u32 = PROTECTED | NODUMP | NOATIME;

/// The bits of `stx_mask` that are not filled for every file.
pub const STATX_BTIME: u32 = 0x800;
pub const STATX_DIOALIGN: u32 = 0x2000;
pub const STATX_WRITE_ATOMIC: u32 = 0x1_0000;

/// The bits of `stx_attributes` that stand for flags have their numbers.
pub const STATX_ATTR_FLAGS: u32 = PROTECTED | NODUMP;
pub const STATX_ATTR_ENCRYPTED: u32 = 0x800;
pub const STATX_ATTR_VERITY: u32 = 0x10_0000;
pub const STATX_ATTR_WRITE_ATOMIC: u32 = 0x40_0000;

/// Whether `inode` has any of the flags of `mask`.
pub fn has(inode: &dyn Inode, mask: u32) -> bool {
    inode.file_flags().is_some_and(|flags| flags & mask != 0)
}

impl Path {
    /// Whether the inode has any of the flags of `mask`.
    pub fn has_flag(&self, mask: u32) -> bool {
        has(&**self.inode(), mask)
    }

    /// Gives the inode `flags`, for its owner. A change of those that protect
    /// it takes `CAP_LINUX_IMMUTABLE`.
    pub fn set_file_flags(&self, cred: &Cred, flags: u32) -> Result<()> {
        if self.read_only() {
            return Err(Errno::EROFS);
        }
        if !self.metadata().owned_by(cred) {
            return Err(Errno::EPERM);
        }
        let old = self.inode().file_flags().ok_or(Errno::EOPNOTSUPP)?;
        if (old ^ flags) & PROTECTED != 0 {
            cred.require(Capability::LinuxImmutable)?;
        }
        {
            let _changing = self.start_change()?;
            self.inode().set_file_flags(flags)?;
        }
        self.tell(WatchMask::IN_ATTRIB);
        self.settle()
    }

    /// Puts what changed of the file on the disk if it is synchronous. The
    /// caller holds no lock and no change, so that others who wait for the
    /// disk share the way there. An error leaves the change in memory.
    pub fn settle(&self) -> Result<()> {
        match self.inode().synchrony() & SYNC {
            0 => Ok(()),
            _ => put_on_disk(&**self.inode()),
        }
    }
}

/// [`Path::settle`] for a change of the names in `dirs`: with one that is
/// synchronous, the names in all of them are on the disk.
pub(crate) fn settle_names(dirs: &[&Path]) -> Result<()> {
    if dirs.iter().all(|dir| dir.inode().synchrony() == 0) {
        return Ok(());
    }
    dirs.iter().try_for_each(|dir| put_on_disk(&**dir.inode()))
}

/// Data that was lost before is for the `fsync` of those who wrote it.
fn put_on_disk(inode: &dyn Inode) -> Result<()> {
    inode.fsync_told(false, &inode.told())
}
