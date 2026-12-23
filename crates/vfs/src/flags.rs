//! The flags of an inode that `chattr` changes, as `FS_IOC_GETFLAGS` numbers
//! them, and what `statx` tells of them.

use crate::{Cred, Errno, Inode, Path, Result};
use abi::WatchMask;
use cred::Capability;

pub const COMPRESSED: u32 = 0x4;
pub const IMMUTABLE: u32 = 0x10;
pub const APPEND: u32 = 0x20;
pub const NODUMP: u32 = 0x40;
pub const NOATIME: u32 = 0x80;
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
        Ok(())
    }
}
