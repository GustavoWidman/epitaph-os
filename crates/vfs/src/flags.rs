//! The flags shared by the inode ioctls and file attributes.

use crate::{Cred, Errno, Path, Result};
use abi::WatchMask;
use cred::Capability;

pub const COMPRESSED: u32 = 4;
pub const IMMUTABLE: u32 = 0x10;
pub const APPEND: u32 = 0x20;
pub const NODUMP: u32 = 0x40;
pub const NOATIME: u32 = 0x80;
pub const PROTECTED: u32 = IMMUTABLE | APPEND;
pub const COMMON: u32 = PROTECTED | NODUMP | NOATIME;

impl Path {
    pub fn has_flag(&self, mask: u32) -> bool {
        self.inode()
            .file_flags()
            .is_some_and(|flags| flags & mask != 0)
    }

    /// Changing immutability or append-only status also takes CAP_LINUX_IMMUTABLE.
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
        self.inode().set_file_flags(flags)?;
        self.tell(WatchMask::IN_ATTRIB);
        Ok(())
    }
}
