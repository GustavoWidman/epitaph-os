use alloc::vec::Vec;
use core::ops::BitOr;

use crate::{Errno, FileType, Metadata, Result};

/// The identity a task acts with.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cred {
    pub uid: u32,
    pub gid: u32,
    pub euid: u32,
    pub egid: u32,
    /// The user the filesystem checks permissions against.
    pub fsuid: u32,
    pub fsgid: u32,
    /// Supplementary groups.
    pub groups: Vec<u32>,
}

impl Cred {
    pub fn root() -> Cred {
        Cred::default()
    }

    /// Every id `uid` or `gid`, with no supplementary groups.
    pub fn user(uid: u32, gid: u32) -> Cred {
        Cred {
            uid,
            gid,
            euid: uid,
            egid: gid,
            fsuid: uid,
            fsgid: gid,
            groups: Vec::new(),
        }
    }

    /// The credentials `access` and `faccessat` without `AT_EACCESS` check
    /// with: the real ids in place of the filesystem ids.
    pub fn for_access(&self) -> Cred {
        Cred {
            fsuid: self.uid,
            fsgid: self.gid,
            ..self.clone()
        }
    }

    /// Whether the filesystem user has `CAP_DAC_OVERRIDE`, `CAP_FOWNER`,
    /// `CAP_CHOWN`, and the other file capabilities root holds.
    pub fn is_root(&self) -> bool {
        self.fsuid == 0
    }

    pub fn in_group(&self, gid: u32) -> bool {
        self.fsgid == gid || self.groups.contains(&gid)
    }

    pub(crate) fn owns(&self, meta: &Metadata) -> bool {
        self.is_root() || self.fsuid == meta.uid
    }

    /// The `EACCES` check of the permission bits, with root's override.
    pub fn check(&self, meta: &Metadata, access: Access) -> Result<()> {
        let class = if self.fsuid == meta.uid {
            meta.perm >> 6
        } else if self.in_group(meta.gid) {
            meta.perm >> 3
        } else {
            meta.perm
        };
        if class & access.0 == access.0 {
            return Ok(());
        }
        let execute_needs_a_bit = access.0 & Access::EXEC.0 != 0
            && meta.file_type != FileType::Directory
            && meta.perm & 0o111 == 0;
        if self.is_root() && !execute_needs_a_bit {
            return Ok(());
        }
        Err(Errno::EACCES)
    }
}

/// The `MAY_*` permission bits, laid out as in a mode's permission class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Access(u32);

impl Access {
    pub const READ: Access = Access(4);
    pub const WRITE: Access = Access(2);
    pub const EXEC: Access = Access(1);
    pub const NONE: Access = Access(0);

    /// The `access` mode argument: `R_OK`, `W_OK`, and `X_OK` share these bits.
    pub const fn from_bits(bits: u32) -> Option<Access> {
        if bits & !7 == 0 {
            Some(Access(bits))
        } else {
            None
        }
    }
}

impl BitOr for Access {
    type Output = Access;
    fn bitor(self, other: Access) -> Access {
        Access(self.0 | other.0)
    }
}
