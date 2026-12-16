//! What a file's owner, group and permission bits let a thread do.

use core::ops::BitOr;

use cred::{Capability, Cred, FILE_CAPS_XATTR};

use crate::path::Path;
use crate::{
    Errno, FileType, Inode, Metadata, MountFlags, Result, SetAttr, S_ISGID, S_ISUID, S_ISVTX,
};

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

    pub const fn contains(self, other: Access) -> bool {
        self.0 & other.0 == other.0
    }
}

impl BitOr for Access {
    type Output = Access;
    fn bitor(self, other: Access) -> Access {
        Access(self.0 | other.0)
    }
}

impl Metadata {
    /// The `EACCES` check of the permission bits, and of the capabilities
    /// that stand in for them: `CAP_DAC_READ_SEARCH` to read files and to
    /// read and search directories, `CAP_DAC_OVERRIDE` for everything but
    /// running a file with no execute bit at all.
    pub fn permits(&self, cred: &Cred, access: Access) -> Result<()> {
        let class = if cred.fsuid == self.uid {
            self.perm >> 6
        } else if cred.in_group(self.gid) {
            self.perm >> 3
        } else {
            self.perm
        };
        if class & access.0 == access.0 {
            return Ok(());
        }
        let reads_only = match self.is_dir() {
            true => !access.contains(Access::WRITE),
            false => access == Access::READ,
        };
        let runs_nothing =
            !self.is_dir() && access.contains(Access::EXEC) && self.perm & 0o111 == 0;
        if reads_only && self.yields_to(cred, Capability::DacReadSearch)
            || !runs_nothing && self.yields_to(cred, Capability::DacOverride)
        {
            return Ok(());
        }
        Err(Errno::EACCES)
    }

    /// Whether `cred` has `capability` over the file.
    pub fn yields_to(&self, cred: &Cred, capability: Capability) -> bool {
        cred.capable_over_file(self.uid, self.gid, capability)
    }

    /// Whether `cred` may do what only a file's owner may, such as `chmod`.
    pub fn owned_by(&self, cred: &Cred) -> bool {
        cred.owns(self.uid)
    }

    /// The sticky-bit rule for removing or renaming `entry` of this
    /// directory: only for its owner, the directory's, or `CAP_FOWNER`.
    pub(crate) fn spares(&self, cred: &Cred, entry: &Metadata) -> bool {
        self.perm & S_ISVTX != 0
            && cred.fsuid != entry.uid
            && cred.fsuid != self.uid
            && !entry.yields_to(cred, Capability::Fowner)
    }

    /// Whether `cred` may give a file of this group the set-group-ID bit.
    pub(crate) fn may_set_group_id(&self, cred: &Cred) -> bool {
        cred.in_group(self.gid) || self.yields_to(cred, Capability::Fsetid)
    }

    /// The set-ID bits a change of owner takes from a file: set-user-ID
    /// always, set-group-ID when it means that, or when `cred` could not
    /// have set it.
    pub(crate) fn set_id_bits(&self, cred: &Cred) -> u32 {
        let mut bits = self.perm & S_ISUID;
        if self.perm & 0o010 != 0 || !self.may_set_group_id(cred) {
            bits |= self.perm & S_ISGID;
        }
        bits
    }
}

impl Path {
    /// Checks that `cred` may use the located file in the ways `access`
    /// says: `EROFS` for changes to a filesystem that takes none, `EACCES`
    /// where the permission bits say no.
    pub fn access(&self, cred: &Cred, access: Access) -> Result<()> {
        let meta = self.metadata();
        let stored = matches!(
            meta.file_type,
            FileType::Regular | FileType::Directory | FileType::Symlink
        );
        let read_only = || match self.inode().is_setting() {
            true => self.mount_flags().contains(MountFlags::RDONLY),
            false => self.read_only(),
        };
        if stored && access.contains(Access::WRITE) && read_only() {
            return Err(Errno::EROFS);
        }
        if access.contains(Access::WRITE) && (meta.lacks_owner() || self.inode().withholds(access))
        {
            return Err(Errno::EACCES);
        }
        match meta.permits(cred, access) {
            Err(Errno::EACCES) if self.inode().grants(access) => {}
            checked => checked?,
        }
        self.inode().lends(access)
    }

    /// Takes the set-user-ID and set-group-ID bits and the file
    /// capabilities away from a regular file `cred` writes to, so that
    /// what it writes does not run with privileges it does not have. The
    /// bits stay for a writer with `CAP_FSETID`.
    pub fn shed_privileges(&self, cred: &Cred) -> Result<()> {
        let inode = self.inode();
        if !inode.privileged() {
            return Ok(());
        }
        let meta = self.metadata();
        if meta.file_type != FileType::Regular {
            return Ok(());
        }
        remove_file_caps(&**inode)?;
        let bits = meta.set_id_bits(cred);
        if bits != 0 && !cred.capable(Capability::Fsetid) {
            self.change(&SetAttr {
                perm: Some(meta.perm & !bits),
                ..SetAttr::default()
            })?;
        }
        Ok(())
    }
}

/// Removes a file's `security.capability` attribute, if it has one.
pub(crate) fn remove_file_caps(inode: &dyn Inode) -> Result<()> {
    match inode.removexattr(FILE_CAPS_XATTR) {
        Ok(()) | Err(Errno::ENODATA | Errno::EOPNOTSUPP) => Ok(()),
        Err(err) => Err(err),
    }
}
