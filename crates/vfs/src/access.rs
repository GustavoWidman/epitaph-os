//! What a file's owner, group, permission bits and access control list let a
//! thread do.

use core::ops::BitOr;

use cred::{Capability, Cred, FILE_CAPS_XATTR};

use crate::path::Path;
use crate::{flags, AclKind, Errno, FileType, Inode, Metadata, Result, SetAttr};
use crate::{S_ISGID, S_ISUID, S_ISVTX};

/// The `MAY_*` permission bits, laid out as in a mode's permission class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Access(u32);

impl Access {
    pub const READ: Access = Access(4);
    pub const WRITE: Access = Access(2);
    pub const EXEC: Access = Access(1);
    pub const NONE: Access = Access(0);
    /// No right, but a mark on the others: the caller only asks whether it
    /// has them, or is about to make the directory its own, as `access` and
    /// `chdir` do. See [`Inode::decides`].
    pub const ASKED: Access = Access(8);

    /// The `access` mode argument: `R_OK`, `W_OK`, and `X_OK` share these bits.
    pub const fn from_bits(bits: u32) -> Option<Access> {
        if bits & !7 == 0 {
            Some(Access(bits))
        } else {
            None
        }
    }

    /// What one class has in a mode, by its lowest three bits.
    pub(crate) const fn from_mode(mode: u32) -> Access {
        Access(mode & 7)
    }

    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Without the mark that is no right.
    pub const fn rights(self) -> Access {
        Access(self.0 & 7)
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
    /// that stand in for them. [`Path::permits`] is the one for a file that
    /// may have an access control list.
    pub fn permits(&self, cred: &Cred, access: Access) -> Result<()> {
        let class = if cred.fsuid == self.uid {
            self.perm >> 6
        } else if cred.in_group(self.gid) {
            self.perm >> 3
        } else {
            self.perm
        };
        match Access::from_mode(class).contains(access.rights()) {
            true => Ok(()),
            false => self.overridden(cred, access),
        }
    }

    /// `EACCES` unless `cred` has a capability that stands in for the right
    /// to `access`: `CAP_DAC_READ_SEARCH` to read files and to read and
    /// search directories, `CAP_DAC_OVERRIDE` for everything but running a
    /// file with no execute bit at all.
    pub fn overridden(&self, cred: &Cred, access: Access) -> Result<()> {
        let reads_only = match self.is_dir() {
            true => !access.contains(Access::WRITE),
            false => access.rights() == Access::READ,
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
    /// Whether `cred` may use `inode`, a file of this mount's filesystem, in
    /// the ways `access` says: `EACCES` where the access control list says
    /// no, or without one the permission bits, and no capability stands in.
    /// `meta` is what [`Path::shown`] makes of the file's metadata.
    ///
    /// The owner goes by the permission bits alone, and so does everyone
    /// where the group has none, as then the mask takes all that the list
    /// gives by name.
    #[inline]
    pub fn permits(
        &self,
        inode: &dyn Inode,
        meta: &Metadata,
        cred: &Cred,
        access: Access,
    ) -> Result<()> {
        if meta.is_decided_elsewhere {
            if let Some(decision) = inode.decides(cred, access) {
                return decision;
            }
        }
        self.permits_by_mode(inode, meta, cred, access)
    }

    /// [`Path::permits`] for a file whose filesystem leaves that to the
    /// permission bits and the access control list.
    #[inline]
    fn permits_by_mode(
        &self,
        inode: &dyn Inode,
        meta: &Metadata,
        cred: &Cred,
        access: Access,
    ) -> Result<()> {
        if meta.may_have_acl && cred.fsuid != meta.uid && meta.perm & 0o070 != 0 {
            if let Some(acl) = inode.acl(AclKind::Access)? {
                let shown = |kind, id| self.shown_id(kind, id);
                return match acl.allows(cred, meta.gid, access.rights(), shown) {
                    true => Ok(()),
                    false => meta.overridden(cred, access),
                };
            }
        }
        meta.permits(cred, access)
    }

    /// Checks that `cred` may use the located file in the ways `access`
    /// says: `EROFS` for changes to a filesystem that takes none, `EACCES`
    /// where [`Path::permits`] says no.
    pub fn access(&self, cred: &Cred, access: Access) -> Result<()> {
        self.access_with(&self.metadata(), cred, access)
    }

    /// As [`Path::access`], using the same view of the file as the other
    /// checks in this call, with ownership as shown through this mount.
    pub(crate) fn access_with(&self, meta: &Metadata, cred: &Cred, access: Access) -> Result<()> {
        self.may_use(&**self.inode(), meta, cred, access)
    }

    /// As [`Path::access`], for `inode`, a file of this mount's filesystem.
    /// `meta` is what [`Path::shown`] makes of its metadata.
    #[inline]
    pub fn may_use(
        &self,
        inode: &dyn Inode,
        meta: &Metadata,
        cred: &Cred,
        access: Access,
    ) -> Result<()> {
        let stored = matches!(
            meta.file_type,
            FileType::Regular | FileType::Directory | FileType::Symlink
        );
        if stored && access.contains(Access::WRITE) && self.read_only() {
            return Err(Errno::EROFS);
        }
        if access.contains(Access::WRITE) && flags::has(inode, flags::IMMUTABLE) {
            return Err(Errno::EPERM);
        }
        if access.contains(Access::WRITE) && (meta.lacks_owner() || inode.withholds(access)) {
            return Err(Errno::EACCES);
        }
        match self.permits(inode, meta, cred, access) {
            Err(Errno::EACCES) if inode.grants(access) => {}
            checked => checked?,
        }
        inode.lends(access)
    }

    /// Whether `cred`, who may write to the directory `dir`, may take the
    /// name of `entry` in it away: `EPERM` for a file that is protected, for
    /// a swap file and by the sticky-bit rule. Both are files of this mount's filesystem,
    /// with their metadata as [`Path::shown`] has it.
    pub fn may_take_name(
        dir: (&dyn Inode, &Metadata),
        entry: (&dyn Inode, &Metadata),
        cred: &Cred,
    ) -> Result<()> {
        if flags::has(dir.0, flags::APPEND)
            || flags::has(entry.0, flags::PROTECTED)
            || entry
                .0
                .usage()
                .is_some_and(|usage| usage.check_swap().is_err())
            || dir.0.heeds_sticky() && dir.1.spares(cred, entry.1)
        {
            return Err(Errno::EPERM);
        }
        Ok(())
    }

    /// Takes the set-user-ID and set-group-ID bits and the file
    /// capabilities away from a regular file `cred` writes to, so that
    /// what it writes does not run with privileges it does not have. The
    /// bits stay for a writer with `CAP_FSETID`.
    pub fn shed_privileges(&self, cred: &Cred) -> Result<()> {
        let inode = self.inode();
        if !inode.privileged() || inode.sheds_itself() {
            return Ok(());
        }
        let meta = self.metadata();
        if meta.file_type != FileType::Regular {
            return Ok(());
        }
        self.remove_file_caps()?;
        let bits = meta.set_id_bits(cred);
        if bits != 0 && !cred.capable(Capability::Fsetid) {
            self.change(&SetAttr {
                perm: Some(meta.perm & !bits),
                ..SetAttr::default()
            })?;
        }
        Ok(())
    }

    /// Removes the file's `security.capability` attribute, if it has one.
    pub(crate) fn remove_file_caps(&self) -> Result<()> {
        let _changing = self.start_change()?;
        match self.inode().removexattr(FILE_CAPS_XATTR) {
            Ok(()) | Err(Errno::ENODATA | Errno::EOPNOTSUPP) => Ok(()),
            Err(err) => Err(err),
        }
    }
}
