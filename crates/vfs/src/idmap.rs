//! The owners that the files of an ID-mapped mount have in place of those
//! their filesystem gives them.
//!
//! Such a mount has a user namespace, and what the filesystem calls user 0
//! is, through the mount, the user that is 0 in there: the files of a
//! container's image belong to the container's users without a change on the
//! disk. [`Path::metadata`] shows a file's owner as the mount has it, which
//! is what every check compares with, and [`Path::stored`] goes the other
//! way for what is written down.

use cred::{IdKind, UserNs};

use crate::mount::Mount;
use crate::path::Path;
use crate::{Errno, Metadata, Result};

/// The owner of a file whose own has no name in the mount's namespace. No
/// thread has this id, and no namespace a name for it.
pub(crate) const NOBODY: u32 = u32::MAX;

impl Mount {
    /// Who `id`, an owner the filesystem knows, is through this mount.
    fn shown(&self, owners: &UserNs, kind: IdKind, id: u32) -> Option<u32> {
        owners.global(kind, self.fs.owner.local(kind, id)?)
    }

    /// Who `id`, an owner seen through this mount, is to the filesystem.
    fn stored(&self, kind: IdKind, id: u32) -> Option<u32> {
        let there = &self.fs.owner;
        match self.owners() {
            Some(owners) => there.global(kind, owners.local(kind, id)?),
            None => there.local(kind, id).map(|_| id),
        }
    }
}

impl Metadata {
    /// Whether the file belongs to a user or a group without a name here.
    pub(crate) fn lacks_owner(&self) -> bool {
        self.uid == NOBODY || self.gid == NOBODY
    }
}

impl Path {
    /// The user namespace of an ID-mapped mount.
    pub fn owners(&self) -> Option<&UserNs> {
        self.mount.owners()
    }

    /// The metadata of a file of this mount's filesystem as the mount shows
    /// it.
    #[inline]
    pub fn shown(&self, mut meta: Metadata) -> Metadata {
        if self.mount.owners().is_some() {
            meta.uid = self.shown_id(IdKind::User, meta.uid).unwrap_or(NOBODY);
            meta.gid = self.shown_id(IdKind::Group, meta.gid).unwrap_or(NOBODY);
        }
        meta
    }

    /// Who the owner `id` of a file is through the mount.
    pub fn shown_id(&self, kind: IdKind, id: u32) -> Option<u32> {
        match self.mount.owners() {
            Some(owners) => self.mount.shown(owners, kind, id),
            None => Some(id),
        }
    }

    /// Who the owner `id`, as the mount shows it, is to the filesystem.
    pub fn stored_id(&self, kind: IdKind, id: u32) -> Option<u32> {
        self.mount.stored(kind, id)
    }

    /// The user and group to write down for a file that belongs to `uid` and
    /// `gid` through the mount. `EOVERFLOW` for those without a name in the
    /// mount's namespace, or in the one the filesystem was mounted from.
    pub fn stored(&self, uid: u32, gid: u32) -> Result<(u32, u32)> {
        let uid = self.mount.stored(IdKind::User, uid);
        let gid = self.mount.stored(IdKind::Group, gid);
        uid.zip(gid).ok_or(Errno::EOVERFLOW)
    }
}
