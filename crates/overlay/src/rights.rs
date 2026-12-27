//! What the mounter of an overlay may do to the files of its layers.
//!
//! Whoever uses the overlay is checked against the overlay's inodes. Those
//! say nothing about the directories a change is made in, which belong to
//! whoever the upper layer and the work directory are of. So a change of a
//! name there goes through [`Mounter`], which asks what a system call of the
//! mounter would be asked. So does a mark on a file that has a name: one that
//! the overlay has just made is still its own.

use alloc::{sync::Arc, vec::Vec};

use cred::{Capability, Cred};
use vfs::{
    directories, flags, Access, Errno, FileSystem, FileType, InNameOf, Inode, Metadata, NewNode,
    Path, RenameMode, Result, SetAttr, TimeSet, S_ISVTX,
};

use crate::{layer::Real, marks::Prefix};

/// Whoever mounted the overlay, for whose sake its layers are used.
pub struct Mounter {
    cred: Arc<Cred>,
    reads_all: bool,
}

impl Mounter {
    pub fn new(cred: &Arc<Cred>) -> Mounter {
        Mounter {
            cred: cred.clone(),
            reads_all: cred.capable(Capability::DacOverride),
        }
    }

    pub fn cred(&self) -> &Arc<Cred> {
        &self.cred
    }

    /// Whose rights the layers are read with. `None` for a mounter who may
    /// read and search everything, which takes no check.
    pub fn reader(&self) -> Option<&Cred> {
        (!self.reads_all).then_some(&*self.cred)
    }

    /// Makes `call` with the credentials of the mounter.
    pub fn lend<T>(&self, in_name_of: InNameOf, call: impl FnOnce() -> T) -> T {
        let (mut call, mut result) = (Some(call), None);
        in_name_of(&self.cred, &mut || {
            result = call.take().map(|call| call());
        });
        result.expect("the call is made")
    }

    /// Whether the mounter may use `real` in the ways `access` says.
    pub fn may(&self, real: &Real, access: Access) -> Result<()> {
        self.may_use(real, &real.metadata(), access)
    }

    fn may_use(&self, real: &Real, meta: &Metadata, access: Access) -> Result<()> {
        // The directories the overlay keeps for itself are open to nobody.
        // Their owner could open them.
        let own = meta.is_dir() && meta.perm & 0o777 == 0 && meta.uid == self.cred.fsuid;
        let root = &real.layer.root;
        match root.may_use(&*real.inode, meta, &self.cred, access) {
            Err(Errno::EACCES) if own => Ok(()),
            checked => checked,
        }
    }

    /// Whether the mounter may add a name to `dir`.
    fn may_add(&self, dir: &Real) -> Result<()> {
        self.may(dir, Access::WRITE | Access::EXEC)
    }

    /// Whether the mounter may take the name of `entry` in `dir` away.
    fn may_remove(&self, dir: &Real, entry: &Arc<dyn Inode>) -> Result<()> {
        let entry = dir.at(entry.clone());
        let (dir_meta, meta) = (dir.metadata(), entry.metadata());
        if meta.lacks_owner() {
            return Err(Errno::EOVERFLOW);
        }
        self.may_use(dir, &dir_meta, Access::WRITE | Access::EXEC)?;
        Path::may_take_name((&*dir.inode, &dir_meta), (&*entry.inode, &meta), &self.cred)
    }

    /// Entry `name` of `dir`, if there is one, for a mounter who may search
    /// that.
    pub fn child(&self, dir: &Real, name: &[u8]) -> Result<Option<Real>> {
        self.may(dir, Access::EXEC)?;
        dir.child(name, None)
    }

    pub fn create(&self, dir: &Real, name: &[u8], node: NewNode<'_>) -> Result<Real> {
        self.may_add(dir)?;
        Ok(dir.at(directories::create(&dir.inode, name, node)?))
    }

    /// Makes a file without a name in the filesystem of `dir`.
    pub fn create_unnamed(&self, dir: &Real, node: NewNode<'_>, linkable: bool) -> Result<Real> {
        self.may_add(dir)?;
        Ok(dir.at(dir.inode.unnamed(node, linkable)?))
    }

    /// Gives `file` the name `name` in `dir`.
    pub fn link(&self, file: &Real, dir: &Real, name: &[u8]) -> Result<()> {
        self.may_add(dir)?;
        if flags::has(&*file.inode, flags::PROTECTED) || file.metadata().lacks_owner() {
            return Err(Errno::EPERM);
        }
        directories::link(fs_of(dir), &file.inode, &dir.inode, name)
    }

    pub fn unlink(&self, dir: &Real, name: &[u8]) -> Result<()> {
        let may = |entry: &_| self.may_remove(dir, entry);
        directories::unlink(fs_of(dir), &dir.inode, name, may)
    }

    pub fn rmdir(&self, dir: &Real, name: &[u8]) -> Result<()> {
        let may = |entry: &_| self.may_remove(dir, entry);
        directories::rmdir(fs_of(dir), &dir.inode, name, may)
    }

    /// Gives entry `name` of `from` the name `new_name` in `to`.
    pub fn rename(
        &self,
        from: &Real,
        name: &[u8],
        to: &Real,
        new_name: &[u8],
        mode: RenameMode,
    ) -> Result<()> {
        let may = |moved: &Arc<dyn Inode>, there: Option<&Arc<dyn Inode>>| {
            self.may_remove(from, moved)?;
            match there {
                Some(_) if mode.spares_target() => return Err(Errno::EEXIST),
                Some(there) => self.may_remove(to, there)?,
                None => self.may_add(to)?,
            }
            if !from.is(to) {
                let comes_back = there.filter(|_| mode == RenameMode::Exchange);
                for inode in [Some(moved), comes_back].into_iter().flatten() {
                    self.may_change_parent(&from.at(inode.clone()))?;
                }
            }
            Ok(())
        };
        let places = ((&from.inode, name), (&to.inode, new_name));
        directories::rename(fs_of(from), places.0, places.1, mode, may)
    }

    /// Whether the mounter may move `real` to another directory, which
    /// changes what `..` is in it if it is a directory itself.
    fn may_change_parent(&self, real: &Real) -> Result<()> {
        match real.metadata() {
            meta if meta.is_dir() => self.may_use(real, &meta, Access::WRITE),
            _ => Ok(()),
        }
    }

    /// Whether the mounter may change the attributes under `prefix` that
    /// `real` has. That a mounter may do so at all under `trusted.` is not
    /// asked for each file.
    pub fn may_mark(&self, real: &Real, prefix: Prefix) -> Result<()> {
        if real.layer.root.read_only() {
            return Err(Errno::EROFS);
        }
        let meta = real.metadata();
        if flags::has(&*real.inode, flags::PROTECTED) || meta.lacks_owner() {
            return Err(Errno::EPERM);
        }
        if prefix == Prefix::Trusted {
            return Ok(());
        }
        if meta.is_dir() && meta.perm & S_ISVTX != 0 && !meta.owned_by(&self.cred) {
            return Err(Errno::EPERM);
        }
        self.may_use(real, &meta, Access::WRITE)
    }

    /// Sets the times of a directory back to those in `meta`, after a change
    /// that nobody made who uses the overlay. Only its owner may.
    pub fn restore_times(&self, dir: &Real, meta: &Metadata) {
        if !meta.owned_by(&self.cred) {
            return;
        }
        let _ = dir.inode.setattr(&SetAttr {
            atime: Some(TimeSet::At(meta.atime)),
            mtime: Some(TimeSet::At(meta.mtime)),
            ..SetAttr::default()
        });
    }

    /// Removes entry `name` of `dir`, with what is in it, as far as the
    /// mounter may.
    pub fn clean(&self, dir: &Real, name: &[u8]) -> Result<()> {
        // The path to the directory that is being emptied: nothing recurses,
        // as a tree has no greatest depth.
        let mut open: Vec<(Real, Vec<u8>)> = alloc::vec![(dir.clone(), name.to_vec())];
        while let Some((parent, name)) = open.last() {
            let Some(child) = parent.child(name, None)? else {
                open.pop();
                continue;
            };
            if child.metadata().file_type != FileType::Directory {
                self.unlink(parent, name)?;
                open.pop();
                continue;
            }
            match self.rmdir(parent, name) {
                Ok(()) => drop(open.pop()),
                Err(Errno::ENOTEMPTY) => {
                    self.may(&child, Access::READ | Access::EXEC)?;
                    let mut first = None;
                    child.inode.readdir(0, &mut |entry| {
                        first = Some(entry.name.to_vec());
                        false
                    })?;
                    open.push((child, first.ok_or(Errno::EIO)?));
                }
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }
}

/// The filesystem of the layer that `real` is in.
fn fs_of(real: &Real) -> &dyn FileSystem {
    &**real.layer.root.filesystem()
}
