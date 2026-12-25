//! The directories an overlay is made of, and the files in them.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::AtomicBool;

use cred::{Cred, FileCaps, IdKind, FILE_CAPS_XATTR};
use vfs::{
    Access, Acl, AclKind, Acls, Errno, FileType, Inode, Metadata, NewNode, Path, Result, SetAttr,
    WHITEOUT_DEV,
};

/// One directory of those an overlay shows as one.
pub struct Layer {
    /// The directory, in a mount that only the overlay has.
    pub root: Path,
    /// Its position from the top: 0 for the upper layer, whether there is
    /// one or not.
    pub at: usize,
    /// The filesystem it is on, by its number among those of the layers.
    pub fs: usize,
    /// Whether it may have whiteouts that are regular files.
    pub marked: AtomicBool,
}

/// A file of a layer.
#[derive(Clone)]
pub struct Real {
    pub layer: Arc<Layer>,
    pub inode: Arc<dyn Inode>,
}

impl Real {
    pub fn root(layer: &Arc<Layer>) -> Real {
        Real {
            layer: layer.clone(),
            inode: layer.root.inode().clone(),
        }
    }

    pub fn at(&self, inode: Arc<dyn Inode>) -> Real {
        Real {
            layer: self.layer.clone(),
            inode,
        }
    }

    /// The metadata of the file, with the owner it has through the mount the
    /// layer was given by.
    pub fn metadata(&self) -> Metadata {
        self.layer.root.shown(self.inode.metadata())
    }

    /// [`Real::metadata`] for a program to see.
    pub fn metadata_to_show(&self) -> Metadata {
        self.layer.root.shown(self.inode.metadata_to_show())
    }

    /// Whether `cred` may use the file in the ways `access` says.
    pub fn permits(&self, cred: &Cred, access: Access) -> Result<()> {
        let root = &self.layer.root;
        root.permits(&*self.inode, &self.metadata(), cred, access)
    }

    /// `node` as it is made in this layer, if it is to be whose it says in
    /// the overlay.
    pub fn owned<'a>(&self, node: NewNode<'a>) -> Result<NewNode<'a>> {
        let root = &self.layer.root;
        let (uid, gid) = root.stored(node.uid, node.gid)?;
        let acls = node.acls.renamed(|kind, id| root.stored_id(kind, id));
        let acls = acls.ok_or(Errno::EINVAL)?;
        if acls != Acls::default() && !root.filesystem().keeps_acls() {
            return Err(Errno::EOPNOTSUPP);
        }
        Ok(NewNode {
            uid,
            gid,
            acls,
            ..node
        })
    }

    /// The access control list of `kind`, with the owners its users and
    /// groups have in the overlay.
    pub fn acl(&self, kind: AclKind) -> Result<Option<Arc<Acl>>> {
        let root = &self.layer.root;
        let acl = self.inode.acl(kind)?;
        if root.owners().is_none() {
            return Ok(acl);
        }
        // Who has no name there is nobody.
        let shown = |kind, id| Some(root.shown_id(kind, id).unwrap_or(u32::MAX));
        Ok(acl.and_then(|acl| acl.renamed(shown)).map(Arc::new))
    }

    /// Gives the file a list with the owners of the overlay, as
    /// [`Inode::set_acl`] says.
    pub fn set_acl(
        &self,
        kind: AclKind,
        acl: Option<Arc<Acl>>,
        keeps_group_id: bool,
    ) -> Result<()> {
        let root = &self.layer.root;
        if !root.filesystem().keeps_acls() {
            return Err(Errno::EOPNOTSUPP);
        }
        let stored = |acl: Arc<Acl>| {
            let acl = acl.renamed(|kind, id| root.stored_id(kind, id));
            acl.map(Arc::new).ok_or(Errno::EINVAL)
        };
        let acl = acl.map(stored).transpose()?;
        self.inode.set_acl(kind, acl, keeps_group_id)
    }

    /// Extended attribute `name`. The capabilities of a program are for the
    /// root that the overlay has for the one of the layer.
    pub fn attribute(&self, name: &[u8]) -> Result<Vec<u8>> {
        let root = &self.layer.root;
        let value = self.inode.getxattr(name)?;
        if name != FILE_CAPS_XATTR || root.owners().is_none() {
            return Ok(value);
        }
        let shown = |id| root.shown_id(IdKind::User, id);
        FileCaps::renamed(value, shown).ok_or(Errno::EOVERFLOW)
    }

    /// Sets what [`Real::attribute`] gives.
    pub fn set_attribute(&self, name: &[u8], value: &[u8], flags: u32) -> Result<()> {
        let root = &self.layer.root;
        if name != FILE_CAPS_XATTR || root.owners().is_none() {
            return self.inode.setxattr(name, value, flags);
        }
        let stored = |id| root.stored_id(IdKind::User, id);
        let value = FileCaps::renamed(value.to_vec(), stored).ok_or(Errno::EINVAL)?;
        self.inode.setxattr(name, &value, flags)
    }

    /// Changes attributes of the file; the owners are those in the overlay.
    pub fn set(&self, attr: &SetAttr) -> Result<()> {
        let stored = |kind, id: Option<u32>| {
            let root = &self.layer.root;
            id.map(|id| root.stored_id(kind, id).ok_or(Errno::EOVERFLOW))
                .transpose()
        };
        self.inode.setattr(&SetAttr {
            uid: stored(IdKind::User, attr.uid)?,
            gid: stored(IdKind::Group, attr.gid)?,
            ..*attr
        })
    }

    pub fn is(&self, other: &Real) -> bool {
        core::ptr::addr_eq(Arc::as_ptr(&self.inode), Arc::as_ptr(&other.inode))
    }

    /// What tells the file from every other while it is held.
    pub fn address(&self) -> usize {
        Arc::as_ptr(&self.inode).addr()
    }

    /// Entry `name` of the directory, if there is one, looked up with the
    /// rights of `mounter`.
    pub fn child(&self, name: &[u8], mounter: Option<&Cred>) -> Result<Option<Real>> {
        if matches!(name, b"" | b"." | b"..") {
            return Err(Errno::EACCES);
        }
        if let Some(mounter) = mounter {
            self.permits(mounter, Access::EXEC)?;
        }
        match self.inode.lookup(name) {
            Ok(inode) => Ok(Some(self.at(inode))),
            Err(Errno::ENOENT | Errno::ENAMETOOLONG) => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// The entries of the directory.
    pub fn list(&self, mounter: Option<&Cred>) -> Result<Vec<Listed>> {
        if let Some(mounter) = mounter {
            self.permits(mounter, Access::READ)?;
        }
        let mut all = Vec::new();
        self.inode.readdir(0, &mut |entry| {
            all.push(Listed {
                name: entry.name.into(),
                file_type: entry.file_type,
                ino: entry.ino,
            });
            true
        })?;
        Ok(all)
    }
}

/// One entry of a directory of a layer.
pub struct Listed {
    pub name: Vec<u8>,
    /// `None` if the layer does not tell.
    pub file_type: Option<FileType>,
    pub ino: u64,
}

/// Whether a file is a whiteout by what it is, without a word about it.
pub fn is_whiteout(meta: &Metadata) -> bool {
    meta.file_type == FileType::CharDevice && meta.rdev == WHITEOUT_DEV
}
