//! The directories an overlay is made of, and the files in them.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::AtomicBool;

use cred::Cred;
use vfs::{Access, Errno, FileType, Inode, Metadata, Path, Result, WHITEOUT_DEV};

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

    pub fn metadata(&self) -> Metadata {
        self.inode.metadata()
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
            self.metadata().permits(mounter, Access::EXEC)?;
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
            self.metadata().permits(mounter, Access::READ)?;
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
    pub file_type: FileType,
    pub ino: u64,
}

/// Whether a file is a whiteout by what it is, without a word about it.
pub fn is_whiteout(meta: &Metadata) -> bool {
    meta.file_type == FileType::CharDevice && meta.rdev == WHITEOUT_DEV
}
