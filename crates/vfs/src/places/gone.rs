//! Files that a kernel made itself and that are not there any more, such as
//! those about a process that has ended or about a device that the next kernel
//! does not find.

use alloc::{sync::Arc, vec::Vec};
use core::any::Any;

use handover::{parts::Made, Why};

use crate::{
    access::Access, dentry::Dentry, inode::SetAttr, Dev, DirEntry, Errno, FileOps, FileType, Inode,
    Metadata, Result,
};

/// One that somebody still has. It says what it is, and nothing else.
pub struct Gone {
    metadata: Metadata,
    is_of_process: bool,
    /// It is the directory of a process, and in none of another one.
    is_process: bool,
}

impl Gone {
    /// What is left of the one in `directory` of which the record says `made`.
    pub(super) fn new(made: &Made, directory: &Dentry) -> core::result::Result<Self, Why> {
        // Without `..`, as whoever adds a field has to see to it here.
        let Made {
            inode,
            mode,
            device,
            user,
            group,
            is_of_process,
            // The name says it.
            is_removed: _,
        } = *made;
        let kind = FileType::from_mode(mode).ok_or(Why::Value("no such mode"))?;
        Ok(Self {
            metadata: Metadata {
                uid: user,
                gid: group,
                rdev: Dev::decode(device),
                ..Metadata::kept_by_kernel(inode, kind, mode & 0o7777)
            },
            is_of_process,
            is_process: is_of_process
                && kind == FileType::Directory
                && !directory.inode().is_of_process(),
        })
    }

    /// The file at `inode`, if it is one of these.
    pub fn at(inode: &Arc<dyn Inode>) -> Option<&Self> {
        let inode: &(dyn Any + Send + Sync) = &**inode;
        inode.downcast_ref()
    }

    /// What somebody hears who wants to read or write it.
    pub fn error(&self) -> Errno {
        match self.is_of_process {
            true => Errno::ESRCH,
            false => Errno::ENODEV,
        }
    }
}

/// What the record says of a file that the kernel makes itself, at `dentry`.
pub(super) fn made(dentry: &Dentry) -> Made {
    let inode = dentry.inode();
    let metadata = inode.metadata();
    Made {
        inode: metadata.ino,
        mode: metadata.mode(),
        device: metadata.rdev.encode(),
        user: metadata.uid,
        group: metadata.gid,
        is_of_process: inode.is_of_process(),
        is_removed: dentry.is_unlinked(),
    }
}

impl Inode for Gone {
    fn metadata(&self) -> Metadata {
        self.metadata
    }

    fn is_removed(&self) -> bool {
        true
    }

    fn is_of_process(&self) -> bool {
        self.is_of_process
    }

    fn setattr(&self, _attr: &SetAttr) -> Result<()> {
        Err(Errno::EPERM)
    }

    /// Not even a directory of a process opens once that has ended. That of a
    /// device does, and is empty.
    fn check_open(&self, _access: Access) -> Result<()> {
        match self.is_of_process {
            true => Err(self.error()),
            false => Ok(()),
        }
    }

    fn open(&self, _cred: &crate::Cred) -> Result<Option<Arc<dyn FileOps>>> {
        Err(self.error())
    }

    /// Who may enter the directory of a process is up to that process, and
    /// comes before what is there.
    fn lookup(&self, _name: &[u8]) -> Result<Arc<dyn Inode>> {
        match self.metadata.is_dir() {
            true if self.is_process => Err(self.error()),
            true => Err(Errno::ENOENT),
            false => Err(Errno::ENOTDIR),
        }
    }

    fn readdir(&self, _cookie: u64, _emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> Result<()> {
        match self.metadata.is_dir() {
            true => Err(Errno::ENOENT),
            false => Err(Errno::ENOTDIR),
        }
    }

    fn readlink(&self) -> Result<Vec<u8>> {
        match self.metadata.file_type {
            FileType::Symlink if self.is_of_process => Err(self.error()),
            FileType::Symlink => Err(Errno::ENOENT),
            _ => Err(Errno::EINVAL),
        }
    }
}
