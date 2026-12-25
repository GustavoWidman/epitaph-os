//! Locations of pipes and sockets, which have no name in the tree: the
//! calls that change a file through its descriptor, and `/proc/<pid>/fd`,
//! reach them as any other file.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};

use vfs::{
    Dev, Errno, FileOps, FileSystem, FileType, Inode, Metadata, NameLock, OpenFile, OwnedInode,
    Path, SetAttr, Tag,
};

/// The device of every pipe's inode, an anonymous one as on Linux.
const PIPE_DEV: Dev = Dev::new(0, 14);
/// The device of every socket's.
const SOCKET_DEV: Dev = Dev::new(0, 8);

/// The inode of a new pipe. Inodes are numbered in order, as nothing about
/// the memory of a pipe or a socket may leak.
pub fn pipe_inode(perm: u32) -> OwnedInode {
    OwnedInode::new(FileType::Fifo, PIPE_DEV, next_inode(), perm)
}

/// The inode of a new socket, which everyone may use: who has the
/// descriptor has the socket.
pub fn socket_inode(protocol: &'static core::ffi::CStr) -> OwnedInode {
    OwnedInode::socket(SOCKET_DEV, next_inode(), protocol)
}

/// The inode of a pipe that comes from the last kernel, with its number.
pub fn kept_pipe_inode(ino: u64, perm: u32) -> OwnedInode {
    OwnedInode::new(FileType::Fifo, PIPE_DEV, ino, perm)
}

/// The inode of a socket that comes from the last kernel, with its number.
pub fn kept_socket_inode(ino: u64, protocol: &'static core::ffi::CStr) -> OwnedInode {
    OwnedInode::socket(SOCKET_DEV, ino, protocol)
}

static NEXT: AtomicU64 = AtomicU64::new(1);

fn next_inode() -> u64 {
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// The number that the next one gets.
pub fn next() -> u64 {
    NEXT.load(Ordering::Relaxed)
}

/// Has no number below `next` given out any more.
pub fn go_on_from(next: u64) {
    NEXT.fetch_max(next, Ordering::Relaxed);
}

/// A location for `file`, a pipe or a socket without a name. `None` for any
/// other file.
pub fn location(file: &OpenFile) -> Option<Path> {
    if file.path().is_some() {
        return None;
    }
    let ops = file.ops()?;
    ops.owned()?;
    Some(super::vfs().detached(Arc::new(Nameless::new(ops))))
}

/// The inode of a file without a name, and a filesystem of that one file.
pub struct Nameless {
    ops: Arc<dyn FileOps>,
    tag: Tag,
}

impl Nameless {
    fn new(ops: &Arc<dyn FileOps>) -> Nameless {
        Nameless {
            ops: ops.clone(),
            tag: Tag::default(),
        }
    }

    pub fn ops(&self) -> &Arc<dyn FileOps> {
        &self.ops
    }

    fn inode(&self) -> &OwnedInode {
        self.ops
            .owned()
            .expect("a location is made of an owned inode")
    }
}

impl FileSystem for Nameless {
    fn root(&self) -> Arc<dyn Inode> {
        Arc::new(Nameless::new(&self.ops))
    }

    fn name_lock(&self) -> Option<&NameLock> {
        None
    }

    fn dev(&self) -> Dev {
        self.inode().dev
    }

    fn name(&self) -> &'static str {
        match self.inode().file_type {
            FileType::Socket => "sockfs",
            _ => "pipefs",
        }
    }
}

impl Inode for Nameless {
    fn tag(&self) -> Option<&Tag> {
        Some(&self.tag)
    }

    fn metadata(&self) -> Metadata {
        self.inode().metadata()
    }

    fn setattr(&self, attr: &SetAttr) -> vfs::Result<()> {
        self.inode().setattr(attr)
    }

    fn getxattr(&self, name: &[u8]) -> vfs::Result<Vec<u8>> {
        let attrs = self.inode().socket_xattrs().ok_or(Errno::ENODATA)?;
        attrs.get(name)
    }

    fn listxattr(&self) -> vfs::Result<Vec<u8>> {
        Ok(self
            .inode()
            .socket_xattrs()
            .map_or_else(Vec::new, |attrs| attrs.list()))
    }

    fn setxattr(&self, name: &[u8], value: &[u8], flags: u32) -> vfs::Result<()> {
        let attrs = self.inode().socket_xattrs().ok_or(Errno::EOPNOTSUPP)?;
        attrs.set(name, value, flags)
    }

    fn removexattr(&self, name: &[u8]) -> vfs::Result<()> {
        let attrs = self.inode().socket_xattrs().ok_or(Errno::EOPNOTSUPP)?;
        attrs.remove(name)
    }
}
