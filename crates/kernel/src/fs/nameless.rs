//! Locations of pipes and sockets, which have no name in the tree: the
//! calls that change a file through its descriptor, and `/proc/<pid>/fd`,
//! reach them as any other file.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};

use vfs::{
    Dev, FileOps, FileSystem, FileType, Inode, Metadata, OpenFile, OwnedInode, Path, SetAttr,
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
pub fn socket_inode() -> OwnedInode {
    OwnedInode::new(FileType::Socket, SOCKET_DEV, next_inode(), 0o777)
}

fn next_inode() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// A location for `file`, a pipe or a socket without a name. `None` for any
/// other file.
pub fn location(file: &OpenFile) -> Option<Path> {
    if file.path().is_some() {
        return None;
    }
    let ops = file.ops()?;
    ops.owned()?;
    Some(super::vfs().detached(Arc::new(Nameless(ops.clone()))))
}

/// The inode of a file without a name, and a filesystem of that one file.
#[derive(Clone)]
pub struct Nameless(Arc<dyn FileOps>);

impl Nameless {
    pub fn ops(&self) -> &Arc<dyn FileOps> {
        &self.0
    }

    fn inode(&self) -> &OwnedInode {
        self.0
            .owned()
            .expect("a location is made of an owned inode")
    }
}

impl FileSystem for Nameless {
    fn root(&self) -> Arc<dyn Inode> {
        Arc::new(self.clone())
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
    fn metadata(&self) -> Metadata {
        self.inode().metadata()
    }

    fn setattr(&self, attr: &SetAttr) -> vfs::Result<()> {
        self.inode().setattr(attr)
    }
}
