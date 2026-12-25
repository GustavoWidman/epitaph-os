//! Files that the kernel writes as somebody reads them, on their way to the
//! next kernel. That writes them itself, so only what an opening of one has
//! seen goes along, and the text that it was about to read.

use alloc::{sync::Arc, vec::Vec};

use abi::Errno;
use cred::Cred;
use handover::{
    parts::{self, OfMemory},
    Why,
};
use vfs::{FileOps, Inode, OpenFile};

use super::text::Reading;
use crate::{cgroup, namespace::Namespaces, procfs, psi, sysfs};

/// An opening of such a file.
pub trait Written: FileOps {
    /// Why the next kernel cannot go on with it, if it cannot.
    fn why_not_left(&self) -> Option<&'static str>;

    /// Whether some of what it was about to read is written only when it does,
    /// with names as the reader sees them.
    fn is_in_pieces(&self) -> bool {
        false
    }

    /// Nobody reads it meanwhile.
    fn leave(&self) -> Result<Left, Errno>;
}

/// What an opening has for the next kernel.
#[derive(Default)]
pub struct Left {
    pub reading: Reading,
    /// It says something else than it did, and `poll` has not told yet.
    pub has_news: bool,
    pub memory: Option<OfMemory>,
}

/// What `file` is an opening of, if the kernel writes that.
pub fn of(file: &OpenFile) -> Option<Arc<dyn Written>> {
    procfs::written::of(file)
        .or_else(|| sysfs::written(file))
        .or_else(|| cgroup::files::written(file))
        .or_else(|| psi::written(file))
}

/// An opening that the last kernel left.
pub struct Arriving<'a> {
    pub left: &'a parts::Written,
    /// The text that it was about to read.
    pub unread: Vec<u8>,
    pub opener: &'a Arc<Cred>,
    /// Those of all programs.
    pub namespaces: &'a Arc<Namespaces>,
}

/// Opens the file at `inode` as it was.
pub fn go_on(inode: &Arc<dyn Inode>, arriving: Arriving<'_>) -> Result<Arc<dyn FileOps>, Why> {
    if let Some(inode) = procfs::written::inode(inode) {
        return inode.go_on(arriving);
    }
    if let Some(node) = sysfs::node(inode) {
        return Ok(node.go_on(arriving));
    }
    match cgroup::files::node(inode) {
        Some(node) => node.go_on(arriving),
        None => Err(Why::Value("a file that the kernel does not write")),
    }
}
