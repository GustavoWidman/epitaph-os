//! Directories and files that are made up when somebody looks: those of the
//! server and those of its caches.

use alloc::{boxed::Box, string::String, sync::Arc, vec::Vec};

use abi::{Errno, Timespec};
use vfs::{
    Cred, Dev, DirEntry, FileOps, FileType, Inode, Metadata, OpenFile, PollEvents, Result, SetAttr,
};

use crate::fs::text::Text;

fn metadata(ino: u64, file_type: FileType, perm: u32) -> Metadata {
    let start = Timespec::default();
    Metadata {
        ino,
        file_type,
        perm,
        nlink: 1,
        uid: 0,
        gid: 0,
        may_have_acl: false,
        is_decided_elsewhere: false,
        rdev: Dev::default(),
        size: 0,
        blocks: 0,
        atime: start,
        mtime: start,
        ctime: start,
    }
}

/// Changes nothing, for a program that empties a file before it writes to it.
fn check_setattr(attr: &SetAttr) -> Result<()> {
    match attr.changes_rights() {
        true => Err(Errno::EPERM),
        false => Ok(()),
    }
}

/// Something in a directory.
pub struct Entry {
    pub name: String,
    pub inode: Arc<dyn Inode>,
}

impl Entry {
    pub fn new(name: impl Into<String>, inode: impl Inode + 'static) -> Entry {
        Entry {
            name: name.into(),
            inode: Arc::new(inode),
        }
    }
}

type List = dyn Fn() -> Result<Vec<Entry>> + Send + Sync;

pub struct Directory {
    ino: u64,
    list: Box<List>,
}

impl Directory {
    /// The entries have numbers above 0, each its own.
    pub fn new(
        ino: u64,
        list: impl Fn() -> Result<Vec<Entry>> + Send + Sync + 'static,
    ) -> Directory {
        Directory {
            ino,
            list: Box::new(list),
        }
    }
}

impl Inode for Directory {
    fn metadata(&self) -> Metadata {
        metadata(self.ino, FileType::Directory, 0o755)
    }

    fn setattr(&self, _: &SetAttr) -> Result<()> {
        Err(Errno::EPERM)
    }

    fn lookup(&self, name: &[u8]) -> Result<Arc<dyn Inode>> {
        let mut entries = (self.list)()?.into_iter();
        let found = entries.find(|entry| entry.name.as_bytes() == name);
        found.map(|entry| entry.inode).ok_or(Errno::ENOENT)
    }

    /// Entries come in the order of their numbers, so that one stays where it
    /// is while others come and go.
    fn readdir(&self, cookie: u64, emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> Result<()> {
        let mut entries = (self.list)()?;
        entries.sort_unstable_by_key(|entry| entry.inode.metadata().ino);
        for Entry { name, inode } in entries {
            let meta = inode.metadata();
            if meta.ino <= cookie {
                continue;
            }
            let more = emit(DirEntry {
                ino: meta.ino,
                file_type: Some(meta.file_type),
                name: name.as_bytes(),
                next: meta.ino,
            });
            if !more {
                break;
            }
        }
        Ok(())
    }
}

/// What a file says, and what it does with what somebody writes.
pub trait Content: Send + Sync + 'static {
    fn text(&self) -> Result<Vec<u8>> {
        Err(Errno::EINVAL)
    }

    /// Takes what one write has, without the end of the line.
    fn take(&self, _line: &[u8]) -> Result<()> {
        Err(Errno::EINVAL)
    }
}

/// A file with a text, or lines for something.
pub struct Leaf {
    ino: u64,
    perm: u32,
    content: Arc<dyn Content>,
}

impl Leaf {
    pub fn new(ino: u64, perm: u32, content: impl Content) -> Leaf {
        Leaf {
            ino,
            perm,
            content: Arc::new(content),
        }
    }
}

impl Inode for Leaf {
    fn metadata(&self) -> Metadata {
        metadata(self.ino, FileType::Regular, self.perm)
    }

    fn setattr(&self, attr: &SetAttr) -> Result<()> {
        check_setattr(attr)
    }

    fn open(&self, cred: &Cred) -> Result<Option<Arc<dyn FileOps>>> {
        Ok(Some(Arc::new(Opened {
            content: self.content.clone(),
            text: Text::new(cred),
        })))
    }
}

/// A file in which each opening is something of its own.
pub struct Special {
    pub ino: u64,
    pub open: Box<dyn Fn() -> Arc<dyn FileOps> + Send + Sync>,
}

impl Inode for Special {
    fn metadata(&self) -> Metadata {
        metadata(self.ino, FileType::Regular, 0o600)
    }

    fn setattr(&self, attr: &SetAttr) -> Result<()> {
        check_setattr(attr)
    }

    fn open(&self, _: &Cred) -> Result<Option<Arc<dyn FileOps>>> {
        Ok(Some((self.open)()))
    }
}

struct Opened {
    content: Arc<dyn Content>,
    text: Text,
}

impl FileOps for Opened {
    fn read(&self, _: &OpenFile, buf: &mut [u8]) -> Result<usize> {
        self.read_at(0, buf)
    }

    fn write(&self, _: &OpenFile, buf: &[u8]) -> Result<usize> {
        self.write_at(0, buf)
    }

    fn size(&self) -> Option<u64> {
        Some(0)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        self.text.read_at(offset, buf, || self.content.text())
    }

    /// Each write is a line, wherever the last one ended.
    fn write_at(&self, _: u64, buf: &[u8]) -> Result<usize> {
        self.content.take(buf.strip_suffix(b"\n").unwrap_or(buf))?;
        self.text.invalidate();
        Ok(buf.len())
    }

    fn poll(&self, _: &OpenFile) -> PollEvents {
        PollEvents::IN | PollEvents::OUT | PollEvents::RDNORM | PollEvents::WRNORM
    }
}
