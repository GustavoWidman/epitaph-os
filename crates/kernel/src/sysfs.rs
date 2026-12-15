//! sysfs: the few names of `/sys` that programs ask for, which take no
//! changes. The tree is one, made at its first mount, and every mount shows
//! it: `fs/cgroup`, where the control groups mount, and the processors.

use alloc::{string::String, sync::Arc, vec::Vec};
use core::fmt::Write;

use abi::{Errno, Timespec};
use spin::Once;
use vfs::{Dev, DirEntry, FileSystem, FileType, Inode, Metadata, NewNode, Result, SetAttr};

use crate::percpu;

const SYS_DEV: Dev = Dev::new(0, 5);

static TREE: Once<Arc<Node>> = Once::new();

/// A mount of sysfs.
pub struct SysFs(Arc<Node>);

impl SysFs {
    pub fn new() -> Arc<SysFs> {
        let tree = TREE.call_once(|| {
            let cpus = || Entry::File(online);
            Tree::default().dir(&[
                (
                    "devices",
                    Entry::Dir(&[(
                        "system",
                        Entry::Dir(&[(
                            "cpu",
                            Entry::Dir(&[
                                ("online", cpus()),
                                ("possible", cpus()),
                                ("present", cpus()),
                            ]),
                        )]),
                    )]),
                ),
                ("fs", Entry::Dir(&[("cgroup", Entry::Dir(&[]))])),
                ("kernel", Entry::Dir(&[])),
            ])
        });
        Arc::new(SysFs(tree.clone()))
    }
}

impl FileSystem for SysFs {
    fn root(&self) -> Arc<dyn Inode> {
        self.0.clone()
    }

    fn dev(&self) -> Dev {
        SYS_DEV
    }

    fn name(&self) -> &'static str {
        "sysfs"
    }

    fn read_only(&self) -> bool {
        true
    }
}

/// The processors that run, as ranges: `0-3`.
fn online() -> String {
    let mut out = String::new();
    let mut range: Option<(usize, usize)> = None;
    let mut push = |(first, last): (usize, usize)| {
        let comma = if out.is_empty() { "" } else { "," };
        let _ = match first == last {
            true => write!(out, "{comma}{first}"),
            false => write!(out, "{comma}{first}-{last}"),
        };
    };
    for cpu in percpu::online().iter() {
        range = match range {
            Some((first, last)) if last + 1 == cpu => Some((first, cpu)),
            other => {
                if let Some(done) = other {
                    push(done);
                }
                Some((cpu, cpu))
            }
        };
    }
    if let Some(done) = range {
        push(done);
    }
    out.push('\n');
    out
}

/// A part of the tree as it is written down.
enum Entry<'a> {
    Dir(&'a [(&'static str, Entry<'a>)]),
    File(fn() -> String),
}

/// Makes the nodes and numbers them.
#[derive(Default)]
struct Tree {
    last_ino: u64,
}

impl Tree {
    fn dir(&mut self, entries: &[(&'static str, Entry)]) -> Arc<Node> {
        let entries = entries
            .iter()
            .map(|(name, entry)| {
                let node = match entry {
                    Entry::Dir(entries) => self.dir(entries),
                    Entry::File(text) => self.node(Content::File(*text)),
                };
                (*name, node)
            })
            .collect();
        self.node(Content::Dir(entries))
    }

    fn node(&mut self, content: Content) -> Arc<Node> {
        self.last_ino += 1;
        Arc::new(Node {
            ino: self.last_ino,
            content,
        })
    }
}

struct Node {
    ino: u64,
    content: Content,
}

enum Content {
    Dir(Vec<(&'static str, Arc<Node>)>),
    /// The text is written whole at every read.
    File(fn() -> String),
}

impl Node {
    fn file_type(&self) -> FileType {
        match self.content {
            Content::Dir(_) => FileType::Directory,
            Content::File(_) => FileType::Regular,
        }
    }

    fn entries(&self) -> Result<&[(&'static str, Arc<Node>)]> {
        match &self.content {
            Content::Dir(entries) => Ok(entries),
            Content::File(_) => Err(Errno::ENOTDIR),
        }
    }
}

impl Inode for Node {
    fn metadata(&self) -> Metadata {
        let (perm, nlink, size) = match self.content {
            Content::Dir(_) => (0o755, 2, 0),
            Content::File(_) => (0o444, 1, 4096),
        };
        let start = Timespec::default();
        Metadata {
            ino: self.ino,
            file_type: self.file_type(),
            perm,
            nlink,
            uid: 0,
            gid: 0,
            rdev: Dev::default(),
            size,
            blocks: 0,
            atime: start,
            mtime: start,
            ctime: start,
        }
    }

    fn setattr(&self, _attr: &SetAttr) -> Result<()> {
        Err(Errno::EROFS)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let Content::File(text) = self.content else {
            return Err(Errno::EISDIR);
        };
        let text = text();
        let start = usize::try_from(offset).map_or(text.len(), |offset| offset.min(text.len()));
        let len = buf.len().min(text.len() - start);
        buf[..len].copy_from_slice(&text.as_bytes()[start..start + len]);
        Ok(len)
    }

    fn lookup(&self, name: &[u8]) -> Result<Arc<dyn Inode>> {
        self.entries()?
            .iter()
            .find(|(entry, _)| entry.as_bytes() == name)
            .map(|(_, node)| node.clone() as Arc<dyn Inode>)
            .ok_or(Errno::ENOENT)
    }

    fn create(&self, _name: &[u8], _new: NewNode<'_>) -> Result<Arc<dyn Inode>> {
        Err(Errno::EROFS)
    }

    fn readdir(&self, cookie: u64, emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> Result<()> {
        for (index, (name, node)) in self.entries()?.iter().enumerate().skip(cookie as usize) {
            let more = emit(DirEntry {
                ino: node.ino,
                file_type: node.file_type(),
                name: name.as_bytes(),
                next: index as u64 + 1,
            });
            if !more {
                break;
            }
        }
        Ok(())
    }
}
