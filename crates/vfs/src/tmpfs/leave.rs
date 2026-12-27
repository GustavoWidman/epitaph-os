//! All of a tmpfs in the form that another kernel builds it from again: names,
//! links, owners, times and attributes. The bytes of files stay in their
//! pages.
//!
//! Nothing changes the filesystem meanwhile. A lock that somebody holds shows
//! a change that is under way, and refuses all of it. Memory is asked for
//! without the lock of an inode's state, as others wait for that.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::Ordering;

use abi::Timespec;
use handover::{
    parts::{
        FileTime, HugePages, Limit, MemoryAttribute, MemoryAttributes, MemoryFile,
        MemoryFilesystem, MemoryInode, MemoryInodes, MemoryName, MemoryNames, MemoryNode,
    },
    section::MOST_BYTES,
    sort_by_key, Bytes,
};

use super::{Body, Huge, Node, Options, Room, Shared, State, Tmpfs, INODE_SIZE};
use crate::{Acl, Errno, FileType, Inode, Page, Result, NAME_MAX};

/// The sections of any number of filesystems, in the order of their numbers.
#[derive(Default)]
pub struct Tree {
    pub inodes: Vec<MemoryInodes>,
    pub names: Vec<MemoryNames>,
    pub attributes: Vec<MemoryAttributes>,
}

impl Tree {
    /// The sections with the inodes of the filesystem `number`.
    pub fn inodes_of(&self, number: u32) -> &[MemoryInodes] {
        part_of(&self.inodes, number, |section| section.filesystem)
    }

    pub(super) fn names_of(&self, number: u32) -> &[MemoryNames] {
        part_of(&self.names, number, |section| section.filesystem)
    }

    pub(super) fn attributes_of(&self, number: u32) -> &[MemoryAttributes] {
        part_of(&self.attributes, number, |section| section.filesystem)
    }
}

fn part_of<T>(sections: &[T], number: u32, filesystem: impl Fn(&T) -> u32) -> &[T] {
    let first = sections.partition_point(|section| filesystem(section) < number);
    let from_there = &sections[first..];
    let count = from_there.partition_point(|section| filesystem(section) == number);
    &from_there[..count]
}

/// Who keeps the pages of files for the next kernel.
pub trait Keeper {
    /// The number of the object that is to have the pages of the regular file
    /// `file`. `has_pages` says whether it has any. A file without pages that
    /// nobody has mapped needs no object, which is 0.
    fn object_of(&mut self, file: &Arc<dyn Inode>, has_pages: bool) -> Result<u32>;

    /// Page `index` of `object`. They come in rising order.
    fn keep(&mut self, object: u32, index: u64, page: &Arc<Page>) -> Result<()>;
}

/// How many pages are taken from a file while it is locked.
const BATCH: usize = 64;

impl Tmpfs {
    /// Adds the filesystem to `tree` with the number `number`, which is larger
    /// than that of any other in there. `held` are inodes of it that somebody
    /// has open or in another way in use, whether or not they have a name.
    ///
    /// `EBUSY` if somebody is changing it.
    pub fn leave(
        &self,
        number: u32,
        held: &[Arc<dyn Inode>],
        tree: &mut Tree,
        keeper: &mut dyn Keeper,
    ) -> Result<MemoryFilesystem> {
        // Without `..`, as whoever adds a field has to see to it here.
        let Shared {
            name,
            synchrony,
            dev,
            uuid,
            next_ino,
            pages,
            inodes,
            usual_limit,
            // Of this kernel.
            host: _,
            name_lock: _,
            // Those that are marked so.
            handed_out: _,
        } = &*self.shared;
        let Options {
            perm,
            uid,
            gid,
            noswap,
            huge,
        } = self.options;
        let limit = |room: &Room, one: u64| {
            let most = room.limit() / one;
            let is_usual = most == *usual_limit;
            Limit { most, is_usual }
        };
        let filesystem = MemoryFilesystem {
            number,
            kind: bytes_of(name.as_bytes())?,
            device: dev.encode(),
            uuid: *uuid,
            root: self.root.ino,
            next_inode: next_ino.load(Ordering::Relaxed),
            pages: limit(pages, 1),
            inodes: limit(inodes, INODE_SIZE),
            mode: perm,
            user: uid,
            group: gid,
            is_never_swapped: noswap,
            synchrony: synchrony.get(),
            huge: huge.map(|Huge { most, least }| HugePages { most, least }),
        };
        let mut inodes = Batches::new();
        let mut names = Batches::new();
        let mut attributes = Batches::new();
        for node in self.nodes(held)? {
            node.leave_names(&mut names)?;
            node.leave_attributes(&mut attributes)?;
            let object = node.leave_pages(keeper)?;
            let inode = node.leave(object)?;
            let lists = inode.access.0.len() + inode.default_access.0.len();
            let target = match &inode.node {
                MemoryNode::Link(target) => target.0.len(),
                _ => 0,
            };
            inodes.add(lists + target, inode)?;
        }
        for inodes in inodes.full {
            let filesystem = number;
            push(&mut tree.inodes, MemoryInodes { filesystem, inodes })?;
        }
        for names in names.full {
            let filesystem = number;
            push(&mut tree.names, MemoryNames { filesystem, names })?;
        }
        for attributes in attributes.full {
            let filesystem = number;
            let section = MemoryAttributes {
                filesystem,
                attributes,
            };
            push(&mut tree.attributes, section)?;
        }
        Ok(filesystem)
    }

    /// Everything that has a name or is among `held`, in the order of the
    /// inode numbers.
    fn nodes(&self, held: &[Arc<dyn Inode>]) -> Result<Vec<Arc<Node>>> {
        let mut nodes = Vec::new();
        push(&mut nodes, self.root.clone())?;
        let mut next = 0;
        while let Some(node) = nodes.get(next).cloned() {
            next += 1;
            node.children(&mut nodes)?;
        }
        for inode in held {
            push(&mut nodes, self.root.downcast(inode)?)?;
        }
        // The last name of a file may have been in a directory that is gone
        // but for somebody who has it.
        let mut next = 0;
        while let Some(node) = nodes.get(next) {
            next += 1;
            let above = node.state.lock().above.upgrade();
            if let Some(above) = above.filter(|above| above.state.lock().nlink == 0) {
                push(&mut nodes, above)?;
            }
        }
        sort_by_key(&mut nodes, |node| node.ino);
        nodes.dedup_by_key(|node| node.ino);
        Ok(nodes)
    }
}

impl Node {
    /// Adds what is in the directory to `nodes`.
    fn children(&self, nodes: &mut Vec<Arc<Node>>) -> Result<()> {
        let mut more = 0;
        loop {
            nodes.try_reserve(more).map_err(|_| Errno::ENOMEM)?;
            let state = self.state.lock();
            let Body::Directory(directory) = &state.body else {
                return Ok(());
            };
            more = directory.entries.len();
            if more <= nodes.capacity() - nodes.len() {
                nodes.extend(directory.entries.values().map(|entry| entry.node.clone()));
                return Ok(());
            }
        }
    }

    fn leave_names(&self, names: &mut Batches<MemoryName>) -> Result<()> {
        let _entries = self.entries.try_lock().ok_or(Errno::EBUSY)?;
        if self.file_type != FileType::Directory {
            return Ok(());
        }
        let mut copy = crate::room(NAME_MAX)?;
        let mut next = 0;
        loop {
            copy.clear();
            let (cookie, inode) = {
                let state = self.state.lock();
                let Body::Directory(directory) = &state.body else {
                    return Ok(());
                };
                let Some((&cookie, entry)) = directory.entries.range(next..).next() else {
                    return Ok(());
                };
                copy.extend_from_slice(&entry.name);
                (cookie, entry.node.ino)
            };
            let name = MemoryName {
                directory: self.ino,
                cookie,
                name: bytes_of(&copy)?,
                inode,
            };
            names.add(copy.len(), name)?;
            next = cookie + 1;
        }
    }

    fn leave_attributes(&self, attributes: &mut Batches<MemoryAttribute>) -> Result<()> {
        let mut at = 0;
        let mut sizes = (0, 0);
        loop {
            let mut name = crate::room(sizes.0)?;
            let mut value = crate::room(sizes.1)?;
            {
                let state = self.state.lock();
                let Some((its, has)) = state.xattrs.iter().nth(at) else {
                    return Ok(());
                };
                if (its.len(), has.len()) != sizes {
                    sizes = (its.len(), has.len());
                    continue;
                }
                name.extend_from_slice(its);
                value.extend_from_slice(has);
            }
            let attribute = MemoryAttribute {
                inode: self.ino,
                name: Bytes(name),
                value: Bytes(value),
            };
            attributes.add(sizes.0 + sizes.1, attribute)?;
            at += 1;
        }
    }

    /// Has `keeper` keep all pages of a regular file, also those after its
    /// end that `fallocate` put there. Returns the number of their object.
    fn leave_pages(self: &Arc<Self>, keeper: &mut dyn Keeper) -> Result<u32> {
        if self.file_type != FileType::Regular {
            return Ok(0);
        }
        let _writer = self.writer.try_lock().ok_or(Errno::EBUSY)?;
        let mut pages = Vec::new();
        pages.try_reserve(BATCH).map_err(|_| Errno::ENOMEM)?;
        self.pages_from(0, &mut pages);
        let file: Arc<dyn Inode> = self.clone();
        let object = keeper.object_of(&file, !pages.is_empty())?;
        if object == 0 && !pages.is_empty() {
            return Err(Errno::EIO);
        }
        while let Some((last, _)) = pages.last() {
            let next = last + 1;
            for (index, page) in pages.drain(..) {
                keeper.keep(object, index, &page)?;
            }
            self.pages_from(next, &mut pages);
        }
        Ok(object)
    }

    /// Fills `pages`, which is empty, with those that the file has from page
    /// `from` on, as far as there is room.
    fn pages_from(&self, from: u64, pages: &mut Vec<(u64, Arc<Page>)>) {
        if let Body::Regular(data) = &self.state.lock().body {
            let some = data.pages.range(from..u64::MAX).take(BATCH);
            pages.extend(some.map(|(index, page)| (index, page.clone())));
        }
    }

    /// The inode, whose pages `object` has.
    fn leave(&self, object: u32) -> Result<MemoryInode> {
        let Node {
            birth,
            this: _,
            ino,
            file_type,
            fs: _,
            // Nobody holds them.
            writer: _,
            entries: _,
            state,
            // Found again with the next access.
            read_until: _,
            // Of open files and mappings, which count themselves again.
            usage: _,
            handed_out,
            // What this kernel knows of it.
            known: _,
            tag: _,
        } = self;
        let state = state.lock();
        let State {
            flags,
            perm,
            nlink,
            linkable,
            above,
            uid,
            gid,
            atime,
            mtime,
            ctime,
            // Programs of the next kernel may have seen any.
            shown: _,
            // In a section of their own.
            xattrs: _,
            acls,
            body,
        } = &*state;
        let node = match body {
            Body::Regular(data) => MemoryNode::File(MemoryFile {
                len: data.size,
                seals: data.seals.0,
                object,
            }),
            Body::Directory(directory) => MemoryNode::Directory(directory.next_cookie),
            Body::Symlink(target) => MemoryNode::Link(bytes_of(target)?),
            Body::Device(dev) => match file_type {
                FileType::CharDevice => MemoryNode::CharDevice(dev.encode()),
                _ => MemoryNode::BlockDevice(dev.encode()),
            },
            Body::Special => match file_type {
                FileType::Fifo => MemoryNode::Fifo,
                _ => MemoryNode::Socket,
            },
        };
        let acls = [acls.access.clone(), acls.default.clone()];
        let inode = MemoryInode {
            inode: *ino,
            node,
            mode: *perm,
            user: *uid,
            group: *gid,
            links: *nlink,
            is_linkable: *linkable,
            above: above.upgrade().map_or(0, |above| above.ino),
            born: time_of(*birth),
            accessed: time_of(*atime),
            modified: time_of(*mtime),
            changed: time_of(*ctime),
            flags: *flags,
            is_handed_out: handed_out.load(Ordering::Relaxed),
            access: Bytes::default(),
            default_access: Bytes::default(),
        };
        drop(state);
        let list = |acl: Option<Arc<Acl>>| {
            Bytes(acl.map_or(Vec::new(), |acl| acl.to_xattr(|_, id| Some(id))))
        };
        let [access, default_access] = acls.map(list);
        Ok(MemoryInode {
            access,
            default_access,
            ..inode
        })
    }
}

fn time_of(time: Timespec) -> FileTime {
    FileTime {
        seconds: time.tv_sec,
        nanos: time.tv_nsec as u32,
    }
}

/// Lists of which each fits in a section.
struct Batches<T> {
    full: Vec<Vec<T>>,
    /// About how many bytes the last one takes.
    len: usize,
}

impl<T> Batches<T> {
    const fn new() -> Self {
        Self {
            full: Vec::new(),
            len: 0,
        }
    }

    /// Adds `item`, which has `bytes` bytes that are not in all of its kind.
    fn add(&mut self, bytes: usize, item: T) -> Result<()> {
        /// More than any item takes besides those.
        const AROUND: usize = 256;
        /// Far from what a section takes, as the bytes are not counted.
        const MOST: usize = MOST_BYTES / 2;
        let len = AROUND + bytes;
        if self.full.is_empty() || self.len + len > MOST {
            push(&mut self.full, Vec::new())?;
            self.len = 0;
        }
        self.len += len;
        let last = self.full.last_mut().ok_or(Errno::EIO)?;
        push(last, item)
    }
}

fn push<T>(list: &mut Vec<T>, item: T) -> Result<()> {
    list.try_reserve(1).map_err(|_| Errno::ENOMEM)?;
    list.push(item);
    Ok(())
}

fn bytes_of(bytes: &[u8]) -> Result<Bytes> {
    let mut copy = Vec::new();
    copy.try_reserve_exact(bytes.len())
        .map_err(|_| Errno::ENOMEM)?;
    copy.extend_from_slice(bytes);
    Ok(Bytes(copy))
}
