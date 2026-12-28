//! A tmpfs of the last kernel, built again from what that one left.

use alloc::{
    collections::BTreeMap,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{iter, sync::atomic::AtomicU64};

use abi::{Seals, Timespec};
use handover::{
    parts::{FileTime, HugePages, MemoryAttributes, MemoryFilesystem, MemoryInode, MemoryNode},
    Why,
};
use lock::Mutex;

use super::{
    default_limit, leave::Tree, Body, Data, Directory, Entry, Huge, Node, Options, Room, Shared,
    State, Target, Tmpfs, INODE_SIZE, MAX_FILE_SIZE,
};
use crate::{Acl, Acls, Dev, Errno, FileType, Host, Inode, NameLock, Page, Synchrony, Xattrs};

/// A filesystem whose files do not have their pages yet.
pub struct Arrived {
    fs: Arc<Tmpfs>,
    /// All inodes in the order of their numbers. Those without a name are gone
    /// with this, unless somebody took them.
    nodes: Vec<Arc<Node>>,
}

const NO_ATTRIBUTE: Why = Why::Value("an attribute that no file has");

/// Fails unless this kernel has filesystems of the kind of `left`.
pub fn check(left: &MemoryFilesystem) -> Result<(), Why> {
    kind_of(left).map(drop)
}

/// Fails unless there can be a file like `left`.
pub fn check_inode(left: &MemoryInode) -> Result<(), Why> {
    check_len(left)?;
    let lists = [&left.access, &left.default_access];
    lists
        .into_iter()
        .try_for_each(|list| acl_of(&list.0).map(drop))
}

/// Fails unless the files can have the attributes `left`, which are in the order
/// of the files. This takes no memory.
pub fn check_attributes(left: &[MemoryAttributes]) -> Result<(), Why> {
    let all = left.iter().flat_map(|section| {
        let own = section.attributes.iter();
        own.map(|one| ((section.filesystem, one.inode), one))
    });
    let mut all = all.peekable();
    while let Some(&(file, _)) = all.peek() {
        let own = iter::from_fn(|| all.next_if(|(of, _)| *of == file));
        let own = own.map(|(_, one)| (&one.name.0[..], &one.value.0[..]));
        Xattrs::check(own).map_err(|_| NO_ATTRIBUTE)?;
    }
    Ok(())
}

fn kind_of(left: &MemoryFilesystem) -> Result<&'static str, Why> {
    let kinds = ["tmpfs", "ramfs", "devtmpfs", "hugetlbfs"];
    let name = kinds
        .into_iter()
        .find(|name| name.as_bytes() == left.kind.0);
    name.ok_or(Why::Value("no such kind of filesystem"))
}

fn check_len(left: &MemoryInode) -> Result<(), Why> {
    match &left.node {
        MemoryNode::File(file) if file.len > MAX_FILE_SIZE => {
            Err(Why::Value("a file longer than any may be"))
        }
        _ => Ok(()),
    }
}

fn acl_of(value: &[u8]) -> Result<Option<Acl>, Why> {
    match value {
        [] => Ok(None),
        value => match Acl::from_xattr(value) {
            Ok(Some(acl)) => Ok(Some(acl)),
            Err(Errno::ENOMEM) => Err(Why::NoMemory),
            _ => Err(Why::Value("an access list that is none")),
        },
    }
}

impl Arrived {
    /// The filesystem with the number `number` of the record, whose inodes,
    /// names and attributes are in `tree`.
    pub fn build(
        filesystem: &MemoryFilesystem,
        tree: &Tree,
        host: Arc<dyn Host>,
    ) -> Result<Arrived, Why> {
        let MemoryFilesystem {
            number,
            kind: _,
            device,
            uuid,
            root,
            next_inode,
            pages,
            inodes,
            mode,
            user,
            group,
            is_never_swapped,
            synchrony,
            huge,
        } = filesystem;
        // The memory may have another size for this kernel. Who uses the
        // filesystem sees no change of it.
        let mut limits = [pages, inodes].into_iter();
        let usual = limits.find(|limit| limit.is_usual);
        let usual_limit = usual.map_or_else(|| default_limit(&*host), |limit| limit.most);
        let shared = Arc::new(Shared {
            name: kind_of(filesystem)?,
            synchrony: Synchrony::default(),
            dev: Dev::decode(*device),
            uuid: *uuid,
            next_ino: AtomicU64::new(*next_inode),
            name_lock: NameLock::new(),
            pages: Room::new(pages.most),
            inodes: Room::new(inodes.most.saturating_mul(INODE_SIZE)),
            usual_limit,
            handed_out: Mutex::new(BTreeMap::new()),
            host,
        });
        shared.synchrony.mounted(*synchrony);
        let mut nodes = Vec::new();
        let sections = tree.inodes_of(*number);
        let count = sections.iter().map(|section| section.inodes.len()).sum();
        nodes.try_reserve_exact(count).map_err(|_| Why::NoMemory)?;
        for inode in sections.iter().flat_map(|section| &section.inodes) {
            nodes.push(Node::left(&shared, inode)?);
        }
        let find = |ino: u64| find(&nodes, ino).ok_or(Why::Value("no such inode"));

        for inode in sections.iter().flat_map(|section| &section.inodes) {
            if inode.above != 0 {
                find(inode.inode)?.state.lock().above = find(inode.above)?.this.clone();
            }
        }
        let names = tree.names_of(*number).iter();
        for name in names.flat_map(|section| &section.names) {
            let node = find(name.inode)?.clone();
            let directory = find(name.directory)?;
            let is_new = directory.with_dir(|dir| dir.put(name.cookie, &name.name.0, node));
            if is_new != Ok(true) {
                return Err(Why::Value("a name that is there twice"));
            }
        }
        let attributes = tree.attributes_of(*number).iter();
        for attribute in attributes.flat_map(|section| &section.attributes) {
            let mut state = find(attribute.inode)?.state.lock();
            let before = state.xattrs.room();
            let set = state.xattrs.set(&attribute.name.0, &attribute.value.0, 0);
            set.map_err(|_| NO_ATTRIBUTE)?;
            shared.inodes.add(state.xattrs.room() - before);
        }
        let root = find(*root)?.clone();
        let options = Options {
            perm: *mode,
            uid: *user,
            gid: *group,
            noswap: *is_never_swapped,
            huge: huge
                .as_ref()
                .map(|&HugePages { most, least }| Huge { most, least }),
        };
        Ok(Arrived {
            fs: Arc::new(Tmpfs {
                shared,
                root,
                options,
            }),
            nodes,
        })
    }

    pub fn filesystem(&self) -> &Arc<Tmpfs> {
        &self.fs
    }

    /// The inode with the number `ino`, whether or not it has a name.
    pub fn inode(&self, ino: u64) -> Option<Arc<dyn Inode>> {
        find(&self.nodes, ino).map(|node| node.clone() as _)
    }

    /// Gives page `index` of the file `ino` its bytes. Returns whether there
    /// is such a file without that page. The host does not hear of the page.
    pub fn give(&self, ino: u64, index: u64, page: Page) -> bool {
        let Some(node) = find(&self.nodes, ino) else {
            return false;
        };
        let mut state = node.state.lock();
        match &mut state.body {
            Body::Regular(data) if data.pages.get(index).is_none() => {
                self.fs.shared.pages.add(1);
                data.pages.add_counted(index, page);
                true
            }
            _ => false,
        }
    }
}

fn find(nodes: &[Arc<Node>], ino: u64) -> Option<&Arc<Node>> {
    let at = nodes.binary_search_by_key(&ino, |node| node.ino).ok()?;
    nodes.get(at)
}

impl Node {
    /// The inode as the last kernel left it, but for what is said of it
    /// elsewhere: its names, the directory above, its pages and attributes.
    fn left(fs: &Arc<Shared>, inode: &MemoryInode) -> Result<Arc<Node>, Why> {
        let MemoryInode {
            inode: ino,
            node,
            mode,
            user,
            group,
            links,
            is_linkable,
            above: _,
            born,
            accessed,
            modified,
            changed,
            flags,
            is_handed_out,
            access,
            default_access,
        } = inode;
        check_len(inode)?;
        let acls = Acls {
            access: acl_of(&access.0)?.map(Arc::new),
            default: acl_of(&default_access.0)?.map(Arc::new),
        };
        let (file_type, body) = match node {
            MemoryNode::File(file) => {
                let data = Data {
                    size: file.len,
                    seals: Seals(file.seals),
                    ..Data::new(fs)
                };
                (FileType::Regular, Body::Regular(data))
            }
            MemoryNode::Directory(next_cookie) => {
                let directory = Directory {
                    next_cookie: *next_cookie,
                    ..Directory::default()
                };
                (FileType::Directory, Body::Directory(directory))
            }
            MemoryNode::Link(target) => (
                FileType::Symlink,
                Body::Symlink(Target::left(fs, &target.0)),
            ),
            MemoryNode::CharDevice(dev) => (FileType::CharDevice, Body::Device(Dev::decode(*dev))),
            MemoryNode::BlockDevice(dev) => {
                (FileType::BlockDevice, Body::Device(Dev::decode(*dev)))
            }
            MemoryNode::Fifo => (FileType::Fifo, Body::Special),
            MemoryNode::Socket => (FileType::Socket, Body::Special),
        };
        // Each name but the first counts as an inode of its own, which for a
        // directory are not its links.
        let names = match file_type {
            FileType::Directory => 1,
            _ => u64::from(*links).max(1),
        };
        fs.inodes.add(names * INODE_SIZE);
        let state = State {
            flags: *flags,
            perm: *mode,
            nlink: *links,
            linkable: *is_linkable,
            above: Weak::new(),
            uid: *user,
            gid: *group,
            atime: time_of(accessed),
            mtime: time_of(modified),
            ctime: time_of(changed),
            shown: Some(time_of(changed)),
            xattrs: Xattrs::new(),
            acls,
            body,
        };
        let node = Node::with(fs, *ino, time_of(born), file_type, state);
        if *is_handed_out {
            node.hand_out();
        }
        Ok(node)
    }
}

impl Directory {
    /// Adds a name at its place. Returns whether neither was there.
    fn put(&mut self, cookie: u64, name: &[u8], node: Arc<Node>) -> bool {
        let name = name.to_vec();
        let is_new = self.cookies.insert(name.clone(), cookie).is_none();
        is_new && self.entries.insert(cookie, Entry { name, node }).is_none()
    }
}

fn time_of(time: &FileTime) -> Timespec {
    Timespec {
        tv_sec: time.seconds,
        tv_nsec: time.nanos.into(),
    }
}
