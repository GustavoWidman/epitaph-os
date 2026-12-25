//! A tmpfs of the last kernel, built again from what that one left.

use alloc::{
    collections::BTreeMap,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::sync::atomic::AtomicU64;

use abi::{Seals, Timespec};
use handover::parts::{FileTime, HugePages, MemoryFilesystem, MemoryInode, MemoryNode};
use lock::Mutex;

use super::{
    default_limit, leave::Tree, Body, Data, Directory, Entry, Huge, Node, Options, Room, Shared,
    State, Target, Tmpfs, INODE_SIZE, MAX_FILE_SIZE,
};
use crate::{Acl, Acls, Dev, FileType, Host, Inode, NameLock, Page, Synchrony, Xattrs};

/// A filesystem whose files do not have their pages yet.
pub struct Arrived {
    fs: Arc<Tmpfs>,
    /// All inodes in the order of their numbers. Those without a name are gone
    /// with this, unless somebody took them.
    nodes: Vec<Arc<Node>>,
}

/// Why a filesystem is not built, though the record passed its checks.
type Refused = &'static str;

impl Arrived {
    /// The filesystem with the number `number` of the record, whose inodes,
    /// names and attributes are in `tree`.
    pub fn build(
        filesystem: &MemoryFilesystem,
        tree: &Tree,
        host: Arc<dyn Host>,
    ) -> Result<Arrived, Refused> {
        let MemoryFilesystem {
            number,
            kind,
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
        let kinds = ["tmpfs", "ramfs", "devtmpfs", "hugetlbfs"];
        let name = kinds.into_iter().find(|name| name.as_bytes() == kind.0);
        // The memory may have another size for this kernel. Who uses the
        // filesystem sees no change of it.
        let mut limits = [pages, inodes].into_iter();
        let usual = limits.find(|limit| limit.is_usual);
        let usual_limit = usual.map_or_else(|| default_limit(&*host), |limit| limit.most);
        let shared = Arc::new(Shared {
            name: name.ok_or("no such kind of filesystem")?,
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
        let sections = || tree.inodes.iter().filter(|at| at.filesystem == *number);
        let count = sections().map(|section| section.inodes.len()).sum();
        nodes.try_reserve_exact(count).map_err(|_| "no memory")?;
        for inode in sections().flat_map(|section| &section.inodes) {
            nodes.push(Node::left(&shared, inode)?);
        }
        let find = |ino: u64| find(&nodes, ino).ok_or("no such inode");

        for inode in sections().flat_map(|section| &section.inodes) {
            if inode.above != 0 {
                find(inode.inode)?.state.lock().above = find(inode.above)?.this.clone();
            }
        }
        let names = tree.names.iter().filter(|at| at.filesystem == *number);
        for name in names.flat_map(|section| &section.names) {
            let node = find(name.inode)?.clone();
            let directory = find(name.directory)?;
            let is_new = directory.with_dir(|dir| dir.put(name.cookie, &name.name.0, node));
            if is_new != Ok(true) {
                return Err("a name that is there twice");
            }
        }
        let attributes = tree.attributes.iter().filter(|at| at.filesystem == *number);
        for attribute in attributes.flat_map(|section| &section.attributes) {
            let mut state = find(attribute.inode)?.state.lock();
            let before = state.xattrs.room();
            let set = state.xattrs.set(&attribute.name.0, &attribute.value.0, 0);
            set.map_err(|_| "an attribute that no file has")?;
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
    fn left(fs: &Arc<Shared>, inode: &MemoryInode) -> Result<Arc<Node>, Refused> {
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
        let (file_type, body) = match node {
            MemoryNode::File(file) => {
                if file.len > MAX_FILE_SIZE {
                    return Err("a file longer than any may be");
                }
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
        let list = |value: &[u8]| match value {
            [] => Ok(None),
            value => match Acl::from_xattr(value) {
                Ok(Some(acl)) => Ok(Some(Arc::new(acl))),
                _ => Err("an access list that is none"),
            },
        };
        let acls = Acls {
            access: list(&access.0)?,
            default: list(&default_access.0)?,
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
