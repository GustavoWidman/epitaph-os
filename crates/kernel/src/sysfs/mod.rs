//! sysfs: every device of the machine and every interface of the network
//! namespace a mount was made in has a directory, under that of what it is
//! on, with files that tell of it and change it. `bus`, `class`, `block` and
//! `dev` find them again by links.
//!
//! A directory is worked out at each lookup. Each opening of a file keeps
//! what it said when the reading began, through the read that finds EOF.

mod block;
pub mod device;
pub mod file;
mod machine;
mod net;
mod usb;

use alloc::{collections::BTreeMap, format, string::String, sync::Arc, vec::Vec};
use core::any::Any;

use abi::{Errno, Timespec};
use places::At;
use vfs::{
    notify::Identity, Access, Dev, DirEntry, FileOps, FileSystem, FileType, Inode, Metadata,
    NameLock, NewNode, NodeKind, OpenFile, PollEvents, RenameMode, Result, SetAttr, WriteAt,
};

use crate::{
    device::{all, Device, What},
    fs::{
        text::Text,
        written::{Arriving, Left, Written},
    },
    namespace::Net,
    netdev::Link,
    terminal::vt::Foreground,
};
use file::Files;

/// That of the first network namespace; each other has its own.
const SYS_DEV: Dev = Dev::new(0, 5);

/// A mount of sysfs.
pub struct SysFs {
    root: Arc<Node>,
}

impl SysFs {
    /// One with the interfaces of `net`.
    pub fn new(net: &Net) -> Arc<SysFs> {
        let dev = match *net == Net::INITIAL {
            true => SYS_DEV,
            false => crate::fs::next_dev(),
        };
        SysFs::arrived(net, dev)
    }

    /// The one of `net` that had the device number `dev` under the last kernel.
    pub fn arrived(net: &Net, dev: Dev) -> Arc<SysFs> {
        let net = net.clone();
        let root = Arc::new(Node {
            tree: Arc::new(Tree { net, dev }),
            thing: Thing::Machine,
            path: String::new(),
            content: Content::Dir,
        });
        Arc::new(SysFs { root })
    }

    /// The namespace whose interfaces it has, which it does not keep.
    pub fn net(&self) -> &Net {
        &self.root.tree.net
    }
}

impl FileSystem for SysFs {
    fn root(&self) -> Arc<dyn Inode> {
        self.root.clone()
    }

    fn name_lock(&self) -> Option<&NameLock> {
        None
    }

    fn dev(&self) -> Dev {
        self.root.tree.dev
    }

    fn name(&self) -> &'static str {
        "sysfs"
    }
}

/// What every node of a mount shares.
struct Tree {
    net: Net,
    dev: Dev,
}

/// What a directory and those in it tell of.
#[derive(Clone)]
enum Thing {
    /// No one device: the directories above those of devices, and the ones
    /// that find them again.
    Machine,
    Device(Arc<Device>),
    /// An interface, by its index.
    Interface(u32),
}

#[derive(Clone)]
enum Content {
    Dir,
    /// The path from the root of what the link leads to.
    Link(String),
    File {
        perm: u32,
        size: u64,
    },
}

/// What [`Node::entries`] finds.
struct Entries<'a> {
    tree: &'a Arc<Tree>,
    /// The only name that somebody asks for, if not for all.
    wanted: Option<&'a str>,
    all: BTreeMap<String, Node>,
}

impl Entries<'_> {
    /// Several may be of one name, of which the first counts.
    fn add(&mut self, name: &str, thing: &Thing, path: String, content: Content) {
        self.all.entry(name.into()).or_insert_with(|| Node {
            tree: self.tree.clone(),
            thing: thing.clone(),
            path,
            content,
        });
    }

    fn wants(&self, name: &str) -> bool {
        self.wanted.is_none_or(|wanted| wanted == name)
    }

    /// The first of a name is all that a lookup asks for.
    fn is_done(&self) -> bool {
        self.wanted.is_some() && !self.all.is_empty()
    }
}

#[derive(Clone)]
pub struct Node {
    tree: Arc<Tree>,
    thing: Thing,
    /// From the directory of the thing; from the root, of none.
    path: String,
    content: Content,
}

/// The entry of the directory `at` that is `path` or that leads there, and
/// whether it is `path` itself; `None` for a path that is not in `at`.
fn entry_towards<'a>(at: &str, path: &'a str) -> Option<(&'a str, bool)> {
    let rest = match at {
        "" => path,
        _ => path.strip_prefix(at)?.strip_prefix('/')?,
    };
    match rest.split_once('/') {
        Some((next, _)) => Some((next, false)),
        None => (!rest.is_empty()).then_some((rest, true)),
    }
}

/// The path `name` from the directory `at`, either of which may be empty.
fn join(at: &str, name: &str) -> String {
    match (at, name) {
        ("", path) | (path, "") => path.into(),
        _ => format!("{at}/{name}"),
    }
}

/// The directory of `path` and the name of it there.
fn split(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}

/// What a link in the directory `from` says to lead to `to`.
fn relative(from: &str, to: &str) -> String {
    let parts = |path: &str| path.split('/').filter(|part| !part.is_empty()).count();
    // The last part of what it leads to is named even from in there.
    let shared = split(to)
        .0
        .split('/')
        .zip(from.split('/'))
        .take_while(|(a, b)| a == b && !a.is_empty())
        .count();
    let up = "../".repeat(parts(from) - shared);
    let down = to.split('/').skip(shared).collect::<Vec<_>>().join("/");
    up + &down
}

/// A number for an entry called `name` that depends on no other entry, above
/// 0 and with room to add to it.
fn hash(name: &str) -> u64 {
    let bytes = name.bytes();
    let hash = bytes.fold(0xcbf2_9ce4_8422_2325, |hash: u64, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3)
    });
    (hash >> 2).max(1)
}

impl Node {
    /// The directory of the thing, from the root.
    fn place(&self) -> Result<String> {
        Ok(match &self.thing {
            Thing::Machine => String::new(),
            Thing::Device(device) => device.path.clone(),
            Thing::Interface(index) => self.link(*index)?.interface.path().into(),
        })
    }

    fn link(&self, index: u32) -> Result<Link> {
        let config = self.tree.net.config();
        config.link(index).cloned().ok_or(Errno::ENODEV)
    }

    /// Calls `then` with the files about the thing.
    fn with_files<R>(&self, at: &str, then: impl FnOnce(&[&dyn Files]) -> R) -> Result<R> {
        Ok(match &self.thing {
            Thing::Machine => machine::with_files(at, then),
            Thing::Device(device) => device::with_files(device, then),
            Thing::Interface(index) => net::with_files(&self.link(*index)?, then),
        })
    }

    /// Asks the files of its directory for what it is.
    fn with_file<R>(&self, ask: impl Fn(&dyn Files, &str) -> Option<Result<R>>) -> Result<R> {
        if !matches!(self.content, Content::File { .. }) {
            return Err(Errno::EISDIR);
        }
        let (at, name) = split(&self.path);
        self.with_files(at, |files| {
            let mut here = files.iter().filter(|files| files.directory() == at);
            here.find_map(|files| ask(*files, name))
                .unwrap_or(Err(Errno::ENODEV))
        })?
    }

    fn bytes(&self) -> Result<Vec<u8>> {
        self.with_file(|files, name| files.read(name))
    }

    /// What there is in the directory by name, or only what is called
    /// `wanted`.
    fn entries(&self, wanted: Option<&str>) -> Result<BTreeMap<String, Node>> {
        if !matches!(self.content, Content::Dir) {
            return Err(Errno::ENOTDIR);
        }
        let mut entries = Entries {
            tree: &self.tree,
            wanted,
            all: BTreeMap::new(),
        };
        self.add_files(&mut entries)?;
        if !entries.is_done() {
            self.add_links(&mut entries)?;
        }
        let has_devices = matches!(self.thing, Thing::Machine) || self.path.is_empty();
        if !entries.is_done() && has_devices {
            self.add_devices(&mut entries)?;
        }
        Ok(entries.all)
    }

    /// Adds the files to `entries`, and the directories on the way to some.
    /// Like the other two it is never inlined, as each needs much of the stack.
    #[inline(never)]
    fn add_files(&self, entries: &mut Entries<'_>) -> Result<()> {
        let at = &self.path[..];
        self.with_files(at, |files| {
            for files in files {
                if entries.is_done() {
                    break;
                }
                if files.directory() == at {
                    let wanted = entries.wanted;
                    let mut file = |name: &str, perm, size| {
                        let content = Content::File { perm, size };
                        entries.add(name, &self.thing, join(at, name), content);
                    };
                    match wanted {
                        None => files.list(&mut file),
                        Some(name) => {
                            if let Some((perm, size)) = files.stat(name) {
                                file(name, perm, size);
                            }
                        }
                    }
                } else if let Some((name, _)) = entry_towards(at, files.directory()) {
                    if entries.wants(name) {
                        entries.add(name, &self.thing, join(at, name), Content::Dir);
                    }
                }
            }
        })
    }

    /// Adds the links to `entries`, and the directories without files.
    #[inline(never)]
    fn add_links(&self, entries: &mut Entries<'_>) -> Result<()> {
        let at = &self.path[..];
        let (links, directories) = match &self.thing {
            Thing::Machine => (
                machine::links(at, entries.wanted, &self.tree.net),
                machine::directories(at),
            ),
            Thing::Device(device) => (device::links(device, at), Vec::new()),
            Thing::Interface(index) => {
                let link = self.link(*index)?;
                (net::links(&link, at), net::directories(&link, at))
            }
        };
        for (name, to) in links {
            if entries.wants(&name) {
                entries.add(&name, &self.thing, join(at, &name), Content::Link(to));
            }
        }
        for name in directories {
            if entries.wants(&name) {
                entries.add(&name, &self.thing, join(at, &name), Content::Dir);
            }
        }
        Ok(())
    }

    /// Adds the devices below to `entries`, and the directories on the way to
    /// others.
    #[inline(never)]
    fn add_devices(&self, entries: &mut Entries<'_>) -> Result<()> {
        let here = join(&self.place()?, &self.path);
        if !here.is_empty() && !here.starts_with("devices") {
            return Ok(());
        }
        let wanted = entries.wanted;
        let mut ways = Vec::new();
        let mut below = |name: &str, thing: Option<Thing>| match thing {
            Some(thing) => entries.add(name, &thing, String::new(), Content::Dir),
            None if ways.last().is_some_and(|last| last == name) => {}
            None => ways.push(String::from(name)),
        };
        let devices = all();
        let config = self.tree.net.config();
        let device = |device: &Arc<Device>| Thing::Device(device.clone());
        let interface = |link: &Link| Thing::Interface(link.index());
        if let Some(name) = wanted {
            let path = join(&here, name);
            match devices.at(&path) {
                At::Thing(at) => below(name, Some(device(at))),
                At::Way => below(name, None),
                At::Nothing => {}
            }
            for link in config.links.iter() {
                match entry_towards(&here, link.interface.path()) {
                    Some((next, is_there)) if next == name => {
                        below(name, is_there.then(|| interface(link)));
                    }
                    _ => {}
                }
            }
        } else {
            for (name, at) in devices.list(&here) {
                below(name, at.map(device));
            }
            for link in config.links.iter() {
                if let Some((name, is_there)) = entry_towards(&here, link.interface.path()) {
                    below(name, is_there.then(|| interface(link)));
                }
            }
        }
        for name in ways {
            entries.add(&name, &Thing::Machine, join(&here, &name), Content::Dir);
        }
        Ok(())
    }

    fn file_type(&self) -> FileType {
        match self.content {
            Content::Dir => FileType::Directory,
            Content::Link(_) => FileType::Symlink,
            Content::File { .. } => FileType::Regular,
        }
    }

    fn perm(&self) -> u32 {
        match self.content {
            Content::Dir => 0o755,
            Content::Link(_) => 0o777,
            Content::File { perm, .. } => perm,
        }
    }

    fn size(&self) -> u64 {
        match self.content {
            Content::File { size, .. } => size,
            _ => 0,
        }
    }

    /// The same for what is the same, even under another name.
    fn ino(&self) -> u64 {
        match &self.thing {
            Thing::Machine if self.path.is_empty() => 1,
            Thing::Machine => hash(&self.path),
            Thing::Device(device) => hash(&join(&device.path, &self.path)),
            Thing::Interface(index) => hash(&format!("{index}:{}", self.path)),
        }
    }
}

struct Opened {
    node: Node,
    text: Text,
}

/// What `file` is an opening of, if it is a file here.
pub fn written(file: &OpenFile) -> Option<Arc<dyn Written>> {
    let front = file.ops_as::<Foreground>().map(|it| it as _);
    front.or_else(|| file.ops_as::<Opened>().map(|it| it as _))
}

/// The file at `inode`, if it is one here.
pub fn node(inode: &Arc<dyn Inode>) -> Option<&Node> {
    let inode: &(dyn Any + Send + Sync) = &**inode;
    inode.downcast_ref()
}

impl Node {
    /// An opening of the file as it was under the last kernel.
    pub fn go_on(&self, arriving: Arriving<'_>) -> Arc<dyn FileOps> {
        if self.names_front() {
            return Arc::new(Foreground::go_on(arriving));
        }
        let Arriving {
            left,
            unread,
            opener,
            namespaces: _,
            groups: _,
            net: _,
            takes_none: _,
        } = arriving;
        Arc::new(Opened {
            node: self.clone(),
            text: Text::arrived(opener, left, unread),
        })
    }
}

impl Node {
    /// Whether it is `active` of tty0, which has the console in front.
    fn names_front(&self) -> bool {
        let Thing::Device(device) = &self.thing else {
            return false;
        };
        self.path == "active" && matches!(device.what, What::Virtual(0))
    }
}

impl Written for Opened {
    fn why_not_left(&self) -> Option<&'static str> {
        None
    }

    fn leave(&self) -> Result<Left> {
        Ok(Left {
            reading: self.text.leave()?,
            ..Left::default()
        })
    }
}

impl FileOps for Opened {
    fn size(&self) -> Option<u64> {
        Some(self.node.size())
    }

    fn read(&self, _: &OpenFile, buf: &mut [u8]) -> Result<usize> {
        self.read_at(0, buf)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        self.text.read_at(offset, buf, || self.node.bytes())
    }

    fn write(&self, _: &OpenFile, buf: &[u8]) -> Result<usize> {
        self.write_at(0, buf)
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize> {
        let (written, _) = self.node.write_at(WriteAt::Offset(offset), buf)?;
        if written != 0 {
            self.text.invalidate();
        }
        Ok(written)
    }

    fn poll(&self, _: &OpenFile) -> PollEvents {
        PollEvents::IN | PollEvents::OUT | PollEvents::RDNORM | PollEvents::WRNORM
    }
}

impl Inode for Node {
    fn open(&self, cred: &vfs::Cred) -> Result<Option<Arc<dyn FileOps>>> {
        if !matches!(self.content, Content::File { perm, .. } if perm & 0o444 != 0) {
            return Ok(None);
        }
        if self.names_front() {
            return Ok(Some(Arc::new(Foreground::open(cred))));
        }
        Ok(Some(Arc::new(Opened {
            node: self.clone(),
            text: Text::new(cred),
        })))
    }

    fn metadata(&self) -> Metadata {
        let (uid, gid) = match self.thing {
            Thing::Interface(_) => {
                let owner = &self.tree.net.origin.owner;
                (owner.global_uid(0), owner.global_gid(0))
            }
            _ => (None, None),
        };
        let start = Timespec::default();
        Metadata {
            ino: self.ino(),
            file_type: self.file_type(),
            perm: self.perm(),
            // Of a directory, that nobody counted those in it.
            nlink: 1,
            uid: uid.unwrap_or(0),
            gid: gid.unwrap_or(0),
            may_have_acl: false,
            is_decided_elsewhere: false,
            rdev: Dev::default(),
            size: self.size(),
            blocks: 0,
            atime: start,
            mtime: start,
            ctime: start,
        }
    }

    fn identity(&self) -> Identity {
        Identity(self.tree.dev.minor.into(), self.ino())
    }

    /// The bits hold for root.
    fn check_open(&self, access: Access) -> Result<()> {
        let needed = [(Access::READ, 0o444), (Access::WRITE, 0o222)];
        let lacks = |(way, bits)| access.contains(way) && self.perm() & bits == 0;
        match needed.into_iter().any(lacks) {
            true => Err(Errno::EACCES),
            false => Ok(()),
        }
    }

    /// Only the truncation of opening a file for writing, which changes
    /// nothing.
    fn setattr(&self, attr: &SetAttr) -> Result<()> {
        let truncation = SetAttr {
            size: attr.size,
            mtime: attr.mtime,
            ..SetAttr::default()
        };
        match self.perm() & 0o222 != 0 && *attr == truncation {
            true => Ok(()),
            false => Err(Errno::EPERM),
        }
    }

    /// An overlay can read its lower inode without opening it.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let text = self.bytes()?;
        let start = usize::try_from(offset).map_or(text.len(), |offset| offset.min(text.len()));
        let len = buf.len().min(text.len() - start);
        buf[..len].copy_from_slice(&text[start..start + len]);
        Ok(len)
    }

    fn write_at(&self, at: WriteAt, buf: &[u8]) -> Result<(usize, u64)> {
        if !buf.is_empty() {
            self.with_file(|files, name| files.write(name, buf))?;
        }
        let start = match at {
            WriteAt::Offset(offset) => offset,
            WriteAt::End => 0,
        };
        Ok((buf.len(), start + buf.len() as u64))
    }

    fn lookup(&self, name: &[u8]) -> Result<Arc<dyn Inode>> {
        let name = str::from_utf8(name).map_err(|_| Errno::ENOENT)?;
        let entries = self.entries(Some(name)).map_err(|err| match err {
            Errno::ENODEV => Errno::ENOENT,
            err => err,
        })?;
        let (_, node) = entries.into_iter().next().ok_or(Errno::ENOENT)?;
        Ok(Arc::new(node))
    }

    fn create(&self, _name: &[u8], new: NewNode<'_>) -> Result<Arc<dyn Inode>> {
        Err(match new.kind {
            NodeKind::Regular => Errno::EACCES,
            _ => Errno::EPERM,
        })
    }

    fn link(&self, _name: &[u8], _inode: &Arc<dyn Inode>) -> Result<()> {
        Err(Errno::EPERM)
    }

    fn unlink(&self, _name: &[u8]) -> Result<()> {
        Err(Errno::EPERM)
    }

    fn rmdir(&self, _name: &[u8]) -> Result<()> {
        Err(Errno::EPERM)
    }

    fn rename(
        &self,
        _old_name: &[u8],
        _new_dir: &Arc<dyn Inode>,
        _new_name: &[u8],
        _mode: RenameMode,
    ) -> Result<()> {
        Err(Errno::EPERM)
    }

    /// Entries come in the order of their hashes, so that one stays where it
    /// is while others come and go.
    fn readdir(&self, cookie: u64, emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> Result<()> {
        let entries = self.entries(None)?;
        let mut listed: Vec<(u64, &String, &Node)> = entries
            .iter()
            .map(|(name, node)| (hash(name), name, node))
            .filter(|(place, ..)| *place > cookie)
            .collect();
        listed.sort_unstable_by_key(|(place, ..)| *place);
        for (place, name, node) in listed {
            let more = emit(DirEntry {
                ino: node.ino(),
                file_type: Some(node.file_type()),
                name: name.as_bytes(),
                next: place,
            });
            if !more {
                break;
            }
        }
        Ok(())
    }

    fn readlink(&self) -> Result<Vec<u8>> {
        let Content::Link(to) = &self.content else {
            return Err(Errno::EINVAL);
        };
        let path = join(&self.place()?, &self.path);
        Ok(relative(split(&path).0, to).into_bytes())
    }
}
