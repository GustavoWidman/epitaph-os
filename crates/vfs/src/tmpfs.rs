//! A filesystem that lives in memory: the root filesystem and `/tmp`.
//!
//! Regular file data lives in [`Page`]s keyed by page index, so a file is
//! sparse and the kernel can map its pages. Directory entries carry a cookie
//! from a counter that only grows, which makes `readdir` resumable while the
//! directory changes.
//!
//! Locking: each node has a lock for what it is, and a second one that makes
//! those who write a file wait for each other while they copy. Who changes the
//! names in a directory holds its [`Inode::entries`], as the VFS sees to, so
//! what a call finds there stays while it locks one node at a time and never
//! two at once. A file may have names in several directories: each change of
//! its links looks at them and sets them in one hold of its lock.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::ops::Range;
use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};

use abi::{FallocFlags, Seals, Timespec};
use cred::{Cred, FILE_CAPS_XATTR};
use lock::{Mutex, MutexGuard};

pub use self::{
    arrive::{check, check_attributes, check_inode, Arrived},
    leave::{Keeper, Tree},
    options::ramfs_mode,
};
use self::{
    options::{Asked, INODE_SIZE},
    pages::{Pages, SOME},
    room::Room,
    target::Target,
};
use crate::flags::{STATX_ATTR_FLAGS, STATX_BTIME};
use crate::{
    xattr, AccessTimes, Acl, AclKind, Acls, Dev, DirEntry, Errno, FileSystem, FileType, FileUsage,
    FsStats, Handle, Host, Inode, Known, Metadata, NameLock, NewNode, NodeKind, Page, PageSet,
    RenameMode, Result, SetAttr, SleepyMutex, Synchrony, Tag, TimeSet, WriteAt, Xattrs, NAME_MAX,
    PAGE_SIZE, S_ISGID, S_ISUID, WHITEOUT_DEV,
};

mod arrive;
mod leave;
mod options;
mod pages;
mod room;
mod target;
mod write;

/// `MAX_LFS_FILESIZE` on 64-bit Linux.
const MAX_FILE_SIZE: u64 = i64::MAX as u64;
/// The size tmpfs reports per directory entry, as Linux's `BOGO_DIRENT_SIZE`.
const DIRENT_SIZE: u64 = 20;
const RELATIME_INTERVAL: i64 = 24 * 60 * 60;
const TMPFS_MAGIC: i64 = 0x0102_1994;
const RAMFS_MAGIC: i64 = 0x8584_58f6;

/// What the handle of a file starts with: numbers are used once, so there is
/// one generation of each.
const GENERATION: [u8; 4] = [0; 4];

/// How many pages `fallocate` fills while it holds the file.
const FILL_PAGES: u64 = 64;

/// The permissions of a tmpfs's root that no mount option says otherwise of.
const ROOT_PERM: u32 = 0o1777;

/// The single huge page size with 4 KiB base pages.
pub const HUGE_PAGE_SIZE: u64 = 2 << 20;

pub struct Tmpfs {
    shared: Arc<Shared>,
    root: Arc<Node>,
    options: Options,
}

/// The options a tmpfs was mounted with besides its limits.
#[derive(Clone, Copy)]
struct Options {
    perm: u32,
    uid: u32,
    gid: u32,
    noswap: bool,
    huge: Option<Huge>,
}

/// What a hugetlbfs is mounted with, in [huge pages](HUGE_PAGE_SIZE).
#[derive(Clone, Copy, Default)]
pub struct Huge {
    pub most: Option<u64>,
    pub least: Option<u64>,
}

struct Shared {
    name: &'static str,
    /// For who asks for the options only: no file has another copy.
    synchrony: Synchrony,
    dev: Dev,
    uuid: [u8; 16],
    host: Arc<dyn Host>,
    next_ino: AtomicU64,
    name_lock: NameLock,
    /// Of the files' contents and of long targets of symbolic links.
    pages: Room,
    /// In bytes: [`INODE_SIZE`] for each inode and for each further name it
    /// has, and what their extended attributes take.
    inodes: Room,
    /// What [`default_limit`] said when it was made. The options do not name a
    /// limit that is this.
    usual_limit: u64,
    /// The inodes that gave a handle, by their numbers.
    handed_out: Mutex<BTreeMap<u64, Weak<Node>>>,
}

/// The most pages and the most inodes of a tmpfs that is mounted without a
/// word about them: as many of each as half the memory has pages.
fn default_limit(host: &dyn Host) -> u64 {
    host.total_pages() / 2
}

impl Tmpfs {
    /// A filesystem with an empty root directory owned by root.
    pub fn new(dev: Dev, host: Arc<dyn Host>, root_perm: u32) -> Arc<Tmpfs> {
        Tmpfs::named("tmpfs", dev, host, root_perm)
    }

    /// Like `new`, for a tmpfs that goes by another type name, such as
    /// `devtmpfs`.
    pub fn named(name: &'static str, dev: Dev, host: Arc<dyn Host>, root_perm: u32) -> Arc<Tmpfs> {
        let limit = default_limit(&*host);
        Tmpfs::with(name, dev, host, owned_by_root(root_perm), [limit; 2])
    }

    /// Like `new`, for files that only memory itself limits, such as those
    /// of `memfd_create`.
    pub fn unlimited(dev: Dev, host: Arc<dyn Host>, root_perm: u32) -> Arc<Tmpfs> {
        Tmpfs::with("tmpfs", dev, host, owned_by_root(root_perm), [0; 2])
    }

    /// Checks an option before fsconfig adds it to a mount.
    pub fn check_options(text: &[u8], cred: &Cred, host: &dyn Host) -> Result<()> {
        Asked::parse(text, cred, host).map(drop)
    }

    /// A tmpfs as `mount` makes it for `cred` with `options`.
    pub fn mounted(
        dev: Dev,
        host: Arc<dyn Host>,
        options: &[u8],
        cred: &Cred,
    ) -> Result<Arc<Tmpfs>> {
        let asked = Asked::parse(options, cred, &*host)?;
        let options = Options {
            perm: asked.perm.unwrap_or(ROOT_PERM),
            uid: asked.uid.unwrap_or(cred.fsuid),
            gid: asked.gid.unwrap_or(cred.fsgid),
            noswap: asked.noswap,
            huge: None,
        };
        let limits = [asked.pages, asked.inodes];
        let limits = limits.map(|limit| limit.unwrap_or_else(|| default_limit(&*host)));
        Ok(Tmpfs::with("tmpfs", dev, host, options, limits))
    }

    /// A ramfs that `cred` mounts, which is a tmpfs by another name and
    /// without limits.
    pub fn ramfs(dev: Dev, host: Arc<dyn Host>, cred: &Cred) -> Arc<Tmpfs> {
        Tmpfs::ramfs_with_mode(dev, host, options::RAMFS_MODE, cred)
    }

    /// A ramfs with the root permissions from `mode=`.
    pub fn ramfs_with_mode(dev: Dev, host: Arc<dyn Host>, mode: u32, cred: &Cred) -> Arc<Tmpfs> {
        let options = Options {
            perm: mode & 0o7777,
            uid: cred.fsuid,
            gid: cred.fsgid,
            noswap: false,
            huge: None,
        };
        Tmpfs::with("ramfs", dev, host, options, [0; 2])
    }

    /// The directory tree and sparse lengths of hugetlbfs. With no pool,
    /// no operation may allocate ordinary pages to back its files.
    pub fn hugetlbfs(
        dev: Dev,
        host: Arc<dyn Host>,
        root: &SetAttr,
        cred: &Cred,
        inodes: Option<u64>,
        huge: Huge,
    ) -> Result<Arc<Tmpfs>> {
        if inodes == Some(0) {
            return Err(Errno::ENOMEM);
        }
        let options = Options {
            perm: root.perm.unwrap_or(0o755),
            uid: root.uid.unwrap_or(cred.fsuid),
            gid: root.gid.unwrap_or(cred.fsgid),
            noswap: false,
            huge: Some(huge),
        };
        Ok(Tmpfs::with(
            "hugetlbfs",
            dev,
            host,
            options,
            [0, inodes.unwrap_or(0)],
        ))
    }

    fn with(
        name: &'static str,
        dev: Dev,
        host: Arc<dyn Host>,
        options: Options,
        [pages, inodes]: [u64; 2],
    ) -> Arc<Tmpfs> {
        let shared = Arc::new(Shared {
            name,
            synchrony: Synchrony::default(),
            dev,
            uuid: host.uuid(),
            usual_limit: default_limit(&*host),
            host,
            next_ino: AtomicU64::new(1),
            name_lock: NameLock::new(),
            pages: Room::new(pages),
            inodes: Room::new(inodes.saturating_mul(INODE_SIZE)),
            handed_out: Mutex::new(BTreeMap::new()),
        });
        let root = Node::new(
            &shared,
            FileType::Directory,
            Body::Directory(Directory::default()),
            options.perm,
            options.uid,
            options.gid,
        )
        .expect("any limit leaves room for the root");
        {
            let mut state = root.state.lock();
            state.nlink = 2;
            state.above = root.this.clone();
        }
        Arc::new(Tmpfs {
            shared,
            root,
            options,
        })
    }

    /// What it is mounted with if it is a hugetlbfs.
    pub fn huge(&self) -> Option<Huge> {
        self.options.huge
    }

    /// The most inodes, if there is a limit.
    pub fn most_inodes(&self) -> Option<u64> {
        let limit = self.shared.inodes.limit() / INODE_SIZE;
        (limit != 0).then_some(limit)
    }

    /// A regular file that no directory names, for `memfd_create`. With
    /// `sealable` it takes seals until `F_SEAL_SEAL`; `seals` start on it.
    pub fn unnamed_file(
        &self,
        perm: u32,
        uid: u32,
        gid: u32,
        sealable: bool,
        seals: Seals,
    ) -> Result<Arc<dyn Inode>> {
        let mut data = Data::new(&self.shared);
        if sealable {
            data.seals = seals;
        }
        let body = Body::Regular(data);
        let perm = perm & 0o7777;
        let file = Node::new(&self.shared, FileType::Regular, body, perm, uid, gid)?;
        file.state.lock().nlink = 0;
        Ok(file)
    }
}

fn owned_by_root(perm: u32) -> Options {
    Options {
        perm: perm & 0o7777,
        uid: 0,
        gid: 0,
        noswap: false,
        huge: None,
    }
}

impl FileSystem for Tmpfs {
    fn root(&self) -> Arc<dyn Inode> {
        self.root.clone()
    }

    fn name_lock(&self) -> Option<&NameLock> {
        Some(&self.shared.name_lock)
    }

    fn dev(&self) -> Dev {
        self.shared.dev
    }

    fn name(&self) -> &'static str {
        self.shared.name
    }

    fn uuid(&self) -> Option<[u8; 16]> {
        Some(self.shared.uuid)
    }

    fn takes_owners(&self) -> bool {
        self.shared.name == "tmpfs"
    }

    fn keeps_acls(&self) -> bool {
        self.shared.name != "ramfs"
    }

    /// Its handles name no directory, so they cannot be connectable.
    fn finds_by_handle(&self, connectable: bool) -> bool {
        self.shared.name != "ramfs" && !connectable
    }

    fn by_handle(&self, handle: &Handle) -> Result<Arc<dyn Inode>> {
        let ino = self.inode_of(handle).ok_or(Errno::ESTALE)?;
        let node = self.shared.handed_out.lock().get(&ino).cloned();
        let node = node.and_then(|node| node.upgrade());
        Ok(node.ok_or(Errno::ESTALE)?)
    }

    /// Whether or not the file is still there: no other gets its number.
    fn inode_of(&self, handle: &Handle) -> Option<u64> {
        let id = handle.bytes.strip_prefix(&GENERATION)?.get(..8)?;
        (handle.kind == 1).then_some(u64::from_le_bytes(id.try_into().ok()?))
    }

    /// Without a limit the counts of what it limits are 0.
    fn stats(&self) -> Option<FsStats> {
        let counts = |room: &Room, one: u64| match room.limit() {
            0 => (0, 0),
            limit => (limit / one, room.left() / one),
        };
        let (blocks, free_blocks) = counts(&self.shared.pages, 1);
        let (files, free_files) = counts(&self.shared.inodes, INODE_SIZE);
        let dev = self.shared.dev.encode();
        Some(FsStats {
            magic: match self.shared.name {
                "ramfs" => RAMFS_MAGIC,
                _ => TMPFS_MAGIC,
            },
            block_size: PAGE_SIZE as u64,
            transfer_size: None,
            blocks,
            free_blocks,
            available_blocks: free_blocks,
            files,
            free_files,
            name_max: NAME_MAX as u64,
            fsid: [dev as i32, (dev >> 32) as i32],
        })
    }

    fn options(&self) -> String {
        let Options {
            perm,
            uid,
            gid,
            noswap,
            huge: _,
        } = self.options;
        let mut text = String::new();
        if self.shared.name == "ramfs" {
            if perm != options::RAMFS_MODE {
                text += &format!(",mode={perm:o}");
            }
            return text;
        }
        let usual = self.shared.usual_limit;
        let pages = self.shared.pages.limit();
        if pages != usual {
            text += &format!(",size={}k", pages.saturating_mul(PAGE_SIZE as u64 / 1024));
        }
        let inodes = self.shared.inodes.limit() / INODE_SIZE;
        if inodes != usual {
            text += &format!(",nr_inodes={inodes}");
        }
        if perm != ROOT_PERM {
            text += &format!(",mode={perm:03o}");
        }
        for (name, id) in [("uid", uid), ("gid", gid)] {
            if id != 0 {
                text += &format!(",{name}={id}");
            }
        }
        if noswap {
            text += ",noswap";
        }
        text
    }

    fn synchrony(&self) -> Option<&Synchrony> {
        Some(&self.shared.synchrony)
    }

    /// Sets the limits. The root keeps its owner and permissions.
    fn reconfigure(&self, options: &[u8], cred: &Cred) -> Result<()> {
        let Shared {
            name,
            host,
            pages,
            inodes,
            ..
        } = &*self.shared;
        if *name == "ramfs" {
            return ramfs_mode(options).map(drop);
        }
        let asked = Asked::parse(options, cred, &**host)?;
        if asked.noswap && !self.options.noswap {
            return Err(Errno::EINVAL);
        }
        let of_inodes = asked.inodes.map(|count| count * INODE_SIZE);
        let limits = [(pages, asked.pages), (inodes, of_inodes)];
        let refuses =
            |(room, limit): &(&Room, Option<u64>)| limit.is_some_and(|limit| !room.allows(limit));
        if limits.iter().any(refuses) {
            return Err(Errno::EINVAL);
        }
        for (room, limit) in limits {
            if let Some(limit) = limit {
                room.set_limit(limit);
            }
        }
        Ok(())
    }
}

struct Node {
    birth: Timespec,
    this: Weak<Node>,
    ino: u64,
    file_type: FileType,
    fs: Arc<Shared>,
    /// Held by whoever writes the file or sets its size or its seals, one
    /// after the other. Taken before `state`.
    writer: SleepyMutex<()>,
    /// See [`Inode::entries`].
    entries: SleepyMutex<()>,
    state: Mutex<State>,
    /// The second from which on a read through a mount with `relatime` moves
    /// `atime` again: 0 for the next read, `i64::MAX` for none. Set under
    /// `state`; every read looks at it without.
    read_until: AtomicI64,
    usage: FileUsage,
    /// Whether it is in [`Shared::handed_out`].
    handed_out: AtomicBool,
    known: Known,
    tag: Tag,
}

struct State {
    flags: u32,
    perm: u32,
    nlink: u32,
    /// A name may be given to it though it has none, as to a new file of
    /// `O_TMPFILE`.
    linkable: bool,
    /// The directory that has the name it got last; the root is in itself.
    above: Weak<Node>,
    uid: u32,
    gid: u32,
    atime: Timespec,
    mtime: Timespec,
    ctime: Timespec,
    /// The `ctime` that a program saw last.
    shown: Option<Timespec>,
    /// The extended attributes, by full name.
    xattrs: Xattrs,
    acls: Acls,
    body: Body,
}

impl State {
    /// The time that a change at `now` gives the node: a later one if a
    /// program that looked could miss the change.
    fn time_of_change(&self, now: Timespec, host: &dyn Host) -> Timespec {
        match self.shown {
            Some(shown) if now <= shown => host.later(),
            _ => now,
        }
    }

    /// What [`Node::read_until`] is to be.
    fn read_until(&self) -> i64 {
        if self.flags & (crate::flags::NOATIME | crate::flags::IMMUTABLE) != 0 {
            i64::MAX
        } else if self.atime > self.mtime.max(self.ctime) {
            let until = self.atime.tv_sec.saturating_add(RELATIME_INTERVAL);
            until.min(i64::MAX - 1)
        } else {
            0
        }
    }
}

enum Body {
    Regular(Data),
    Directory(Directory),
    Symlink(Target),
    Device(Dev),
    /// FIFOs and sockets, whose contents live in the kernel.
    Special,
}

struct Data {
    size: u64,
    pages: Pages,
    /// The `F_SEAL_*` seals. A file starts sealed against more seals
    /// unless it was made by [`Tmpfs::unnamed_file`] to take them.
    seals: Seals,
    /// Shared mappings that may write the file, which `F_SEAL_WRITE`
    /// waits out.
    writable_maps: usize,
}

#[derive(Default)]
struct Directory {
    cookies: BTreeMap<Vec<u8>, u64>,
    entries: BTreeMap<u64, Entry>,
    next_cookie: u64,
}

struct Entry {
    name: Vec<u8>,
    node: Arc<Node>,
}

impl Directory {
    fn get(&self, name: &[u8]) -> Option<&Arc<Node>> {
        let cookie = self.cookies.get(name)?;
        Some(&self.entries[cookie].node)
    }

    /// Adds or replaces entry `name`. A new entry sorts after every cookie
    /// handed out so far; a replaced one keeps its place.
    fn insert(&mut self, name: &[u8], node: Arc<Node>) {
        let cookie = match self.cookies.get(name) {
            Some(&cookie) => cookie,
            None => {
                let cookie = self.next_cookie;
                self.next_cookie += 1;
                self.cookies.insert(name.to_vec(), cookie);
                cookie
            }
        };
        self.entries.insert(
            cookie,
            Entry {
                name: name.to_vec(),
                node,
            },
        );
    }

    fn remove(&mut self, name: &[u8]) -> Option<Arc<Node>> {
        let cookie = self.cookies.remove(name)?;
        self.entries.remove(&cookie).map(|entry| entry.node)
    }
}

impl Data {
    fn new(fs: &Arc<Shared>) -> Data {
        Data {
            size: 0,
            pages: Pages::new(fs),
            seals: Seals::F_SEAL_SEAL,
            writable_maps: 0,
        }
    }

    fn read(&self, offset: u64, buf: &mut [u8]) -> usize {
        if offset >= self.size {
            return 0;
        }
        let len = buf.len().min((self.size - offset) as usize);
        let mut done = 0;
        while done < len {
            let at = offset + done as u64;
            let in_page = (at % PAGE_SIZE as u64) as usize;
            let chunk = (PAGE_SIZE - in_page).min(len - done);
            let out = &mut buf[done..done + chunk];
            match self.pages.get(at / PAGE_SIZE as u64) {
                Some(page) => page.read(in_page, out),
                None => out.fill(0),
            }
            done += chunk;
        }
        len
    }

    /// Where a write of `len` bytes starts, if the seals and the greatest
    /// size of a file allow it.
    fn may_write(&self, at: WriteAt, len: usize) -> Result<u64> {
        let offset = match at {
            WriteAt::Offset(offset) => offset,
            WriteAt::End => self.size,
        };
        if len == 0 {
            return Ok(offset);
        }
        let end = offset.saturating_add(len as u64);
        let sealed = Seals::F_SEAL_WRITE | Seals::F_SEAL_FUTURE_WRITE;
        if self.seals.intersects(sealed)
            || self.seals.contains(Seals::F_SEAL_GROW) && end > self.size
        {
            return Err(Errno::EPERM);
        }
        match end <= MAX_FILE_SIZE {
            true => Ok(offset),
            false => Err(Errno::EFBIG),
        }
    }

    /// Zeroes the bytes of `range` in pages that have others too. Returns
    /// the pages that have none, which are to leave the file.
    fn punch(&mut self, range: Range<u64>) -> Range<u64> {
        let page_size = PAGE_SIZE as u64;
        let whole = range.start.div_ceil(page_size)..range.end / page_size;
        // Within one page.
        let zero = |from: u64, to: u64| {
            let start = (from % page_size) as usize;
            let range = start..start + (to - from) as usize;
            self.pages.zero(from / page_size, range);
        };
        if whole.start > whole.end {
            zero(range.start, range.end);
        } else {
            zero(range.start, whole.start * page_size);
            zero(whole.end * page_size, range.end);
        }
        whole.start..whole.end.max(whole.start)
    }

    /// Sets the size. Returns the pages that are to leave the file, which
    /// nobody finds there any more.
    fn resize(&mut self, size: u64) -> Range<u64> {
        let page_size = PAGE_SIZE as u64;
        let shrinks = size < self.size;
        self.size = size;
        if !shrinks {
            return 0..0;
        }
        if !size.is_multiple_of(page_size) {
            let range = (size % page_size) as usize..PAGE_SIZE;
            self.pages.zero(size / page_size, range);
        }
        size.div_ceil(page_size)..u64::MAX
    }
}

impl Node {
    fn new(
        fs: &Arc<Shared>,
        file_type: FileType,
        body: Body,
        perm: u32,
        uid: u32,
        gid: u32,
    ) -> Result<Arc<Node>> {
        if !fs.inodes.take_all(INODE_SIZE) {
            return Err(Errno::ENOSPC);
        }
        let now = fs.host.now();
        let ino = fs.next_ino.fetch_add(1, Ordering::Relaxed);
        let state = State {
            flags: 0,
            perm,
            nlink: 1,
            linkable: false,
            above: Weak::new(),
            uid,
            gid,
            atime: now,
            mtime: now,
            ctime: now,
            shown: None,
            xattrs: Xattrs::new(),
            acls: Acls::default(),
            body,
        };
        Ok(Node::with(fs, ino, now, file_type, state))
    }

    /// A node that has taken its room.
    fn with(
        fs: &Arc<Shared>,
        ino: u64,
        birth: Timespec,
        file_type: FileType,
        state: State,
    ) -> Arc<Node> {
        Arc::new_cyclic(|this| Node {
            birth,
            this: this.clone(),
            ino,
            file_type,
            fs: fs.clone(),
            writer: SleepyMutex::new(()),
            entries: SleepyMutex::new(()),
            state: Mutex::new(state),
            read_until: AtomicI64::new(0),
            usage: FileUsage::default(),
            handed_out: AtomicBool::new(false),
            known: Known::default(),
            tag: Tag::default(),
        })
    }

    /// Has handles find the node.
    fn hand_out(&self) {
        if !self.handed_out.load(Ordering::Acquire) {
            let mut handed_out = self.fs.handed_out.lock();
            handed_out.insert(self.ino, self.this.clone());
            self.handed_out.store(true, Ordering::Release);
        }
    }

    /// The metadata of the node, which has `state`.
    fn metadata_in(&self, state: &State) -> Metadata {
        let (size, blocks, rdev) = match &state.body {
            Body::Regular(data) => (
                data.size,
                data.pages.len() * (PAGE_SIZE as u64 / 512),
                Dev::default(),
            ),
            Body::Directory(dir) => (
                (dir.entries.len() as u64 + 2) * DIRENT_SIZE,
                0,
                Dev::default(),
            ),
            Body::Symlink(target) => (target.len() as u64, target.blocks(), Dev::default()),
            Body::Device(rdev) => (0, 0, *rdev),
            Body::Special => (0, 0, Dev::default()),
        };
        Metadata {
            ino: self.ino,
            file_type: self.file_type,
            perm: state.perm,
            nlink: state.nlink,
            uid: state.uid,
            gid: state.gid,
            may_have_acl: state.acls.access.is_some(),
            is_decided_elsewhere: false,
            rdev,
            size,
            blocks,
            atime: state.atime,
            mtime: state.mtime,
            ctime: state.ctime,
        }
    }

    fn now(&self) -> Timespec {
        self.fs.host.now()
    }

    /// The state, for a change of the flags or of a time.
    fn change(&self) -> MutexGuard<'_, State> {
        let state = self.state.lock();
        self.read_until.store(0, Ordering::Relaxed);
        state
    }

    /// The child `name` of this directory.
    fn child(&self, name: &[u8]) -> Result<Arc<Node>> {
        match &self.state.lock().body {
            Body::Directory(dir) => dir.get(name).cloned().ok_or(Errno::ENOENT),
            _ => Err(Errno::ENOTDIR),
        }
    }

    fn with_dir<T>(&self, f: impl FnOnce(&mut Directory) -> T) -> Result<T> {
        match &mut self.state.lock().body {
            Body::Directory(dir) => Ok(f(dir)),
            _ => Err(Errno::ENOTDIR),
        }
    }

    /// Records a change to this directory's entries: `nlink_delta` for
    /// subdirectories gained or lost, and new `mtime` and `ctime`.
    fn dir_changed(&self, nlink_delta: i32, now: Timespec) {
        let mut state = self.change();
        state.nlink = state.nlink.wrapping_add_signed(nlink_delta);
        let now = state.time_of_change(now, &*self.fs.host);
        (state.mtime, state.ctime) = (now, now);
    }

    /// Takes a name from the node, and gives back the room of that name if it
    /// has others. The last one goes with the node.
    fn loses_name(&self, now: Timespec) {
        let is_dir = self.file_type == FileType::Directory;
        let left = {
            let mut state = self.change();
            state.nlink = if is_dir { 0 } else { state.nlink - 1 };
            state.linkable = false;
            state.ctime = state.time_of_change(now, &*self.fs.host);
            state.nlink
        };
        if left != 0 {
            self.fs.inodes.give(INODE_SIZE);
        }
    }

    /// Gives the node a name in `dir`, if it has one or may get its first.
    fn gains_name(&self, dir: &Node, now: Timespec) -> Result<()> {
        let mut state = self.change();
        if state.nlink == 0 && !state.linkable {
            return Err(Errno::ENOENT);
        }
        // The inode itself has room for its first name.
        if state.nlink != 0 && !self.fs.inodes.take_all(INODE_SIZE) {
            return Err(Errno::ENOSPC);
        }
        state.nlink += 1;
        state.linkable = false;
        state.ctime = state.time_of_change(now, &*self.fs.host);
        state.above = dir.this.clone();
        Ok(())
    }

    /// Records that a name of the node is another.
    fn moved(&self, dir: &Node, now: Timespec) {
        let mut state = self.change();
        state.linkable = false;
        state.ctime = state.time_of_change(now, &*self.fs.host);
        state.above = dir.this.clone();
    }

    /// Whether the directory may get a name: `ENOENT` once it is removed.
    fn takes_names(&self) -> Result<()> {
        match (self.file_type, self.state.lock().nlink) {
            (FileType::Directory, 0) => Err(Errno::ENOENT),
            (FileType::Directory, _) => Ok(()),
            _ => Err(Errno::ENOTDIR),
        }
    }

    /// Puts a page in every hole of `pages`, for a file that is to hold
    /// `end` bytes, and notes them in `added`. A file may have millions, so
    /// others get at the file and at the CPU in between. `EINTR` once the
    /// caller was told to end.
    fn fill(&self, pages: Range<u64>, end: u64, added: &mut PageSet) -> Result<()> {
        let sealed = |data: &Data| end > data.size && data.seals.contains(Seals::F_SEAL_GROW);
        // The lock of the writers keeps the seals and the size.
        match &self.state.lock().body {
            Body::Regular(data) if sealed(data) => return Err(Errno::EPERM),
            _ => {}
        }
        self.has_room(pages.clone())?;
        let mut at = pages.start;
        while at < pages.end {
            let part = at..pages.end.min(at + FILL_PAGES);
            {
                let mut state = self.state.lock();
                let Body::Regular(data) = &mut state.body else {
                    return Err(Errno::ENODEV);
                };
                for index in part.clone() {
                    if data.pages.get(index).is_none() {
                        data.pages.get_or_add(index)?;
                        added.insert(index..index + 1);
                    }
                }
            }
            at = part.end;
            if at < pages.end {
                crate::pause();
                self.fs.host.settle()?;
            }
        }
        Ok(())
    }

    /// `ENOSPC` if there are not as many pages left as `pages` has holes.
    fn has_room(&self, mut pages: Range<u64>) -> Result<()> {
        let room = self.fs.pages.left().min(self.fs.host.free_pages());
        let mut holes = pages.end - pages.start;
        // Those that are there count only where all of them are too many.
        while holes > room {
            let (count, left) = match &self.state.lock().body {
                Body::Regular(data) => data.pages.count_some(pages.clone()),
                _ => return Err(Errno::ENODEV),
            };
            holes -= count;
            match left {
                Some(left) => pages.start = left,
                None if holes > room => return Err(Errno::ENOSPC),
                None => break,
            }
            crate::pause();
        }
        Ok(())
    }

    /// Takes the pages in `added` out of the file again that nobody has put
    /// anything in or mapped since [`Node::fill`] put them there. The caller
    /// has held the `writer` lock all along.
    fn empty(&self, added: &PageSet) {
        for mut run in added.runs(0..u64::MAX) {
            while !run.is_empty() {
                let part = run.start..run.end.min(run.start + FILL_PAGES);
                run.start = part.end;
                if let Body::Regular(data) = &mut self.state.lock().body {
                    data.pages.remove_unused(part);
                }
                crate::pause();
            }
        }
    }

    /// Sets the size of the file, whose `writer` lock the caller holds.
    fn resize(&self, size: u64, now: Timespec) -> Result<()> {
        if self.fs.name == "hugetlbfs" && !size.is_multiple_of(HUGE_PAGE_SIZE) {
            return Err(Errno::EINVAL);
        }
        if size > MAX_FILE_SIZE {
            return Err(Errno::EFBIG);
        }
        let mut state = self.change();
        let leaving = match &mut state.body {
            Body::Regular(data) => {
                if (size < data.size && data.seals.contains(Seals::F_SEAL_SHRINK))
                    || (size > data.size && data.seals.contains(Seals::F_SEAL_GROW))
                {
                    return Err(Errno::EPERM);
                }
                if data.size == size {
                    return Ok(());
                }
                data.resize(size)
            }
            Body::Directory(_) => return Err(Errno::EISDIR),
            _ => return Err(Errno::EINVAL),
        };
        state.mtime = state.time_of_change(now, &*self.fs.host);
        drop(state);
        self.remove_pages(leaving);
        Ok(())
    }

    /// Takes the pages of `range` out of the file, whose `writer` lock the
    /// caller holds. A file may have millions, so others get at the file and
    /// at the CPU in between.
    fn remove_pages(&self, mut range: Range<u64>) {
        loop {
            let left = match &mut self.state.lock().body {
                Body::Regular(data) => data.pages.remove_some(range.clone()),
                _ => None,
            };
            let Some(left) = left else { return };
            range.start = left;
            crate::pause();
        }
    }

    fn is_empty_dir(&self) -> bool {
        match &self.state.lock().body {
            Body::Directory(dir) => dir.entries.is_empty(),
            _ => false,
        }
    }

    /// Whether the directory is `other` or lies below it. The caller holds
    /// the [`NameLock`], so that no directory gets another parent.
    fn is_within(&self, other: &Arc<Node>) -> bool {
        // A directory has a link for each directory in it, after its own two.
        if other.state.lock().nlink <= 2 {
            return core::ptr::eq(self, Arc::as_ptr(other));
        }
        let mut current = self.this.upgrade();
        while let Some(node) = current {
            if Arc::ptr_eq(&node, other) {
                return true;
            }
            let above = node.state.lock().above.upgrade();
            // The root is in itself.
            current = above.filter(|above| !Arc::ptr_eq(above, &node));
        }
        false
    }

    /// Moves `atime`: for [`AccessTimes::Relative`] only when it is not newer
    /// than `mtime` or `ctime`, or is a day old.
    fn touch_atime(state: &mut State, now: Timespec, times: AccessTimes) {
        let moves = match state.read_until() {
            i64::MAX => false,
            until => times == AccessTimes::Strict || now.tv_sec >= until,
        };
        if moves {
            state.atime = now;
        }
    }

    /// [`Inode::read_to`]. Takes references to the pages it reads under the
    /// file's lock, as many as `BATCH` at a time, and hands their bytes to
    /// `sink` with the lock let go, so `sink` may copy them to a mapping of
    /// this same file and fault. A write that races the read may show in it
    /// partly, as on Linux.
    fn read_batches<const BATCH: usize>(
        &self,
        offset: u64,
        len: usize,
        sink: &mut dyn FnMut(&[u8]) -> Result<usize>,
    ) -> Result<usize> {
        static ZEROES: [u8; PAGE_SIZE] = [0; PAGE_SIZE];
        let mut done = 0;
        while done < len {
            let mut pieces: [(Option<Arc<Page>>, usize, usize); BATCH] =
                [const { (None, 0, 0) }; BATCH];
            let mut count = 0;
            {
                let state = self.state.lock();
                let data = match &state.body {
                    Body::Regular(data) => data,
                    Body::Directory(_) => return Err(Errno::EISDIR),
                    _ => return Err(Errno::EINVAL),
                };
                let end = data.size.min(offset.saturating_add(len as u64));
                let mut at = offset + done as u64;
                while at < end && count < BATCH {
                    let in_page = (at % PAGE_SIZE as u64) as usize;
                    let chunk = (PAGE_SIZE - in_page).min((end - at) as usize);
                    let page = data.pages.get(at / PAGE_SIZE as u64).cloned();
                    pieces[count] = (page, in_page, chunk);
                    count += 1;
                    at += chunk as u64;
                }
            }
            if count == 0 {
                break;
            }
            for (page, in_page, chunk) in &pieces[..count] {
                let bytes = match page {
                    // SAFETY: the range lies inside the page, which the Arc
                    // keeps alive.
                    Some(page) => unsafe {
                        core::slice::from_raw_parts(page.as_ptr().add(*in_page), *chunk)
                    },
                    None => &ZEROES[..*chunk],
                };
                match sink(bytes) {
                    Ok(taken) => {
                        done += taken;
                        if taken < *chunk {
                            return Ok(done);
                        }
                    }
                    Err(err) if done == 0 => return Err(err),
                    Err(_) => return Ok(done),
                }
            }
        }
        Ok(done)
    }

    fn downcast(&self, inode: &Arc<dyn Inode>) -> Result<Arc<Node>> {
        let any: Arc<dyn Any + Send + Sync> = inode.clone();
        let node = any.downcast::<Node>().map_err(|_| Errno::EXDEV)?;
        if !Arc::ptr_eq(&node.fs, &self.fs) {
            return Err(Errno::EXDEV);
        }
        Ok(node)
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let attributes = self.state.get_mut().xattrs.room();
        self.fs.inodes.give(INODE_SIZE + attributes);
        if *self.handed_out.get_mut() {
            self.fs.handed_out.lock().remove(&self.ino);
        }
        // What is in a directory goes one file after the other, not one
        // within the other: a tree has no greatest depth.
        let mut entries = self.take_entries();
        let mut open = Vec::new();
        while let Some((_, entry)) = entries.pop_first() {
            let node = Arc::into_inner(entry.node);
            let below = node.map_or(BTreeMap::new(), |mut node| node.take_entries());
            if !below.is_empty() {
                let beside = core::mem::replace(&mut entries, below);
                if !beside.is_empty() {
                    open.push(beside);
                }
            }
            if entries.is_empty() {
                let Some(above) = open.pop() else { return };
                entries = above;
            }
        }
    }
}

impl Node {
    /// The files in a directory that goes away, which has none then.
    fn take_entries(&mut self) -> BTreeMap<u64, Entry> {
        match &mut self.state.get_mut().body {
            Body::Directory(dir) => core::mem::take(&mut dir.entries),
            _ => BTreeMap::new(),
        }
    }
}

impl Inode for Node {
    fn block_size(&self) -> u32 {
        if self.fs.name == "hugetlbfs" {
            HUGE_PAGE_SIZE as u32
        } else {
            PAGE_SIZE as u32
        }
    }

    fn usage(&self) -> Option<&FileUsage> {
        Some(&self.usage)
    }

    fn tag(&self) -> Option<&Tag> {
        Some(&self.tag)
    }

    fn filesystem(&self) -> Option<Dev> {
        Some(self.fs.dev)
    }

    fn known(&self) -> Option<&Known> {
        (self.file_type == FileType::Directory).then_some(&self.known)
    }

    fn file_flags(&self) -> Option<u32> {
        matches!(self.file_type, FileType::Regular | FileType::Directory)
            .then(|| self.state.lock().flags)
    }

    fn set_file_flags(&self, flags: u32) -> Result<()> {
        if flags & !crate::flags::COMMON != 0 {
            return Err(Errno::EOPNOTSUPP);
        }
        let now = self.fs.host.now();
        let mut state = self.change();
        state.flags = flags;
        state.ctime = state.time_of_change(now, &*self.fs.host);
        Ok(())
    }

    fn statx_fields(&self, mask: u32, stat: &mut abi::Statx) {
        stat.stx_attributes_mask |= u64::from(STATX_ATTR_FLAGS);
        stat.stx_attributes |= u64::from(self.state.lock().flags & STATX_ATTR_FLAGS);
        if mask & STATX_BTIME != 0 {
            stat.stx_mask |= STATX_BTIME;
            stat.stx_btime.tv_sec = self.birth.tv_sec;
            stat.stx_btime.tv_nsec = self.birth.tv_nsec as u32;
        }
    }

    fn metadata(&self) -> Metadata {
        self.metadata_in(&self.state.lock())
    }

    fn metadata_to_show(&self) -> Metadata {
        let mut state = self.state.lock();
        state.shown = Some(state.ctime);
        self.metadata_in(&state)
    }

    fn handle(&self) -> Option<Handle> {
        self.hand_out();
        let bytes = [&GENERATION[..], &self.ino.to_le_bytes()].concat();
        Some(Handle { kind: 1, bytes })
    }

    fn above(&self) -> Result<Arc<dyn Inode>> {
        let above = self.state.lock().above.upgrade();
        Ok(above.ok_or(Errno::ESTALE)?)
    }

    fn setattr(&self, attr: &SetAttr) -> Result<()> {
        let _writer = attr.size.map(|_| self.writer.lock());
        let now = self.now();
        if let Some(size) = attr.size {
            self.resize(size, now)?;
        }
        let rights = self.known().filter(|_| attr.changes_rights());
        let _rights = rights.map(Known::changing_rights);
        let mut state = self.change();
        if let Some(perm) = attr.perm {
            let exec_sealed = matches!(&state.body, Body::Regular(data)
                if data.seals.contains(Seals::F_SEAL_EXEC));
            if exec_sealed && (perm ^ state.perm) & 0o111 != 0 {
                return Err(Errno::EPERM);
            }
            state.perm = perm & 0o7777;
            state.acls.set_perm(perm);
        }
        if let Some(uid) = attr.uid {
            state.uid = uid;
        }
        if let Some(gid) = attr.gid {
            state.gid = gid;
        }
        let now = state.time_of_change(now, &*self.fs.host);
        let time = |set: TimeSet| match set {
            TimeSet::Now => now,
            TimeSet::At(time) => time,
        };
        if let Some(atime) = attr.atime {
            state.atime = time(atime);
        }
        if let Some(mtime) = attr.mtime {
            state.mtime = time(mtime);
        }
        state.ctime = now;
        Ok(())
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        match &self.state.lock().body {
            Body::Regular(data) => Ok(data.read(offset, buf)),
            Body::Directory(_) => Err(Errno::EISDIR),
            _ => Err(Errno::EINVAL),
        }
    }

    fn awaits_access(&self, times: AccessTimes) -> bool {
        let is_kept = matches!(
            self.file_type,
            FileType::Regular | FileType::Directory | FileType::Symlink
        );
        is_kept
            && match self.read_until.load(Ordering::Relaxed) {
                i64::MAX => false,
                until => times == AccessTimes::Strict || self.fs.host.seconds() >= until,
            }
    }

    fn accessed(&self, times: AccessTimes) {
        let now = self.now();
        let mut state = self.state.lock();
        Node::touch_atime(&mut state, now, times);
        self.read_until.store(state.read_until(), Ordering::Relaxed);
    }

    fn read_to(
        &self,
        offset: u64,
        len: usize,
        sink: &mut dyn FnMut(&[u8]) -> Result<usize>,
    ) -> Result<usize> {
        match len {
            ..=PAGE_SIZE => self.read_batches::<2>(offset, len, sink),
            _ => self.read_batches::<16>(offset, len, sink),
        }
    }

    fn next_data(&self, from: u64) -> Result<Option<Range<u64>>> {
        let state = self.state.lock();
        let Body::Regular(data) = &state.body else {
            return Err(Errno::EINVAL);
        };
        if from >= data.size {
            return Ok(None);
        }
        const PAGE: u64 = PAGE_SIZE as u64;
        let mut pages = data.pages.range(from / PAGE..data.size.div_ceil(PAGE));
        let Some((first, _)) = pages.next() else {
            return Ok(None);
        };
        // The caller asks for what follows, if it wants more.
        let run = (first + 1..).zip(pages.take(SOME));
        let end = first + 1 + run.take_while(|&(at, (index, _))| index == at).count() as u64;
        Ok(Some(from.max(first * PAGE)..(end * PAGE).min(data.size)))
    }

    fn write_at(&self, at: WriteAt, buf: &[u8]) -> Result<(usize, u64)> {
        self.write_from(at, buf.len(), &mut |done, dst| {
            dst.copy_from_slice(&buf[done..done + dst.len()]);
            Ok(dst.len())
        })
    }

    fn write_from(
        &self,
        at: WriteAt,
        len: usize,
        fill: &mut dyn FnMut(usize, &mut [u8]) -> Result<usize>,
    ) -> Result<(usize, u64)> {
        if self.fs.name == "hugetlbfs" {
            return Err(Errno::EINVAL);
        }
        let _writer = self.writer.lock();
        let offset = match &self.state.lock().body {
            Body::Regular(data) => data.may_write(at, len)?,
            _ => return Err(Errno::EINVAL),
        };
        let written = match len {
            0 => 0,
            _ => write::write(self, offset, len, fill)?,
        };
        Ok((written, offset + written as u64))
    }

    fn with_page(
        &self,
        index: u64,
        create: bool,
        visit: &mut dyn FnMut(Option<&Page>),
    ) -> Result<()> {
        let mut state = self.state.lock();
        let Body::Regular(data) = &mut state.body else {
            return Err(Errno::ENODEV);
        };
        if index >= data.size.div_ceil(PAGE_SIZE as u64) {
            return Err(Errno::ENXIO);
        }
        if create {
            if self.fs.name == "hugetlbfs" {
                return Err(Errno::ENOMEM);
            }
            visit(Some(data.pages.get_or_add(index)?));
        } else {
            visit(data.pages.get(index).map(|page| &**page));
        }
        Ok(())
    }

    fn with_pages(&self, range: Range<u64>, visit: &mut dyn FnMut(u64, &Page)) -> Result<()> {
        let state = self.state.lock();
        let Body::Regular(data) = &state.body else {
            return Err(Errno::ENODEV);
        };
        let end = range.end.min(data.size.div_ceil(PAGE_SIZE as u64));
        if range.start < end {
            for (index, page) in data.pages.range(range.start..end) {
                visit(index, page);
            }
        }
        Ok(())
    }

    /// Room for a range, which every page of it takes at once, or a hole in
    /// one.
    fn fallocate(&self, mode: FallocFlags, offset: u64, len: u64) -> Result<()> {
        let punch = mode.contains(FallocFlags::FALLOC_FL_PUNCH_HOLE);
        if self.fs.name == "hugetlbfs" && !punch {
            return Err(Errno::ENOSPC);
        }
        let keep_size = mode.contains(FallocFlags::FALLOC_FL_KEEP_SIZE);
        let known = FallocFlags::FALLOC_FL_PUNCH_HOLE | FallocFlags::FALLOC_FL_KEEP_SIZE;
        if mode.intersects(!known) || punch && !keep_size {
            return Err(Errno::EOPNOTSUPP);
        }
        let end = offset
            .checked_add(len)
            .filter(|&end| end <= MAX_FILE_SIZE)
            .ok_or(Errno::EFBIG)?;
        let _writer = self.writer.lock();
        let now = self.now();
        if punch {
            let mut state = self.change();
            let Body::Regular(data) = &mut state.body else {
                return Err(Errno::ENODEV);
            };
            if data
                .seals
                .intersects(Seals::F_SEAL_WRITE | Seals::F_SEAL_FUTURE_WRITE)
            {
                return Err(Errno::EPERM);
            }
            let leaving = data.punch(offset..end);
            let now = state.time_of_change(now, &*self.fs.host);
            (state.mtime, state.ctime) = (now, now);
            drop(state);
            self.remove_pages(leaving);
            return Ok(());
        }
        let page_size = PAGE_SIZE as u64;
        let pages = offset / page_size..end.div_ceil(page_size);
        let mut added = PageSet::new();
        self.fill(pages, end, &mut added)
            .inspect_err(|_| self.empty(&added))?;
        let mut state = self.change();
        let Body::Regular(data) = &mut state.body else {
            return Err(Errno::ENODEV);
        };
        if !keep_size && end > data.size {
            data.size = end;
            let now = state.time_of_change(now, &*self.fs.host);
            (state.mtime, state.ctime) = (now, now);
        }
        Ok(())
    }

    fn seals(&self) -> Result<Seals> {
        match &self.state.lock().body {
            Body::Regular(data) => Ok(data.seals),
            _ => Err(Errno::EINVAL),
        }
    }

    fn add_seals(&self, mut seals: Seals) -> Result<()> {
        let _writer = self.writer.lock();
        let mut state = self.state.lock();
        let executable = state.perm & 0o111 != 0;
        let Body::Regular(data) = &mut state.body else {
            return Err(Errno::EINVAL);
        };
        if data.seals.contains(Seals::F_SEAL_SEAL) {
            return Err(Errno::EPERM);
        }
        if seals.contains(Seals::F_SEAL_WRITE) && data.writable_maps > 0 {
            return Err(Errno::EBUSY);
        }
        // What stays executable stays as it is.
        if executable && seals.contains(Seals::F_SEAL_EXEC) {
            seals |= Seals::F_SEAL_SHRINK
                | Seals::F_SEAL_GROW
                | Seals::F_SEAL_WRITE
                | Seals::F_SEAL_FUTURE_WRITE;
        }
        data.seals |= seals;
        Ok(())
    }

    fn map_writable(&self) -> Result<()> {
        let mut state = self.state.lock();
        let Body::Regular(data) = &mut state.body else {
            return Err(Errno::ENODEV);
        };
        if data
            .seals
            .intersects(Seals::F_SEAL_WRITE | Seals::F_SEAL_FUTURE_WRITE)
        {
            return Err(Errno::EPERM);
        }
        data.writable_maps += 1;
        Ok(())
    }

    fn map_writable_again(&self) -> Result<()> {
        let mut state = self.state.lock();
        let Body::Regular(data) = &mut state.body else {
            return Err(Errno::ENODEV);
        };
        data.writable_maps += 1;
        Ok(())
    }

    fn unmap_writable(&self) {
        if let Body::Regular(data) = &mut self.state.lock().body {
            data.writable_maps -= 1;
        }
    }

    fn entries(&self) -> Option<&SleepyMutex<()>> {
        Some(&self.entries)
    }

    fn lookup(&self, name: &[u8]) -> Result<Arc<dyn Inode>> {
        Ok(self.child(name)?)
    }

    fn create(&self, name: &[u8], node: NewNode<'_>) -> Result<Arc<dyn Inode>> {
        let _changing = self.known.changing(name);
        self.takes_names()?;
        if self.child(name).is_ok() {
            return Err(Errno::EEXIST);
        }
        let NewNode {
            kind,
            perm,
            uid,
            gid,
            acls,
        } = node;
        let body = match kind {
            NodeKind::Regular => Body::Regular(Data::new(&self.fs)),
            NodeKind::Directory => Body::Directory(Directory::default()),
            NodeKind::Symlink { target } => Body::Symlink(Target::new(&self.fs, target)?),
            NodeKind::CharDevice(rdev) | NodeKind::BlockDevice(rdev) => Body::Device(rdev),
            NodeKind::Fifo | NodeKind::Socket => Body::Special,
        };
        let child = Node::new(&self.fs, kind.file_type(), body, perm & 0o7777, uid, gid)?;
        let subdir = i32::from(child.file_type == FileType::Directory);
        let inherited = self.state.lock().flags & (crate::flags::NODUMP | crate::flags::NOATIME);
        let created = {
            let mut state = child.state.lock();
            state.flags = inherited;
            state.nlink += subdir as u32;
            state.above = self.this.clone();
            state.acls = acls;
            state.ctime
        };
        self.with_dir(|dir| dir.insert(name, child.clone()))?;
        self.dir_changed(subdir, created);
        Ok(child)
    }

    fn unnamed(&self, node: NewNode<'_>, linkable: bool) -> Result<Arc<dyn Inode>> {
        let NewNode {
            perm,
            uid,
            gid,
            acls,
            ..
        } = node;
        let data = Body::Regular(Data::new(&self.fs));
        let perm = perm & 0o7777;
        let file = Node::new(&self.fs, FileType::Regular, data, perm, uid, gid)?;
        {
            let mut state = file.state.lock();
            (state.nlink, state.linkable) = (0, linkable);
            state.acls = acls;
        }
        Ok(file)
    }

    fn link(&self, name: &[u8], inode: &Arc<dyn Inode>) -> Result<()> {
        let _changing = self.known.changing(name);
        let node = self.downcast(inode)?;
        if node.file_type == FileType::Directory {
            return Err(Errno::EPERM);
        }
        self.takes_names()?;
        if self.child(name).is_ok() {
            return Err(Errno::EEXIST);
        }
        let now = self.now();
        node.gains_name(self, now)?;
        self.with_dir(|dir| dir.insert(name, node.clone()))?;
        self.dir_changed(0, now);
        Ok(())
    }

    fn unlink(&self, name: &[u8]) -> Result<()> {
        let _changing = self.known.changing(name);
        let node = self.child(name)?;
        if node.file_type == FileType::Directory {
            return Err(Errno::EISDIR);
        }
        self.with_dir(|dir| dir.remove(name))?;
        let now = self.now();
        node.loses_name(now);
        self.dir_changed(0, now);
        Ok(())
    }

    fn rmdir(&self, name: &[u8]) -> Result<()> {
        let _changing = self.known.changing(name);
        let node = self.child(name)?;
        if node.file_type != FileType::Directory {
            return Err(Errno::ENOTDIR);
        }
        if !node.is_empty_dir() {
            return Err(Errno::ENOTEMPTY);
        }
        self.with_dir(|dir| dir.remove(name))?;
        let now = self.now();
        node.loses_name(now);
        self.dir_changed(-1, now);
        Ok(())
    }

    fn rename(
        &self,
        old_name: &[u8],
        new_dir: &Arc<dyn Inode>,
        new_name: &[u8],
        mode: RenameMode,
    ) -> Result<()> {
        let new_dir = self.downcast(new_dir)?;
        let _changing = [
            self.known.changing(old_name),
            new_dir.known.changing(new_name),
        ];
        new_dir.takes_names()?;
        let source = self.child(old_name)?;
        let target = match new_dir.child(new_name) {
            Ok(target) => Some(target),
            Err(Errno::ENOENT) => None,
            Err(err) => return Err(err),
        };
        match (&target, mode) {
            (Some(_), mode) if mode.spares_target() => return Err(Errno::EEXIST),
            (None, RenameMode::Exchange) => return Err(Errno::ENOENT),
            (Some(target), _) if Arc::ptr_eq(target, &source) => return Ok(()),
            _ => {}
        }
        let same_dir = core::ptr::eq(self, Arc::as_ptr(&new_dir));
        let source_dir = source.file_type == FileType::Directory;
        if source_dir && !same_dir && new_dir.is_within(&source) {
            return Err(Errno::EINVAL);
        }
        let target_dir = target
            .as_ref()
            .is_some_and(|target| target.file_type == FileType::Directory);
        let now = self.now();

        if mode == RenameMode::Exchange {
            let target = target.expect("exchange checked the target exists");
            if target_dir && !same_dir && self.is_within(&target) {
                return Err(Errno::EINVAL);
            }
            new_dir.with_dir(|dir| dir.insert(new_name, source.clone()))?;
            self.with_dir(|dir| dir.insert(old_name, target.clone()))?;
            let moved = i32::from(source_dir) - i32::from(target_dir);
            if !same_dir {
                self.dir_changed(-moved, now);
                new_dir.dir_changed(moved, now);
            } else {
                self.dir_changed(0, now);
            }
            source.moved(&new_dir, now);
            target.moved(self, now);
            return Ok(());
        }

        if let Some(target) = &target {
            if core::ptr::eq(Arc::as_ptr(target), self) {
                return Err(Errno::ENOTEMPTY);
            }
            match (source_dir, target_dir) {
                (true, false) => return Err(Errno::ENOTDIR),
                (false, true) => return Err(Errno::EISDIR),
                (true, true) if !target.is_empty_dir() => return Err(Errno::ENOTEMPTY),
                _ => {}
            }
        }
        let whiteout = match mode {
            RenameMode::Whiteout { uid, gid, .. } => {
                let body = Body::Device(WHITEOUT_DEV);
                let node = Node::new(&self.fs, FileType::CharDevice, body, 0, uid, gid)?;
                Some(node)
            }
            _ => None,
        };
        // Insert before removing, so the new name never stops existing.
        new_dir.with_dir(|dir| dir.insert(new_name, source.clone()))?;
        self.with_dir(|dir| match whiteout {
            Some(whiteout) => dir.insert(old_name, whiteout),
            None => drop(dir.remove(old_name)),
        })?;
        source.moved(&new_dir, now);
        if let Some(target) = &target {
            target.loses_name(now);
        }
        let gained = i32::from(source_dir) - i32::from(target_dir);
        if same_dir {
            self.dir_changed(-i32::from(target_dir), now);
        } else {
            self.dir_changed(-i32::from(source_dir), now);
            new_dir.dir_changed(gained, now);
        }
        Ok(())
    }

    fn readdir(&self, cookie: u64, emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> Result<()> {
        let state = self.state.lock();
        let Body::Directory(dir) = &state.body else {
            return Err(Errno::ENOTDIR);
        };
        for (&at, entry) in dir.entries.range(cookie..) {
            let more = emit(DirEntry {
                ino: entry.node.ino,
                file_type: Some(entry.node.file_type),
                name: &entry.name,
                next: at + 1,
            });
            if !more {
                break;
            }
        }
        Ok(())
    }

    fn readlink(&self) -> Result<Vec<u8>> {
        let state = self.state.lock();
        match &state.body {
            Body::Symlink(target) => Ok(target.to_vec()),
            _ => Err(Errno::EINVAL),
        }
    }

    fn privileged(&self) -> bool {
        let state = self.state.lock();
        state.perm & (S_ISUID | S_ISGID) != 0 || state.xattrs.contains(FILE_CAPS_XATTR)
    }

    fn acl(&self, kind: AclKind) -> Result<Option<Arc<Acl>>> {
        Ok(self.state.lock().acls.get(kind).cloned())
    }

    fn set_acl(&self, kind: AclKind, acl: Option<Arc<Acl>>, keeps_group_id: bool) -> Result<()> {
        let _rights = self.known().map(Known::changing_rights);
        let now = self.now();
        let mut state = self.change();
        let perm = state.perm;
        state.perm = state.acls.set(kind, acl, perm);
        if kind == AclKind::Access && !keeps_group_id {
            state.perm &= !S_ISGID;
        }
        state.ctime = state.time_of_change(now, &*self.fs.host);
        Ok(())
    }

    fn getxattr(&self, name: &[u8]) -> Result<Vec<u8>> {
        self.state.lock().xattrs.get(name)
    }

    fn listxattr(&self) -> Result<Vec<u8>> {
        let state = self.state.lock();
        Ok([state.acls.names(), state.xattrs.list()].concat())
    }

    /// Until the new value is there it needs room beside the old one.
    fn setxattr(&self, name: &[u8], value: &[u8], flags: u32) -> Result<()> {
        xattr::check_namespace(name)?;
        let now = self.now();
        let room = xattr::room(name, value);
        if !self.fs.inodes.take_all(room) {
            return Err(Errno::ENOSPC);
        }
        let mut state = self.change();
        let before = state.xattrs.room();
        let set = state.xattrs.set(name, value, flags);
        if set.is_ok() {
            state.ctime = state.time_of_change(now, &*self.fs.host);
        }
        self.fs.inodes.give(before + room - state.xattrs.room());
        set
    }

    fn removexattr(&self, name: &[u8]) -> Result<()> {
        let now = self.now();
        let mut state = self.change();
        let before = state.xattrs.room();
        state.xattrs.remove(name)?;
        self.fs.inodes.give(before - state.xattrs.room());
        state.ctime = state.time_of_change(now, &*self.fs.host);
        Ok(())
    }
}
