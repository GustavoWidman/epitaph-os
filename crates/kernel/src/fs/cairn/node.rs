//! An inode of a volume as the VFS has it.

use alloc::{
    boxed::Box,
    collections::BTreeMap,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    ops::Range,
    sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering},
};

use abi::{Errno, FallocFlags, Timespec};
use cairn::{Error, Kind, New, Volume};
use cred::{Cred, FILE_CAPS_XATTR};
use vfs::{
    ahead::{Faults, Marks, Nearby, Reads},
    flags, AccessTimes, Acl, AclKind, Acls, Arrival, Cached, Dev, DirEntry, DirectIo, FileOps,
    FileType, FileUsage, Handle, Inode, Known, Metadata, NewNode, NodeKind, Page, PageSet,
    RenameMode, RunSink, SetAttr, Tag, TimeSet, Times, Told, Watcher, WriteAt, WriteErrors,
    PAGE_SIZE, S_ISGID, S_ISUID, XATTR_CREATE, XATTR_REPLACE,
};

use super::{
    disk::Disk,
    errno,
    file::{Promised, Unsaved, UNIT},
    later, now, report, since_1970, Shared, INO64_GENERATION, PAGE,
};
use crate::{
    block::{
        pages::{Lookup, Pages},
        Completion, SECTOR_SIZE,
    },
    cgroup::memory::{Account, Choice, ForAll},
    sched,
    sync::{Mutex, RwLock, SpinLock, SpinLockGuard, WriteGuard},
    time,
};

const SECOND: i64 = 1_000_000_000;
/// The flags that `chattr` can change. The others mean nothing here.
const CHANGEABLE_FLAGS: u32 = flags::COMMON | flags::SYNCHRONOUS;
/// What [`Node`] knows about a file's capabilities.
const FILE_CAPS_UNKNOWN: u8 = 0;
const FILE_CAPS_NONE: u8 = 1;
const FILE_CAPS_SOME: u8 = 2;
/// What [`Node`] knows about a file's access control lists: nothing, that
/// there is none, that there is only a default one, or that there is one of
/// who may use it.
const ACLS_UNKNOWN: u8 = 0;
const ACLS_NONE: u8 = 1;
const ACLS_DEFAULT: u8 = 2;
const ACLS_ACCESS: u8 = 3;

/// The times that a change of an inode sets.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Stamps {
    /// `ctime` alone.
    Changed,
    /// `mtime` too.
    Both,
}

pub(super) struct Node {
    pub(super) shared: Arc<Shared>,
    pub(super) id: u64,
    pub(super) kind: Kind,
    /// The inode as the volume has it. Of a file being written the size there
    /// covers only what writeback handed on; `size` is the one programs see.
    pub(super) raw: SpinLock<cairn::Inode>,
    pub(super) size: AtomicU64,
    /// A modification time that the volume does not have yet, and what programs
    /// saw of the times. Writes set it in memory and writeback stores it, as
    /// Linux keeps the inode dirty. Its lock comes before that of `raw`.
    pub(super) times: SpinLock<Times<i64, time::Step>>,
    /// The blocks that the volume has of a file.
    pub(super) blocks: AtomicU64,
    /// The second until which reads leave the access time as it is, or 0
    /// for one that has to look. Whatever changes the inode resets it.
    read_until: AtomicI64,
    /// Those of [`flags::SYNCHRONOUS`] that `raw` has, for writes to ask
    /// without its lock.
    synchrony: AtomicU32,
    pub(super) pages: Pages,
    pub(super) unsaved: SpinLock<Unsaved>,
    /// The writebacks that lost data, for each `fsync` that has not told.
    pub(super) lost: WriteErrors,
    /// Locked after `unsaved`, if both are.
    pub(super) promised: SpinLock<Promised>,
    /// Held across a writeback of the file, so `fsync` waits for one
    /// another caller started, and a truncate does not take pages from it.
    pub(super) writeback: Mutex<()>,
    /// The generation of the volume that has the last change of the inode,
    /// and of what reading its data needs (size and blocks), so `fsync` and
    /// `fdatasync` commit only when the file needs it.
    pub(super) changed: AtomicU64,
    pub(super) data_changed: AtomicU64,
    usage: FileUsage,
    pub(super) reads: SpinLock<Reads>,
    /// Of a file that was mapped and not in memory.
    faults: SpinLock<Option<Box<Faults>>>,
    marks: Marks,
    /// Somebody mapped the file to run code in it.
    runs: AtomicBool,
    /// The names this directory was asked for: the inode each names, or
    /// `None` for a name it does not have.
    names: SpinLock<Names>,
    known: Known,
    tag: Tag,
    /// Serializes the changes to the file's data and size.
    pub(super) io: RwLock<()>,
    /// Shared mappings that may store to the file.
    pub(super) writable_maps: AtomicUsize,
    /// A truncate to nothing cut contents, and no writer closed the file
    /// since.
    emptied: AtomicBool,
    /// A name may be given to it though it has none, as to a new file of
    /// `O_TMPFILE`.
    linkable: AtomicBool,
    /// Whether the file has file capabilities, one of `FILE_CAPS_*`:
    /// every write asks. Changes and answers both hold the volume's lock.
    file_caps: AtomicU8,
    /// What is known of the access control lists, one of `ACLS_*`: every
    /// walk through a directory asks. Changes and answers both hold the
    /// volume's lock.
    knows_acls: AtomicU8,
    /// The lists, where `knows_acls` says that there are any.
    acls: SpinLock<Acls>,
    pub(super) me: Weak<Node>,
}

/// What a directory was asked for; see [`Node::names`].
type Names = BTreeMap<Vec<u8>, Option<u64>>;

/// The most names a directory keeps, so that a program that asks for ever
/// more of them does not fill memory.
const MAX_NAMES: usize = 1 << 16;

/// Forgets `names`, and returns about how many pages that frees.
fn forget(mut names: SpinLockGuard<'_, Names>) -> usize {
    let gone = core::mem::take(&mut *names);
    drop(names);
    (gone.len() * size_of::<(Vec<u8>, Option<u64>)>()).div_ceil(PAGE_SIZE)
}

fn timespec(time: i64) -> Timespec {
    Timespec {
        tv_sec: time.div_euclid(SECOND),
        tv_nsec: time.rem_euclid(SECOND),
    }
}

/// The time a volume can keep that is nearest to `time`: it reaches from 1677
/// to 2262.
fn nanoseconds(time: Timespec) -> i64 {
    time.tv_sec
        .saturating_mul(SECOND)
        .saturating_add(time.tv_nsec)
}

fn file_type(kind: Kind) -> FileType {
    match kind {
        Kind::Directory => FileType::Directory,
        Kind::File => FileType::Regular,
        Kind::Symlink => FileType::Symlink,
        Kind::CharDevice => FileType::CharDevice,
        Kind::BlockDevice => FileType::BlockDevice,
        Kind::Fifo => FileType::Fifo,
        Kind::Socket => FileType::Socket,
    }
}

/// The attributes a new object with `acls` starts with.
fn stored_acls(acls: &Acls) -> Vec<(&'static [u8], Vec<u8>)> {
    [AclKind::Default, AclKind::Access]
        .into_iter()
        .filter_map(|kind| Some((kind.xattr(), acls.get(kind)?.to_xattr(|_, id| Some(id)))))
        .collect()
}

impl Node {
    /// Inode `id`, the one already in use if there is one.
    pub(super) fn get(shared: &Arc<Shared>, id: u64) -> Result<Arc<Node>, Errno> {
        if let Some(node) = shared.nodes.lock().get(&id) {
            return Ok(node.clone());
        }
        shared
            .volume
            .look(|volume| Node::insert(shared, volume, id))
    }

    /// The node of the inode `id`, as `volume` has it, made from it unless
    /// one is cached. Which generation changed the inode last is not known
    /// any more, so it is taken to be the next.
    fn insert(shared: &Arc<Shared>, volume: &Volume<Disk>, id: u64) -> cairn::Result<Arc<Node>> {
        let raw = volume.inode(id)?;
        Node::insert_with(shared, volume, id, raw, Times::of_known(raw.ctime))
    }

    /// [`Node::insert`] for an inode that was just made, which no program has
    /// looked at.
    fn insert_new(
        shared: &Arc<Shared>,
        volume: &Volume<Disk>,
        id: u64,
    ) -> cairn::Result<Arc<Node>> {
        Node::insert_with(shared, volume, id, volume.inode(id)?, Times::of_new())
    }

    fn insert_with(
        shared: &Arc<Shared>,
        volume: &Volume<Disk>,
        id: u64,
        raw: cairn::Inode,
        times: Times<i64, time::Step>,
    ) -> cairn::Result<Arc<Node>> {
        let blocks = match raw.kind {
            Kind::File => volume.blocks(id)?,
            _ => 0,
        };
        let knows_acls = match volume.attributes(id).next().transpose()? {
            Some(_) => ACLS_UNKNOWN,
            None => ACLS_NONE,
        };
        let generation = volume.generation() + 1;
        let _for_all = ForAll::begin();
        let mut nodes = shared.nodes.lock();
        if let Some(node) = nodes.get(&id) {
            return Ok(node.clone());
        }
        let node = Arc::new_cyclic(|me| Node {
            shared: shared.clone(),
            id,
            kind: raw.kind,
            size: AtomicU64::new(raw.size as u64),
            synchrony: AtomicU32::new(raw.flags & flags::SYNCHRONOUS),
            raw: SpinLock::new(raw),
            times: SpinLock::new(times),
            blocks: AtomicU64::new(blocks as u64),
            read_until: AtomicI64::new(0),
            pages: Pages::of_checked_file(),
            unsaved: SpinLock::new(Unsaved::default()),
            lost: WriteErrors::default(),
            promised: SpinLock::new(Promised::default()),
            writeback: Mutex::new(()),
            changed: AtomicU64::new(generation),
            data_changed: AtomicU64::new(generation),
            usage: FileUsage::default(),
            reads: SpinLock::new(Reads::default()),
            faults: SpinLock::new(None),
            marks: Marks::default(),
            runs: AtomicBool::new(false),
            names: SpinLock::new(BTreeMap::new()),
            known: Known::default(),
            tag: Tag::default(),
            io: RwLock::new(()),
            writable_maps: AtomicUsize::new(0),
            emptied: AtomicBool::new(false),
            linkable: AtomicBool::new(false),
            file_caps: AtomicU8::new(FILE_CAPS_UNKNOWN),
            knows_acls: AtomicU8::new(knows_acls),
            acls: SpinLock::new(Acls::default()),
            me: me.clone(),
        });
        nodes.insert(id, node.clone());
        Ok(node)
    }

    /// Whether nothing but the filesystem's list, which is locked, holds the
    /// node, and nothing needs it there.
    pub(super) fn is_unused(self: &Arc<Node>) -> bool {
        Arc::strong_count(self) == 1 && self.id != cairn::ROOT && self.is_named()
    }

    /// Whether some directory has the object, or it is the root.
    pub(super) fn is_named(&self) -> bool {
        self.raw.lock().links != 0
    }

    pub(super) fn has_no_pages(&self) -> bool {
        self.pages.is_empty()
    }

    pub(super) fn page_count(&self) -> usize {
        self.pages.len()
    }

    pub(super) fn has_pages_of(&self, account: Option<&Account>) -> bool {
        self.pages.has_of(account)
    }

    /// Drops every clean page no one holds or maps and the names; returns
    /// about how many pages that frees.
    pub(super) fn drop_clean(&self) -> usize {
        self.reclaim_of(&Choice::all(), usize::MAX) + forget(self.names.lock())
    }

    /// Drops every page, of a file that nothing holds any more.
    pub(super) fn forget_pages(&self) {
        self.pages.forget_all();
    }

    /// Forgets the names, unless somebody has their lock.
    pub(super) fn try_forget_names(&self) -> usize {
        self.names.try_lock().map_or(0, forget)
    }

    /// The size programs see.
    pub(super) fn size(&self) -> u64 {
        self.size.load(Ordering::Acquire)
    }

    /// Takes the inode as a change left it in `volume`, and records the
    /// generation that will have it as the file's latest change, and as its
    /// latest change of the data's shape with `data`.
    pub(super) fn changed(&self, volume: &mut Volume<Disk>, data: bool) {
        let raw = volume.look(|volume| volume.inode(self.id));
        // One that is gone has nothing to be recorded any more.
        if matches!(raw, Err(Error::Missing)) {
            return;
        }
        let generation = volume.generation() + 1;
        self.changed.store(generation, Ordering::Release);
        if data {
            self.data_changed.store(generation, Ordering::Release);
        }
        if let Ok(raw) = raw {
            *self.raw.lock() = raw;
        }
        self.read_until.store(0, Ordering::Relaxed);
    }

    /// Takes the inode as [`Node::changed`] does, after a change that set the
    /// times `what`. They become later ones if a program saw a `ctime` that is
    /// not before this one, which it may have done until the change was over.
    pub(super) fn stamped(&self, volume: &mut Volume<Disk>, data: bool, what: Stamps) {
        self.changed(volume, data);
        if !self.hides_change(what) {
            return;
        }
        let time = later();
        let again = volume.update(self.id, |inode| {
            inode.ctime = time;
            if what == Stamps::Both {
                inode.mtime = time;
            }
        });
        // The change itself is made. One that went with its last name has no
        // times any more.
        if again.is_ok() {
            self.changed(volume, data);
        }
    }

    /// Whether a program could miss the change that `raw` has, which set the
    /// times `what`.
    fn hides_change(&self, what: Stamps) -> bool {
        let mut times = self.times.lock();
        let raw = self.raw.lock();
        // That of a write before the change has nothing to say any more.
        if what == Stamps::Both && times.written.is_some_and(|written| written <= raw.mtime) {
            times.written = None;
        }
        let (_, ctime) = times.of((raw.mtime, raw.ctime));
        times.hides(ctime)
    }

    /// [`Inode::metadata`], which programs get to see if it is `to_show`.
    fn metadata_for(&self, to_show: bool) -> Metadata {
        // Blocks promised to pages count as the file's, as on Linux.
        let blocks = self.blocks.load(Ordering::Relaxed) + self.promised.lock().len() as u64;
        let mut times = self.times.lock();
        let raw = *self.raw.lock();
        let (mtime, ctime) = times.of((raw.mtime, raw.ctime));
        if to_show {
            times.show(ctime);
        }
        drop(times);
        let size = match raw.kind {
            Kind::File => self.size(),
            _ => raw.size as u64,
        };
        // Data that is in the tree counts as allocated too.
        let blocks = match blocks {
            0 if raw.kind != Kind::File || (raw.size as u64) < PAGE => {
                (raw.size as u64).div_ceil(512)
            }
            blocks => blocks * (PAGE / 512),
        };
        Metadata {
            ino: self.id,
            file_type: file_type(raw.kind),
            perm: u32::from(raw.perm),
            nlink: raw.links,
            uid: raw.uid,
            gid: raw.gid,
            is_decided_elsewhere: false,
            may_have_acl: matches!(
                self.knows_acls.load(Ordering::Acquire),
                ACLS_UNKNOWN | ACLS_ACCESS
            ),
            rdev: Dev::decode(u64::from(raw.rdev)),
            size,
            blocks,
            atime: timespec(raw.atime),
            mtime: timespec(mtime),
            ctime: timespec(ctime),
        }
    }

    /// Records that the file's data changed, for the writeback to store.
    pub(super) fn modified(&self) {
        let mut times = self.times.lock();
        let stored = || {
            let raw = self.raw.lock();
            (raw.mtime, raw.ctime)
        };
        let of = |(time, step)| (since_1970(time), step);
        let now = || of(time::timestamp_in_step());
        let later = || of(time::later_in_step());
        if times.write(stored, time::Step::lasts, now, later) {
            self.read_until.store(0, Ordering::Relaxed);
        }
    }

    /// Keeps what `name` stands for, for a caller that holds the lock of the
    /// volume.
    fn name(&self, name: &[u8], id: Option<u64>) {
        let _for_all = ForAll::begin();
        let mut names = self.names.lock();
        if let Some(entry) = names.get_mut(name) {
            *entry = id;
            return;
        }
        let gone = match names.len() >= MAX_NAMES {
            true => core::mem::take(&mut *names),
            false => Names::new(),
        };
        names.insert(name.to_vec(), id);
        drop(names);
        drop(gone);
    }

    /// What `name` stands for in `volume`.
    fn named(&self, volume: &Volume<Disk>, name: &[u8]) -> cairn::Result<Option<u64>> {
        if let Some(id) = self.names.lock().get(name).copied() {
            return Ok(id);
        }
        match volume.lookup(self.id, name) {
            Ok(id) => Ok(Some(id)),
            Err(Error::Missing) => Ok(None),
            Err(err) => Err(err),
        }
    }

    fn dir(&self) -> Result<(), Errno> {
        match self.kind {
            Kind::Directory => Ok(()),
            _ => Err(Errno::ENOTDIR),
        }
    }

    pub(super) fn data(&self) -> Result<(), Errno> {
        match self.kind {
            Kind::File => Ok(()),
            Kind::Directory => Err(Errno::EISDIR),
            _ => Err(Errno::EINVAL),
        }
    }

    /// [`Node::data`] of a file that may change.
    fn changeable(&self) -> Result<(), Errno> {
        if self.raw.lock().flags & flags::IMMUTABLE != 0 {
            return Err(Errno::EPERM);
        }
        self.data()?;
        self.shared.writable()
    }

    /// Takes the right to change the file's data. `EAGAIN` for a caller that
    /// must not wait, while somebody else has it.
    fn changing(&self) -> Result<WriteGuard<'_, ()>, Errno> {
        match sched::may_wait() {
            true => Ok(self.io.write()),
            false => self.io.try_write().ok_or(Errno::EAGAIN),
        }
    }

    /// The node behind `inode`, which must be of the same filesystem:
    /// `EXDEV` otherwise.
    fn of<'a>(&self, inode: &'a Arc<dyn Inode>) -> Result<&'a Node, Errno> {
        let any: &dyn core::any::Any = &**inode;
        match any.downcast_ref::<Node>() {
            Some(node) if Arc::ptr_eq(&node.shared, &self.shared) => Ok(node),
            _ => Err(Errno::EXDEV),
        }
    }

    /// The access control lists of the file, for a caller that holds the
    /// lock of the volume, or what is wrong with those that it has.
    fn acls_in(&self, volume: &Volume<Disk>) -> cairn::Result<Result<Acls, Errno>> {
        match self.knows_acls.load(Ordering::Acquire) {
            ACLS_NONE => return Ok(Ok(Acls::default())),
            ACLS_UNKNOWN => {}
            _ => return Ok(Ok(self.acls.lock().clone())),
        }
        let mut acls = Acls::default();
        for attribute in volume.attributes(self.id) {
            let (name, value) = attribute?;
            let Some(kind) = AclKind::of_xattr(name) else {
                continue;
            };
            let acl = match Acl::from_xattr(value) {
                Ok(acl) => acl.map(Arc::new),
                Err(err) => return Ok(Err(err)),
            };
            match kind {
                AclKind::Access => acls.access = acl,
                AclKind::Default => acls.default = acl,
            }
        }
        self.keep_acls(acls.clone());
        Ok(Ok(acls))
    }

    fn has_attribute(&self, volume: &Volume<Disk>, name: &[u8]) -> cairn::Result<bool> {
        match volume.attribute(self.id, name) {
            Err(Error::Missing) => Ok(false),
            value => value.map(|_| true),
        }
    }

    /// Keeps `acls`, which the file has, for a caller that holds the lock of
    /// the volume.
    fn keep_acls(&self, acls: Acls) {
        let known = match (&acls.access, &acls.default) {
            (Some(_), _) => ACLS_ACCESS,
            (None, Some(_)) => ACLS_DEFAULT,
            (None, None) => ACLS_NONE,
        };
        let old = core::mem::replace(&mut *self.acls.lock(), acls);
        self.knows_acls.store(known, Ordering::Release);
        drop(old);
    }

    /// Writes the list of `kind` in `acls` down, or removes the one that the
    /// volume has if there is none.
    fn store_acl(
        &self,
        volume: &mut Volume<Disk>,
        kind: AclKind,
        acls: &Acls,
    ) -> Result<(), Errno> {
        let value = acls.get(kind).map(|acl| acl.to_xattr(|_, id| Some(id)));
        match volume.set_attribute(self.id, kind.xattr(), value.as_deref()) {
            Err(Error::Missing) if value.is_none() => Ok(()),
            stored => stored.map_err(report),
        }
    }

    /// Makes what `node` asks for in this directory, with a name or without.
    fn make(&self, name: Option<&[u8]>, node: NewNode<'_>) -> Result<Arc<Node>, Errno> {
        self.dir()?;
        self.shared.room_for_names()?;
        let (kind, target, rdev) = match node.kind {
            NodeKind::Regular => (Kind::File, &[][..], Dev::default()),
            NodeKind::Directory => (Kind::Directory, &[][..], Dev::default()),
            NodeKind::Symlink { target } => (Kind::Symlink, target, Dev::default()),
            NodeKind::CharDevice(dev) => (Kind::CharDevice, &[][..], dev),
            NodeKind::BlockDevice(dev) => (Kind::BlockDevice, &[][..], dev),
            NodeKind::Fifo => (Kind::Fifo, &[][..], Dev::default()),
            NodeKind::Socket => (Kind::Socket, &[][..], Dev::default()),
        };
        if target.len() >= PAGE_SIZE {
            return Err(Errno::ENAMETOOLONG);
        }
        let stored = stored_acls(&node.acls);
        let attributes: Vec<(&[u8], &[u8])> = stored
            .iter()
            .map(|(name, value)| (*name, value.as_slice()))
            .collect();
        let new = New {
            kind,
            perm: node.perm as u16,
            flags: self.raw.lock().flags & inherited_flags(kind),
            uid: node.uid,
            gid: node.gid,
            rdev: u32::try_from(rdev.encode()).map_err(|_| Errno::EINVAL)?,
            attributes: &attributes,
        };
        let mut volume = self.shared.to_change()?;
        let id = match name {
            Some(name) => volume.create(self.id, name, &new, target),
            None => volume.unnamed(&new),
        }
        .map_err(report)?;
        let made = volume
            .look(|volume| Node::insert_new(&self.shared, volume, id))
            .map_err(report)?;
        made.keep_acls(node.acls);
        match name {
            Some(name) => {
                self.stamped(&mut volume, false, Stamps::Both);
                self.name(name, Some(id));
            }
            None => drop(self.shared.orphans.lock().insert(id)),
        }
        Ok(made)
    }

    fn remove(&self, name: &[u8], directory: bool) -> Result<(), Errno> {
        self.dir()?;
        let _changing = self.known.changing(name);
        {
            let mut volume = self.shared.to_change()?;
            let (id, raw) = volume
                .look(|volume| {
                    let id = volume.lookup(self.id, name)?;
                    Ok((id, volume.inode(id)?))
                })
                .map_err(report)?;
            match (raw.kind == Kind::Directory, directory) {
                (true, false) => return Err(Errno::EISDIR),
                (false, true) => return Err(Errno::ENOTDIR),
                _ => {}
            }
            self.losing_a_name(&mut volume, id, raw, |volume, keep| {
                volume.unlink(self.id, name, keep)
            })?;
            self.stamped(&mut volume, false, Stamps::Both);
            self.name(name, None);
        }
        self.shared.after_change();
        Ok(())
    }

    /// Has `change` take a name from the inode `id`, which is `raw`. If it is
    /// the last, the inode goes with it, or becomes an orphan if somebody uses
    /// it or it is large, which `change` is told. A directory without a name
    /// has nothing in it, so it always goes.
    fn losing_a_name(
        &self,
        volume: &mut Volume<Disk>,
        id: u64,
        raw: cairn::Inode,
        change: impl FnOnce(&mut Volume<Disk>, bool) -> cairn::Result<()>,
    ) -> Result<(), Errno> {
        if raw.links > 1 {
            change(volume, true).map_err(report)?;
            self.shared.refresh(volume, id);
            return Ok(());
        }
        let is_directory = raw.kind == Kind::Directory;
        let is_large = volume.is_large(id);
        let (in_use, unused) = match is_large {
            // It stays like one in use. The next commit frees it in parts,
            // which is the flusher's if no other comes before.
            true => {
                volume
                    .look(|volume| Node::insert(&self.shared, volume, id))
                    .map_err(report)?;
                (true, None)
            }
            false => self.shared.take_unused(id),
        };
        let changed = change(volume, in_use && !is_directory);
        self.shared.taken(unused, changed.is_err());
        changed.map_err(report)?;
        if in_use && !is_directory {
            // The next commit frees it if nothing holds it by then.
            self.shared.orphans.lock().insert(id);
            self.shared.refresh(volume, id);
        } else if in_use {
            // Who holds it finds an empty directory without a name.
            let node = self.shared.nodes.lock().remove(&id);
            if let Some(node) = node {
                node.raw.lock().links = 0;
                forget(node.names.lock());
            }
        }
        Ok(())
    }

    /// Writes back the file `old_name` of this directory before a rename
    /// puts it in the place of `new_name` of `target`, so a crash after the
    /// rename finds the old contents or the new, not an empty file. Programs
    /// replace files that way without an `fsync`, and Linux starts the
    /// writeback then too.
    fn write_back_source(
        &self,
        old_name: &[u8],
        target: &Node,
        new_name: &[u8],
    ) -> Result<(), Errno> {
        let names = self.shared.volume.look(|volume| {
            Ok((
                self.named(volume, old_name)?,
                target.named(volume, new_name)?,
            ))
        })?;
        let (Some(source), Some(_)) = names else {
            return Ok(());
        };
        let node = self.shared.nodes.lock().get(&source).cloned();
        if let Some(node) = node {
            // An error is the file's next `fsync`'s to tell.
            let _ = node.write_back();
        }
        Ok(())
    }
}

/// A read for `O_DIRECT`, whose pages are on their way to the cache.
struct DirectRead {
    node: Arc<Node>,
    offset: u64,
    len: usize,
    /// Says when the disk is done, if it has to read the first page.
    done: Option<Arc<Completion>>,
}

impl DirectIo for DirectRead {
    fn watch(&self, watcher: Arc<dyn Watcher>) -> bool {
        self.done.as_ref().is_some_and(|done| done.watch(watcher))
    }

    fn finish(
        self: Box<Self>,
        sink: &mut dyn FnMut(&[u8]) -> vfs::Result<usize>,
    ) -> vfs::Result<usize> {
        // The disk is at it, and that wait is not one that `RWF_NOWAIT` keeps
        // a direct read from.
        sched::patiently(|| self.node.read_pieces(self.offset, self.len, sink))
    }
}

/// The flags that what is made in a directory has from it, if it is of
/// `kind`.
fn inherited_flags(kind: Kind) -> u32 {
    flags::NODUMP
        | flags::NOATIME
        | match kind {
            Kind::Directory => flags::SYNCHRONOUS,
            Kind::File => flags::SYNC,
            _ => 0,
        }
}

impl Inode for Node {
    fn open(&self, _cred: &Cred) -> vfs::Result<Option<Arc<dyn FileOps>>> {
        self.shared.is_up()?;
        Ok(None)
    }

    fn usage(&self) -> Option<&FileUsage> {
        Some(&self.usage)
    }

    fn tag(&self) -> Option<&Tag> {
        Some(&self.tag)
    }

    fn filesystem(&self) -> Option<Dev> {
        Some(self.shared.device.dev)
    }

    fn known(&self) -> Option<&Known> {
        (self.kind == Kind::Directory).then_some(&self.known)
    }

    fn file_flags(&self) -> Option<u32> {
        matches!(self.kind, Kind::File | Kind::Directory).then(|| self.raw.lock().flags)
    }

    fn set_file_flags(&self, flags: u32) -> vfs::Result<()> {
        let _io = self.io.write();
        {
            let mut volume = self.shared.to_change()?;
            let old = self.raw.lock().flags;
            let only_of_directories = flags & flags::DIRSYNC != 0 && self.kind == Kind::File;
            if flags & !CHANGEABLE_FLAGS != 0 || only_of_directories {
                return Err(Errno::EOPNOTSUPP);
            }
            if old != flags && old & flags & flags::IMMUTABLE != 0 {
                return Err(Errno::EPERM);
            }
            let now = volume.now;
            volume
                .update(self.id, |inode| (inode.flags, inode.ctime) = (flags, now))
                .map_err(report)?;
            self.stamped(&mut volume, false, Stamps::Changed);
            let synchrony = flags & flags::SYNCHRONOUS;
            self.synchrony.store(synchrony, Ordering::Relaxed);
        }
        self.shared.after_change();
        Ok(())
    }

    fn awaits_access(&self, times: AccessTimes) -> bool {
        match self.read_until.load(Ordering::Relaxed) {
            i64::MAX => false,
            until => times == AccessTimes::Strict || time::seconds() >= until,
        }
    }

    fn accessed(&self, how: AccessTimes) {
        const DAY: i64 = 86400;
        let now = now();
        {
            // A change comes before both locks, or resets the answer.
            let times = self.times.lock();
            let raw = self.raw.lock();
            let (mtime, ctime) = times.of((raw.mtime, raw.ctime));
            let until = if raw.flags & (flags::IMMUTABLE | flags::NOATIME) != 0
                || !matches!(raw.kind, Kind::File | Kind::Directory | Kind::Symlink)
            {
                i64::MAX
            } else if raw.atime > mtime.max(ctime) {
                raw.atime / SECOND + DAY
            } else {
                0
            };
            self.read_until.store(until, Ordering::Relaxed);
            let is_kept = match how {
                AccessTimes::Relative => now / SECOND < until,
                AccessTimes::Strict => until == i64::MAX,
            };
            // Many reads may come in one step of the clock.
            if is_kept || raw.atime == now {
                return;
            }
        }
        {
            let Ok(mut volume) = self.shared.to_change() else {
                return;
            };
            // Without room for it the time stays as it is.
            if volume.update(self.id, |inode| inode.atime = now).is_err() {
                return;
            }
            self.changed(&mut volume, false);
        }
        // Whoever changes something next does it for one that cannot wait.
        if sched::may_wait() {
            self.shared.after_change();
        }
    }

    fn statx_fields(&self, mask: u32, stat: &mut abi::Statx) {
        let raw = self.raw.lock();
        stat.stx_attributes_mask |= u64::from(flags::STATX_ATTR_FLAGS);
        stat.stx_attributes |= u64::from(raw.flags & flags::STATX_ATTR_FLAGS);
        if mask & flags::STATX_BTIME != 0 {
            let time = timespec(raw.birth);
            stat.stx_mask |= flags::STATX_BTIME;
            stat.stx_btime.tv_sec = time.tv_sec;
            stat.stx_btime.tv_nsec = time.tv_nsec as u32;
        }
        if mask & flags::STATX_DIOALIGN != 0 && raw.kind == Kind::File {
            stat.stx_mask |= flags::STATX_DIOALIGN;
            stat.stx_dio_mem_align = SECTOR_SIZE as u32;
            stat.stx_dio_offset_align = self.shared.device.disk.logical();
        }
        if mask & flags::STATX_WRITE_ATOMIC != 0 && raw.kind == Kind::File {
            stat.stx_mask |= flags::STATX_WRITE_ATOMIC;
            stat.stx_attributes_mask |= u64::from(flags::STATX_ATTR_WRITE_ATOMIC);
            stat.stx_attributes |= u64::from(flags::STATX_ATTR_WRITE_ATOMIC);
            stat.stx_atomic_write_unit_min = PAGE as u32;
            stat.stx_atomic_write_unit_max = (UNIT * PAGE) as u32;
            stat.stx_atomic_write_segments_max = 1;
        }
    }

    fn metadata(&self) -> Metadata {
        self.metadata_for(false)
    }

    fn metadata_to_show(&self) -> Metadata {
        self.metadata_for(true)
    }

    fn setattr(&self, attr: &SetAttr) -> vfs::Result<()> {
        if self.raw.lock().flags & flags::IMMUTABLE != 0 {
            return Err(Errno::EPERM);
        }
        let rights = self.known().filter(|_| attr.changes_rights());
        let _rights = rights.map(Known::changing_rights);
        if let Some(size) = attr.size {
            self.data()?;
            let _io = self.io.write();
            let had_contents = self.size() > 0;
            self.truncate(size)?;
            if size == 0 && had_contents {
                self.emptied.store(true, Ordering::Release);
            }
        }
        let changes_more = attr.perm.is_some()
            || attr.uid.is_some()
            || attr.gid.is_some()
            || attr.atime.is_some()
            || attr.mtime.is_some();
        if attr.size.is_none() || changes_more {
            let mut volume = self.shared.to_change()?;
            if let Some(perm) = attr.perm {
                let mut acls = volume
                    .look(|volume| self.acls_in(volume))
                    .map_err(report)??;
                if acls.access.is_some() {
                    acls.set_perm(perm);
                    self.store_acl(&mut volume, AclKind::Access, &acls)?;
                    self.keep_acls(acls);
                }
            }
            let now = volume.now;
            let time = |set: TimeSet| match set {
                TimeSet::Now => now,
                TimeSet::At(at) => nanoseconds(at),
            };
            volume
                .update(self.id, |inode| {
                    inode.perm = attr.perm.map_or(inode.perm, |perm| perm as u16);
                    inode.uid = attr.uid.unwrap_or(inode.uid);
                    inode.gid = attr.gid.unwrap_or(inode.gid);
                    inode.atime = attr.atime.map_or(inode.atime, time);
                    inode.mtime = attr.mtime.map_or(inode.mtime, time);
                    inode.ctime = now;
                })
                .map_err(report)?;
            let what = match attr.mtime {
                Some(TimeSet::Now) => Stamps::Both,
                _ => Stamps::Changed,
            };
            self.stamped(&mut volume, false, what);
            if attr.mtime.is_some() {
                self.times.lock().written = None;
            }
        }
        self.shared.after_change();
        Ok(())
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> vfs::Result<usize> {
        self.shared.is_up()?;
        let mut done = 0;
        self.read_pieces(offset, buf.len(), &mut |piece| {
            buf[done..done + piece.len()].copy_from_slice(piece);
            done += piece.len();
            Ok(piece.len())
        })
    }

    fn read_to(
        &self,
        offset: u64,
        len: usize,
        sink: &mut dyn FnMut(&[u8]) -> vfs::Result<usize>,
    ) -> vfs::Result<usize> {
        self.shared.is_up()?;
        self.read_pieces(offset, len, sink)
    }

    fn read_runs(&self, offset: u64, len: usize, sink: &mut RunSink<'_>) -> vfs::Result<usize> {
        self.read_page_runs(offset, len, sink)
    }

    fn next_data(&self, from: u64) -> vfs::Result<Option<Range<u64>>> {
        self.data()?;
        self.data_from(from)
    }

    fn write_at(&self, at: WriteAt, buf: &[u8]) -> vfs::Result<(usize, u64)> {
        self.write_from(at, buf.len(), &mut |done, dst| {
            dst.copy_from_slice(&buf[done..done + dst.len()]);
            Ok(dst.len())
        })
    }

    fn write_from(
        &self,
        at: WriteAt,
        len: usize,
        fill: &mut dyn FnMut(usize, &mut [u8]) -> vfs::Result<usize>,
    ) -> vfs::Result<(usize, u64)> {
        self.changeable()?;
        if !sched::may_wait() && self.shared.throttles() {
            return Err(Errno::EAGAIN);
        }
        self.shared.throttle(self, len.div_ceil(PAGE_SIZE));
        let _io = self.changing()?;
        self.write_pages(at, len, fill)
    }

    fn may_not_wait(&self) -> bool {
        true
    }

    fn direct_alignment(&self) -> Option<u64> {
        self.data().ok()?;
        Some(u64::from(self.shared.device.disk.logical()))
    }

    /// Reads through the cache, where what is read is compared with its
    /// checksum.
    fn start_direct_read(&self, offset: u64, len: usize) -> vfs::Result<Box<dyn DirectIo>> {
        self.shared.is_up()?;
        self.data()?;
        let node = self.me.upgrade().ok_or(Errno::EIO)?;
        let len = (len as u64).min(self.size().saturating_sub(offset)) as usize;
        let first = match len {
            0 => Lookup::Absent,
            _ => self.load(offset / PAGE..(offset + len as u64).div_ceil(PAGE))?,
        };
        Ok(Box::new(DirectRead {
            node,
            offset,
            len,
            done: match first {
                Lookup::Loading(_, done) => Some(done),
                _ => None,
            },
        }))
    }

    /// Hands whole pages to the volume before this returns, as one change each
    /// up to an extent. What does not start and end on a page goes through the
    /// cache, as the volume needs a checksum of whole ones.
    fn write_direct(&self, at: WriteAt, buf: &[u8]) -> vfs::Result<(usize, u64)> {
        if !sched::may_wait() {
            return Err(Errno::EAGAIN);
        }
        let is_whole = |offset: u64| {
            offset.is_multiple_of(PAGE) && buf.len().is_multiple_of(PAGE_SIZE) && !buf.is_empty()
        };
        if matches!(at, WriteAt::End) || matches!(at, WriteAt::Offset(offset) if is_whole(offset)) {
            self.changeable()?;
            let _io = self.io.write();
            let offset = match at {
                WriteAt::Offset(offset) => offset,
                WriteAt::End => self.size(),
            };
            if is_whole(offset) {
                let written = self.write_through(offset, buf)?;
                return Ok((written, offset + written as u64));
            }
        }
        let written = self.write_at(at, buf)?;
        self.write_back()?;
        Ok(written)
    }

    fn arrival(&self, offset: u64, watcher: &Arc<dyn Watcher>) -> Arrival {
        match self.pages.get(offset / PAGE) {
            Lookup::Ready(_) => Arrival::Here,
            Lookup::Loading(_, done) if done.watch(watcher.clone()) => Arrival::Coming,
            Lookup::Loading(..) => Arrival::Here,
            Lookup::Absent => Arrival::Unknown,
        }
    }

    fn with_page(
        &self,
        index: u64,
        _create: bool,
        visit: &mut dyn FnMut(Option<&Page>),
    ) -> vfs::Result<()> {
        self.data()?;
        if index >= self.file_pages() {
            return Err(Errno::ENXIO);
        }
        self.pages.with_mappable(index, |page| match page {
            Some(page) => {
                visit(Some(page));
                Ok(())
            }
            None => Err(Errno::EAGAIN),
        })
    }

    fn reads_on(&self, mapped: &Range<u64>) -> bool {
        self.marks.any_in(mapped)
    }

    fn read_on(&self, mapped: &Range<u64>) {
        let holds = |index| self.pages.holds(index);
        let most = self.shared.device.disk.read_ahead();
        let next = {
            let mut faults = self.faults.lock();
            let faults = faults.get_or_insert_default();
            faults.read_on(&self.marks, mapped, holds, most)
        };
        if let Some(next) = next {
            // A page that cannot be read fails its own reader.
            let _ = self.load(next);
        }
    }

    fn will_run(&self) {
        self.runs.store(true, Ordering::Relaxed);
    }

    fn load_page(&self, index: u64, nearby: Nearby) -> vfs::Result<()> {
        self.data()?;
        if index >= self.file_pages() {
            return Err(Errno::ENXIO);
        }
        self.pages.stand_by(index);
        if matches!(self.pages.get(index), Lookup::Absent) {
            let runs = self.runs.load(Ordering::Relaxed);
            let most = self.shared.device.disk.read_ahead();
            let (first, all) = {
                let mut faults = self.faults.lock();
                let faults = faults.get_or_insert_default();
                faults.plan(&self.marks, index, nearby, runs, most)
            };
            // In requests of their own, so that this fault waits for few.
            // A page that cannot be read fails its own reader.
            for range in [first.clone(), first.end..all.end, all.start..first.start] {
                let _ = self.load(range);
            }
        }
        self.page(index, index..index + 1).map(drop)
    }

    fn with_pages(&self, range: Range<u64>, visit: &mut dyn FnMut(u64, &Page)) -> vfs::Result<()> {
        self.data()?;
        let range = range.start..range.end.min(self.file_pages());
        self.pages.each_ready(range, visit);
        Ok(())
    }

    fn map_writable(&self) -> vfs::Result<()> {
        self.shared.is_up()?;
        self.writable_maps.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    fn unmap_writable(&self) {
        self.writable_maps.fetch_sub(1, Ordering::AcqRel);
    }

    /// Starts writing back a file that was emptied and written again.
    /// Programs replace a file's contents that way without an `fsync`, and
    /// the next commit, which may be another file's, makes the empty file
    /// durable: the sooner the new contents follow, the fewer crashes find
    /// it empty. Linux starts the writeback at the same point.
    fn writer_closed(&self) {
        if self.emptied.swap(false, Ordering::AcqRel) {
            self.shared.write_back_soon(self.id);
        }
    }

    fn tracks_writes(&self) -> bool {
        true
    }

    fn page_writable(&self, index: u64) -> bool {
        self.unsaved.lock().dirty.contains(index)
    }

    fn page_stored(&self, index: u64) -> bool {
        if self.changeable().is_err() {
            return false;
        }
        // The writeback that takes the page takes the time after it.
        let unsaved = self.unsaved.lock();
        let takes = unsaved.dirty.contains(index);
        if takes {
            self.modified();
        }
        takes
    }

    fn page_mkwrite(&self, index: u64) -> vfs::Result<()> {
        self.changeable()?;
        self.shared.throttle(self, 1);
        self.dirty_mapped(index)
    }

    fn ready_ahead(&self, pages: Range<u64>) {
        let _ = self.changeable().and_then(|()| self.ready_stores(pages));
    }

    fn lost(&self) -> Option<&WriteErrors> {
        Some(&self.lost)
    }

    fn synchrony(&self) -> u32 {
        self.synchrony.load(Ordering::Relaxed) | self.shared.synchrony.get()
    }

    /// Waits even for a write that must not, as on Linux: it is made by then,
    /// and only the disk is left to wait for.
    fn fsync_told(&self, datasync: bool, told: &Told) -> vfs::Result<()> {
        sched::patiently(|| self.sync_to_disk(datasync, told))
    }

    /// Has the whole file written, as that is what a writeback takes.
    fn start_writing(&self, pages: Range<u64>) {
        {
            let mut unsaved = self.unsaved.lock();
            if unsaved.dirty.runs(pages).next().is_none() {
                return;
            }
            unsaved.is_asked = true;
        }
        self.shared.write_back_soon(self.id);
    }

    fn finish_writing(&self, pages: Range<u64>, told: &Told) -> vfs::Result<()> {
        let must_wait = {
            let unsaved = self.unsaved.lock();
            let is_writing = unsaved.writing.runs(pages).next().is_some();
            unsaved.is_asked || is_writing
        };
        let written = match must_wait {
            true => self.write_back(),
            false => Ok(()),
        };
        self.lost.tell(told).and(written)
    }

    fn fallocate(&self, mode: FallocFlags, offset: u64, len: u64) -> vfs::Result<()> {
        self.changeable()?;
        let end = offset
            .checked_add(len)
            .filter(|&end| end <= cairn::MAX_SIZE as u64)
            .ok_or(Errno::EFBIG)?;
        if len == 0 {
            return Err(Errno::EINVAL);
        }
        // The format has no blocks without data, so it cannot promise any.
        if mode != FallocFlags::FALLOC_FL_PUNCH_HOLE | FallocFlags::FALLOC_FL_KEEP_SIZE {
            return Err(Errno::EOPNOTSUPP);
        }
        {
            let _io = self.io.write();
            self.punch(offset, end)?;
        }
        self.shared.after_change();
        Ok(())
    }

    fn will_need(&self, range: Range<u64>) {
        // A page that cannot be read fails its reader later.
        let _ = self.load(range);
    }

    fn wont_need(&self, range: Range<u64>) {
        let keep = |index| self.unsaved.lock().contains(index);
        self.pages.let_go(range, &keep);
    }

    fn cached(&self, range: Range<u64>) -> vfs::Result<Cached> {
        let count = |pages: &PageSet| {
            let runs = pages.runs(range.clone());
            runs.map(|run| run.end - run.start).sum::<u64>()
        };
        let (dirty, writing) = {
            let unsaved = self.unsaved.lock();
            (count(&unsaved.dirty), count(&unsaved.writing))
        };
        let mut pages = 0;
        self.with_pages(range, &mut |_, _| pages += 1)?;
        Ok(Cached {
            pages,
            dirty,
            writing,
        })
    }

    fn handle(&self) -> Option<Handle> {
        let mut bytes = self.id.to_ne_bytes().to_vec();
        bytes.extend_from_slice(&0u32.to_ne_bytes());
        Some(Handle {
            kind: INO64_GENERATION,
            bytes,
        })
    }

    fn above(&self) -> vfs::Result<Arc<dyn Inode>> {
        self.dir()?;
        // Never cached: a rename of this directory would have to change it.
        let find = || match self.id {
            cairn::ROOT => Ok(cairn::ROOT),
            id => {
                let parent = self.shared.volume.look(|volume| {
                    let name = volume.names(id).next().transpose()?;
                    Ok(name.map(|(parent, _)| parent))
                });
                parent?.ok_or(Errno::ENOENT)
            }
        };
        loop {
            let id = find()?;
            let node = Node::get(&self.shared, id);
            if find()? == id {
                return Ok(node?);
            }
        }
    }

    fn lookup(&self, name: &[u8]) -> vfs::Result<Arc<dyn Inode>> {
        self.dir()?;
        loop {
            let cached = self.names.lock().get(name).copied();
            let id = match cached {
                Some(id) => id,
                None => self.shared.volume.look(|volume| {
                    let id = self.named(volume, name)?;
                    // One without a name is empty for good.
                    if !self.is_named() {
                        return Ok(None);
                    }
                    // What is cached changes only with the volume.
                    self.name(name, id);
                    Ok(id)
                })?,
            };
            let node = Node::get(&self.shared, id.ok_or(Errno::ENOENT)?);
            // Without the name the inode may be gone.
            if self.names.lock().get(name) == Some(&id) {
                return Ok(node?);
            }
        }
    }

    fn create(&self, name: &[u8], node: NewNode<'_>) -> vfs::Result<Arc<dyn Inode>> {
        let _changing = self.known.changing(name);
        let made = self.make(Some(name), node)?;
        self.shared.after_change();
        Ok(made)
    }

    fn unnamed(&self, node: NewNode<'_>, linkable: bool) -> vfs::Result<Arc<dyn Inode>> {
        let made = self.make(None, node)?;
        made.linkable.store(linkable, Ordering::Relaxed);
        self.shared.after_change();
        Ok(made)
    }

    fn link(&self, name: &[u8], inode: &Arc<dyn Inode>) -> vfs::Result<()> {
        self.dir()?;
        let _changing = self.known.changing(name);
        let target = self.of(inode)?;
        self.shared.room_for_names()?;
        {
            let mut volume = self.shared.to_change()?;
            let first = !target.is_named();
            if first && !target.linkable.load(Ordering::Relaxed) {
                return Err(Errno::ENOENT);
            }
            volume.link(target.id, self.id, name).map_err(report)?;
            target.stamped(&mut volume, false, Stamps::Changed);
            if first {
                target.linkable.store(false, Ordering::Relaxed);
                self.shared.orphans.lock().remove(&target.id);
            }
            self.stamped(&mut volume, false, Stamps::Both);
            self.name(name, Some(target.id));
        }
        self.shared.after_change();
        Ok(())
    }

    fn unlink(&self, name: &[u8]) -> vfs::Result<()> {
        self.remove(name, false)
    }

    fn rmdir(&self, name: &[u8]) -> vfs::Result<()> {
        self.remove(name, true)
    }

    fn rename(
        &self,
        old_name: &[u8],
        new_dir: &Arc<dyn Inode>,
        new_name: &[u8],
        mode: RenameMode,
    ) -> vfs::Result<()> {
        self.dir()?;
        let target = self.of(new_dir)?;
        target.dir()?;
        let _changing = [
            self.known.changing(old_name),
            target.known.changing(new_name),
        ];
        let (flags, owner) = match mode {
            RenameMode::Replace => (0, None),
            RenameMode::NoReplace => (cairn::RENAME_NOREPLACE, None),
            RenameMode::Exchange => (cairn::RENAME_EXCHANGE, None),
            RenameMode::Whiteout { replace, uid, gid } => (
                if replace { 0 } else { cairn::RENAME_NOREPLACE },
                Some((uid, gid)),
            ),
        };
        self.shared.room_for_names()?;
        if !mode.spares_target() && mode != RenameMode::Exchange {
            self.write_back_source(old_name, target, new_name)?;
        }
        {
            let mut volume = self.shared.to_change()?;
            let (moved, other) = volume
                .look(|volume| {
                    Ok((
                        self.named(volume, old_name)?,
                        target.named(volume, new_name)?,
                    ))
                })
                .map_err(report)?;
            let moved = moved.ok_or(Errno::ENOENT)?;
            let rename = |volume: &mut Volume<Disk>, keep: bool| {
                let flags = flags | if keep { cairn::RENAME_KEEP } else { 0 };
                volume.rename_over(self.id, old_name, target.id, new_name, flags, owner)
            };
            match other.filter(|&id| id != moved && flags == 0) {
                Some(id) => {
                    let (raw, from) = volume
                        .look(|volume| Ok((volume.inode(id)?, volume.inode(moved)?.kind)))
                        .map_err(report)?;
                    match (from == Kind::Directory, raw.kind == Kind::Directory) {
                        (true, false) => return Err(Errno::ENOTDIR),
                        (false, true) => return Err(Errno::EISDIR),
                        _ => {}
                    }
                    self.losing_a_name(&mut volume, id, raw, rename)?;
                }
                None => rename(&mut volume, false).map_err(report)?,
            }
            self.stamped(&mut volume, false, Stamps::Both);
            target.stamped(&mut volume, false, Stamps::Both);
            self.shared.refresh(&mut volume, moved);
            if other != Some(moved) {
                let left = match mode {
                    RenameMode::Replace | RenameMode::NoReplace => None,
                    RenameMode::Exchange => other,
                    RenameMode::Whiteout { .. } => {
                        let left = volume.look(|volume| volume.lookup(self.id, old_name));
                        Some(left.map_err(report)?)
                    }
                };
                if let Some(id) = left {
                    self.shared.refresh(&mut volume, id);
                }
                self.name(old_name, left);
                target.name(new_name, Some(moved));
            }
        }
        self.shared.after_change();
        Ok(())
    }

    fn readdir(&self, cookie: u64, emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> vfs::Result<()> {
        self.dir()?;
        let mut next = cookie;
        self.shared.volume.look(|volume| {
            if !self.is_named() {
                return Ok(());
            }
            // After a leaf that was not there it goes on behind the last
            // entry that the caller has.
            for entry in volume.list(self.id, next)? {
                let entry = entry?;
                next = entry.position + 1;
                let more = emit(DirEntry {
                    ino: entry.id,
                    file_type: Some(file_type(entry.kind)),
                    name: entry.name,
                    next,
                });
                if !more {
                    break;
                }
            }
            Ok(())
        })
    }

    fn readlink(&self) -> vfs::Result<Vec<u8>> {
        if self.kind != Kind::Symlink {
            return Err(Errno::EINVAL);
        }
        self.shared
            .volume
            .look(|volume| match volume.place(self.id, 0)? {
                cairn::Place::Inline(target) => Ok(target.to_vec()),
                _ => Err(Error::Corrupt),
            })
    }

    fn privileged(&self) -> bool {
        if u32::from(self.raw.lock().perm) & (S_ISUID | S_ISGID) != 0 {
            return true;
        }
        match self.file_caps.load(Ordering::Acquire) {
            FILE_CAPS_UNKNOWN => {
                let has = self.shared.volume.look(|volume| {
                    let has = self.has_attribute(volume, FILE_CAPS_XATTR)?;
                    let known = if has { FILE_CAPS_SOME } else { FILE_CAPS_NONE };
                    self.file_caps.store(known, Ordering::Release);
                    Ok(has)
                });
                // One that nobody can read may give privileges.
                has.unwrap_or(true)
            }
            known => known == FILE_CAPS_SOME,
        }
    }

    fn acl(&self, kind: AclKind) -> vfs::Result<Option<Arc<Acl>>> {
        if self.knows_acls.load(Ordering::Acquire) == ACLS_NONE {
            return Ok(None);
        }
        let acls = self.shared.volume.look(|volume| self.acls_in(volume))??;
        Ok(acls.get(kind).cloned())
    }

    fn set_acl(
        &self,
        kind: AclKind,
        acl: Option<Arc<Acl>>,
        keeps_group_id: bool,
    ) -> vfs::Result<()> {
        if acl.is_some() {
            self.shared.room_for_names()?;
        }
        let _rights = self.known().map(Known::changing_rights);
        // As on Linux, the bit stays when a list goes away.
        let drops_group_id = kind == AclKind::Access && acl.is_some() && !keeps_group_id;
        {
            let mut volume = self.shared.to_change()?;
            let mut acls = volume
                .look(|volume| self.acls_in(volume))
                .map_err(report)??;
            let old = u32::from(self.raw.lock().perm);
            let mut perm = acls.set(kind, acl, old);
            if drops_group_id {
                perm &= !S_ISGID;
            }
            self.store_acl(&mut volume, kind, &acls)?;
            self.keep_acls(acls);
            let now = volume.now;
            volume
                .update(self.id, |inode| {
                    if u32::from(inode.perm) != perm {
                        inode.perm = perm as u16;
                        inode.ctime = now;
                    }
                })
                .map_err(report)?;
            self.stamped(&mut volume, false, Stamps::Changed);
        }
        self.shared.after_change();
        Ok(())
    }

    fn getxattr(&self, name: &[u8]) -> vfs::Result<Vec<u8>> {
        let value = self
            .shared
            .volume
            .look(|volume| match volume.attribute(self.id, name) {
                Err(Error::Missing) => Ok(None),
                value => value.map(|value| Some(value.to_vec())),
            });
        value?.ok_or(Errno::ENODATA)
    }

    fn listxattr(&self) -> vfs::Result<Vec<u8>> {
        self.shared.volume.look(|volume| {
            let mut names = Vec::new();
            for attribute in volume.attributes(self.id) {
                names.extend_from_slice(attribute?.0);
                names.push(0);
            }
            Ok(names)
        })
    }

    fn setxattr(&self, name: &[u8], value: &[u8], flags: u32) -> vfs::Result<()> {
        self.shared.room_for_names()?;
        {
            let mut volume = self.shared.to_change()?;
            let exists = volume
                .look(|volume| self.has_attribute(volume, name))
                .map_err(report)?;
            match flags {
                0 => {}
                XATTR_CREATE if exists => return Err(Errno::EEXIST),
                XATTR_REPLACE if !exists => return Err(Errno::ENODATA),
                XATTR_CREATE | XATTR_REPLACE => {}
                _ => return Err(Errno::EINVAL),
            }
            self.file_caps.store(FILE_CAPS_UNKNOWN, Ordering::Release);
            volume
                .set_attribute(self.id, name, Some(value))
                .map_err(report)?;
            self.stamped(&mut volume, false, Stamps::Changed);
        }
        self.shared.after_change();
        Ok(())
    }

    fn removexattr(&self, name: &[u8]) -> vfs::Result<()> {
        {
            let mut volume = self.shared.to_change()?;
            self.file_caps.store(FILE_CAPS_UNKNOWN, Ordering::Release);
            match volume.set_attribute(self.id, name, None) {
                Ok(()) => {}
                Err(Error::Missing) => return Err(Errno::ENODATA),
                Err(err) => return Err(errno(err)),
            }
            self.stamped(&mut volume, false, Stamps::Changed);
        }
        self.shared.after_change();
        Ok(())
    }
}
