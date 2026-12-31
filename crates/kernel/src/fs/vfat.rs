//! Each volume serializes directory edits and FAT updates under a sleeping
//! mutex. All of it goes through the block device's write-through page cache,
//! and the files have [pages] of their own above that.
//! An inode number follows its short directory slot across a rename.

pub(in crate::fs) mod pages;
pub mod rest;
pub mod resume;

use super::{
    clock::Clock,
    mounts::{self, Found, Mount, Mounts, OnDisk},
    served::{Data, OpenFile, Served, ServedFrom, Sink, Unsaved},
};
use crate::{
    block::{pages::Lookup, BlockDevice, BlockFile, Op, SECTOR_SIZE},
    process, sched,
    sync::{Mutex, SpinLock},
    time,
};
use abi::{Errno, FallocFlags, Timespec};
use alloc::{
    collections::BTreeMap,
    format,
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    ops::{Deref, Range},
    sync::atomic::{AtomicBool, Ordering},
};
use fat::{CodePage, Entry, Error, File, Filesystem, ShortName};
use vfs::{
    ahead::Nearby, AccessTimes, Arrival, Cached, Cred, Dev, DirEntry, FileSystem, FileType,
    FileUsage, FsStats, Inode, Metadata, NameLock, NewNode, NodeKind, Page, RenameMode, Result,
    SetAttr, Synchrony, Tag, TimeSet, Told, TrimRange, Watcher, WriteAt, WriteErrors,
};

pub struct Options {
    pub read_only: bool,
    settings: Settings,
}

struct Settings {
    uid: u32,
    gid: u32,
    fmask: u32,
    dmask: u32,
    allow_utime: u32,
    short: ShortName,
    page: CodePage,
    quiet: bool,
    noatime: bool,
    flush: bool,
}

impl Options {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let mask = process::current().thread().fs().umask();
        Self::parse_for(bytes, &process::cred(), mask)
    }

    /// Those of `bytes`, and what they leave out as for `cred` with this umask.
    pub fn parse_for(bytes: &[u8], cred: &Cred, mask: u32) -> Result<Self> {
        let mut read_only = false;
        let mut opts = Settings {
            uid: cred.fsuid,
            gid: cred.fsgid,
            fmask: mask,
            dmask: mask,
            allow_utime: 0,
            short: ShortName::Mixed,
            page: CodePage::default(),
            quiet: false,
            noatime: false,
            flush: false,
        };
        let mut utime = None;
        let text = core::str::from_utf8(bytes).map_err(|_| Errno::EINVAL)?;
        for item in text.split(',').filter(|s| !s.is_empty()) {
            let (key, val) = item.split_once('=').unwrap_or((item, ""));
            let decimal = || val.parse::<u32>().map_err(|_| Errno::EINVAL);
            let octal = || {
                u32::from_str_radix(val, 8)
                    .map(|v| v & 0o777)
                    .map_err(|_| Errno::EINVAL)
            };
            match (key, val) {
                ("uid", _) => {
                    opts.uid = cred.user_ns.global_uid(decimal()?).ok_or(Errno::EINVAL)?
                }
                ("gid", _) => {
                    opts.gid = cred.user_ns.global_gid(decimal()?).ok_or(Errno::EINVAL)?
                }
                ("umask", _) => {
                    opts.fmask = octal()?;
                    opts.dmask = opts.fmask;
                }
                ("fmask", _) => opts.fmask = octal()?,
                ("dmask", _) => opts.dmask = octal()?,
                ("allow_utime", _) => utime = Some(octal()?),
                ("shortname", "lower") => opts.short = ShortName::Lower,
                ("shortname", "win95") => opts.short = ShortName::Win95,
                ("shortname", "winnt") => opts.short = ShortName::WinNt,
                ("shortname", "mixed") => opts.short = ShortName::Mixed,
                ("codepage", "437") => opts.page = CodePage::Cp437,
                ("codepage", "850") => opts.page = CodePage::Cp850,
                ("iocharset", "utf8")
                | ("utf8", "" | "1" | "yes" | "true")
                | ("errors", "continue" | "remount-ro" | "panic")
                | ("tz", "UTC") => (),
                ("flush", "") => opts.flush = true,
                ("quiet", "") => opts.quiet = true,
                ("noatime", "") => opts.noatime = true,
                ("ro", "") => read_only = true,
                ("rw", "") => read_only = false,
                _ => return Err(Errno::EINVAL),
            }
        }
        opts.allow_utime = utime.unwrap_or(!opts.dmask) & 0o22;
        Ok(Self {
            read_only,
            settings: opts,
        })
    }
}

impl Settings {
    /// All of them, for [`Options::parse_for`].
    fn text(&self) -> String {
        let short = match self.short {
            ShortName::Lower => "lower",
            ShortName::Win95 => "win95",
            ShortName::WinNt => "winnt",
            ShortName::Mixed => "mixed",
        };
        let page = match self.page {
            CodePage::Cp437 => 437,
            CodePage::Cp850 => 850,
        };
        let Self {
            uid,
            gid,
            fmask,
            dmask,
            allow_utime,
            short: _,
            page: _,
            quiet,
            noatime,
            flush,
        } = self;
        let mut text = format!(
            "uid={uid},gid={gid},fmask={fmask:o},dmask={dmask:o},allow_utime={allow_utime:o},\
             shortname={short},codepage={page}"
        );
        for (is_set, name) in [(quiet, ",quiet"), (noatime, ",noatime"), (flush, ",flush")] {
            if *is_set {
                text += name;
            }
        }
        text
    }

    fn mode(&self, dir: bool, ro: bool) -> u32 {
        if dir {
            0o777 & !self.dmask
        } else {
            (if ro { 0o555 } else { 0o777 }) & !self.fmask
        }
    }
}

struct Source(Arc<BlockDevice>);
impl fat::BlockDevice for Source {
    fn bytes(&self) -> u64 {
        self.0.bytes()
    }
    fn logical(&self) -> u32 {
        self.0.disk.logical()
    }
    fn read(&self, at: u64, data: &mut [u8]) -> fat::Result<()> {
        let d = &self.0;
        d.cache.read(d, at, data).map_err(|_| Error::Io)
    }
    fn write(&self, at: u64, data: &[u8]) -> fat::Result<()> {
        let d = &self.0;
        d.cache.write(d, at, data).map_err(|_| Error::Io)
    }
    fn flush(&self) -> fat::Result<()> {
        self.0.flush().map_err(|_| Error::Io)
    }
    fn discard(&self, at: u64, len: u64) -> fat::Result<()> {
        let run = (at / SECTOR_SIZE, len / SECTOR_SIZE);
        self.0.erase(Op::Discard, [run]).map_err(|_| Error::Io)
    }
}

fn errno(error: Error) -> Errno {
    match error {
        Error::Io | Error::Corrupt => Errno::EIO,
        Error::NoMemory => Errno::ENOMEM,
        Error::NoSpace => Errno::ENOSPC,
        Error::TooBig => Errno::EFBIG,
        Error::NameTooLong => Errno::ENAMETOOLONG,
        Error::ReadOnly => Errno::EROFS,
        Error::NotDir => Errno::ENOTDIR,
        Error::IsDir => Errno::EISDIR,
        Error::NotEmpty => Errno::ENOTEMPTY,
        Error::Exists => Errno::EEXIST,
        Error::Missing => Errno::ENOENT,
        Error::Invalid => Errno::EINVAL,
    }
}
fn text(name: &[u8]) -> Result<&str> {
    core::str::from_utf8(name).map_err(|_| Errno::EINVAL)
}
fn now() -> i64 {
    time::timestamp().as_secs() as i64
}
fn kind(dir: bool) -> FileType {
    if dir {
        FileType::Directory
    } else {
        FileType::Regular
    }
}

struct Slot {
    ino: u64,
    node: Weak<Node>,
}
struct State {
    fs: Filesystem<Source>,
    next: u64,
    slots: BTreeMap<u64, Slot>,
    unlinked: Vec<Arc<Mutex<File>>>,
}

impl State {
    fn slot(&mut self, entry: &Entry) -> &mut Slot {
        self.slots.entry(entry.position).or_insert_with(|| {
            self.next += 1;
            Slot {
                ino: self.next,
                node: Weak::new(),
            }
        })
    }

    fn detach(&mut self, entry: &Entry) -> Result<()> {
        if let Some(node) = self
            .slots
            .remove(&entry.position)
            .and_then(|s| s.node.upgrade())
        {
            node.meta.lock().nlink = 0;
            let file = node.file()?;
            // A directory can have grown or shed clusters since lookup.
            if entry.is_dir() {
                *file.lock() = self.fs.open(entry).map_err(errno)?;
            }
            file.lock().detach();
            self.unlinked.push(file.clone());
            Ok(())
        } else {
            let file = self.fs.open(entry).map_err(errno)?;
            self.fs.release(file).map_err(errno)
        }
    }

    // Dropping an inode can happen under a spin lock. Collect its chain
    // on the next allocating operation or sync, where disk I/O may sleep.
    fn reap(&mut self, all: bool) -> Result<()> {
        for i in (0..self.unlinked.len()).rev() {
            if all || Arc::strong_count(&self.unlinked[i]) == 1 {
                let file = self.unlinked.swap_remove(i);
                self.fs.free_detached(&mut file.lock()).map_err(errno)?;
            }
        }
        Ok(())
    }
}

struct Shared {
    state: Mutex<State>,
    opts: Settings,
    cluster: u32,
    /// The volume's writable state for callers that must not sleep, such
    /// as walks of the mount table. It changes only under `state`.
    read_only: AtomicBool,
    synchrony: Synchrony,
    /// The regular files in memory, by their numbers.
    files: SpinLock<BTreeMap<u64, Weak<Node>>>,
    clock: Clock,
    /// Those that programs stored to through mappings.
    unsaved: Unsaved<Node>,
    lost: WriteErrors,
}

impl Shared {
    fn read_only(&self) -> bool {
        self.read_only.load(Ordering::Relaxed)
    }
    fn publish(&self, fs: &Filesystem<Source>) {
        self.read_only.store(!fs.writable(), Ordering::Relaxed);
    }
}

struct Volume {
    root: Arc<Node>,
    name_lock: NameLock,
    source: Vec<u8>,
    device: Arc<BlockDevice>,
    mounts: Mounts<Volume>,
    /// Held while `sync` has the volume, which leaves one alone that is shut
    /// down. A disk may take long to answer: no other volume waits.
    is_open: Mutex<bool>,
}
/// One mount of a volume.
struct Mounted(Mount<Volume>);
impl Deref for Mounted {
    type Target = Volume;
    fn deref(&self) -> &Volume {
        &self.0
    }
}
struct Node {
    shared: Arc<Shared>,
    meta: SpinLock<Metadata>,
    dir: Option<u32>,
    file: Option<Arc<Mutex<File>>>,
    /// What of a regular file is in memory.
    data: Option<Arc<Data>>,
    /// When a program last stored to a mapping, until the disk knows.
    stored: SpinLock<Option<i64>>,
    this: Weak<Node>,
    usage: FileUsage,
    tag: Tag,
}

impl Drop for Node {
    fn drop(&mut self) {
        let Some(data) = &self.data else { return };
        data.forget();
        let number = self.meta.lock().ino;
        let mut files = self.shared.files.lock();
        // There may be another one by now.
        if files
            .get(&number)
            .is_some_and(|node| node.strong_count() == 0)
        {
            files.remove(&number);
        }
    }
}

/// Mounts the volume on `device`. The same device mounted again is the same
/// volume with the options it has, or a new one after the last unmount of
/// that, which it waits for.
pub fn mount(
    device: Arc<BlockDevice>,
    source: Vec<u8>,
    ro: bool,
    options: Options,
) -> Result<Arc<dyn FileSystem>> {
    let _one = match mounts::find::<Volume>(&MOUNTING, &device, ro)? {
        Found::Nothing(one) => one,
        Found::Mounted(volume) => return Ok(Arc::new(Mounted(volume))),
    };
    if !ro && device.read_only() {
        return Err(Errno::EACCES);
    }
    let opts = options.settings;
    let claim = BlockFile::open(device.clone(), true)?;
    let mut fs = Filesystem::mount(Source(device.clone()), !ro, opts.short).map_err(errno)?;
    fs.set_code_page(opts.page);
    // The root has the first number.
    let mounted = share(fs, claim, source, opts, (1, BTreeMap::new()))?;
    Ok(mounted)
}

/// The volume `fs` on the device of `claim`, mounted once. The files in `known`
/// have their numbers already, of which the last one comes with them.
fn share(
    fs: Filesystem<Source>,
    claim: BlockFile,
    source: Vec<u8>,
    opts: Settings,
    known: (u64, BTreeMap<u64, Slot>),
) -> Result<Arc<Mounted>> {
    let device = claim.device.clone();
    let (next, slots) = known;
    let root = fs.root();
    let mut meta = Metadata::kept_by_kernel(1, FileType::Directory, opts.mode(true, false));
    meta.uid = opts.uid;
    meta.gid = opts.gid;
    (meta.size, meta.nlink) = fs.directory_stats(root).map_err(errno)?;
    meta.blocks = meta.size / 512;
    let shared = Arc::new(Shared {
        cluster: fs.stats().cluster_bytes,
        read_only: AtomicBool::new(!fs.writable()),
        synchrony: Synchrony::default(),
        files: SpinLock::new(BTreeMap::new()),
        clock: Clock::new(),
        unsaved: Unsaved::new(pages::wake_writer, ServedFrom::Elsewhere),
        lost: WriteErrors::default(),
        opts,
        state: Mutex::new(State {
            fs,
            next,
            slots,
            unlinked: Vec::new(),
        }),
    });
    let root = Arc::new(Node {
        shared,
        meta: SpinLock::new(meta),
        dir: Some(root),
        file: None,
        data: None,
        stored: SpinLock::new(None),
        this: Weak::new(),
        usage: FileUsage::default(),
        tag: Tag::default(),
    });
    let volume = Arc::new(Volume {
        root,
        name_lock: NameLock::new(),
        source,
        device,
        mounts: Mounts::new(claim),
        is_open: Mutex::new(true),
    });
    MOUNTED.lock().push(Arc::downgrade(&volume));
    Ok(Arc::new(Mounted(Mount::first(volume))))
}

pub(super) const NAME: &str = "vfat";
static MOUNTED: SpinLock<Vec<Weak<Volume>>> = SpinLock::new(Vec::new());
/// One mount at a time, so a device mounted twice at once is one volume.
static MOUNTING: Mutex<()> = Mutex::new(());

/// Makes what every mounted volume holds durable, as `sync` asks.
pub(super) fn sync_all() {
    let volumes: Vec<_> = {
        let mounted = MOUNTED.lock();
        mounted.iter().filter_map(Weak::upgrade).collect()
    };
    for volume in volumes {
        let is_open = volume.is_open.lock();
        if *is_open && !volume.is_read_only() {
            let _ = volume.save();
        }
    }
}

impl Volume {
    /// Makes all that it holds durable.
    fn save(&self) -> Result<()> {
        let shared = &self.root.shared;
        let saved = shared.save();
        let mut state = shared.state.lock();
        state.reap(false)?;
        state.fs.sync().map_err(errno)?;
        saved
    }
}

impl OnDisk for Volume {
    fn all() -> &'static SpinLock<Vec<Weak<Self>>> {
        &MOUNTED
    }

    fn mounts(&self) -> &Mounts<Self> {
        &self.mounts
    }

    fn is_read_only(&self) -> bool {
        self.root.shared.read_only()
    }

    fn shut_down(&self) {
        *self.is_open.lock() = false;
        let _ = self.root.shared.save();
        let mut state = self.root.shared.state.lock();
        // A volume that a removed file could not be freed on stays marked as in
        // use, for fsck.
        let _ = match state.reap(true) {
            Ok(()) => state.fs.unmount(),
            Err(_) => state.fs.sync(),
        };
        self.root.shared.publish(&state.fs);
    }
}

impl FileSystem for Mounted {
    fn root(&self) -> Arc<dyn Inode> {
        self.root.clone()
    }

    fn name_lock(&self) -> Option<&NameLock> {
        Some(&self.name_lock)
    }

    fn dev(&self) -> Dev {
        self.device.dev
    }
    fn name(&self) -> &'static str {
        NAME
    }
    fn source(&self) -> Option<Vec<u8>> {
        Some(self.source.clone())
    }
    fn read_only(&self) -> bool {
        self.root.shared.read_only()
    }
    fn stats(&self) -> Option<FsStats> {
        let mut state = self.root.shared.state.lock();
        let _ = state.reap(false);
        let s = state.fs.stats();
        Some(FsStats {
            magic: 0x4d44,
            block_size: s.cluster_bytes.into(),
            transfer_size: None,
            blocks: s.clusters.into(),
            free_blocks: s.free.into(),
            available_blocks: s.free.into(),
            files: 0,
            free_files: 0,
            name_max: 255,
            fsid: [s.serial as i32, 0],
        })
    }
    fn sync(&self) -> Result<()> {
        self.save()
    }
    fn lost(&self) -> Option<&WriteErrors> {
        Some(&self.root.shared.lost)
    }
    fn may_trim(&self) -> Result<()> {
        match self.device.disk.discards() {
            true => Ok(()),
            false => Err(Errno::EOPNOTSUPP),
        }
    }
    fn trim(&self, range: TrimRange) -> Result<u64> {
        let granularity = u64::from(self.device.disk.discard_granularity());
        let shortest = range.shortest.max(granularity);
        let state = &self.root.shared.state;
        let mut trimming = {
            let mut state = state.lock();
            state.reap(false)?;
            let trimming = state.fs.trim(range.start, range.len, shortest);
            trimming.map_err(errno)?
        };
        while state.lock().fs.trim_step(&mut trimming).map_err(errno)? {
            if process::signal::is_ending(process::current().process()) {
                return Err(Errno::EINTR);
            }
            sched::reschedule_if_needed();
        }
        Ok(trimming.trimmed())
    }
    fn remount(&self, ro: bool) -> Result<()> {
        if ro {
            self.root.shared.save()?;
        }
        let mut state = self.root.shared.state.lock();
        if ro {
            state.reap(false)?;
            // Even a reader can hold the last reference to an unlinked
            // file. Its chain must be freed before the volume goes clean.
            if !state.unlinked.is_empty() {
                return Err(Errno::EBUSY);
            }
        } else if self.device.read_only() {
            return Err(Errno::EACCES);
        }
        let result = state.fs.remount(!ro).map_err(errno);
        self.root.shared.publish(&state.fs);
        result
    }
    fn synchrony(&self) -> Option<&Synchrony> {
        Some(&self.root.shared.synchrony)
    }
    fn reconfigure(&self, bytes: &[u8], _: &Cred) -> Result<()> {
        Options::parse(bytes).map(drop)
    }
    fn unmounted(&self) {
        self.0.end();
    }
}

impl Node {
    fn file(&self) -> Result<&Arc<Mutex<File>>> {
        self.file.as_ref().ok_or(Errno::EISDIR)
    }
    fn directory(&self) -> Result<u32> {
        if self.meta.lock().nlink == 0 {
            return Err(Errno::ENOENT);
        }
        self.dir.ok_or(Errno::ENOTDIR)
    }
    fn child(&self, state: &mut State, entry: &Entry) -> Result<Arc<Node>> {
        if let Some(node) = state.slot(entry).node.upgrade() {
            return Ok(node);
        }
        let file = state.fs.open(entry).map_err(errno)?;
        let slot = state.slot(entry);
        let meta = Metadata::kept_by_kernel(slot.ino, kind(entry.is_dir()), 0);
        let node = Arc::new_cyclic(|this| Node {
            shared: self.shared.clone(),
            data: (!entry.is_dir()).then(Data::new),
            stored: SpinLock::new(None),
            this: this.clone(),
            dir: file.directory().ok(),
            file: Some(Arc::new(Mutex::new(file))),
            usage: FileUsage::default(),
            tag: Tag::default(),
            meta: SpinLock::new(meta),
        });
        node.refresh(&node.file()?.lock());
        slot.node = Arc::downgrade(&node);
        if node.data.is_some() {
            let known = Arc::downgrade(&node);
            self.shared.files.lock().insert(slot.ino, known);
        }
        if node.dir.is_some() {
            node.refresh_dir(state, false)?;
        }
        Ok(node)
    }
    fn refresh(&self, file: &File) {
        let opts = &self.shared.opts;
        let stored = *self.stored.lock();
        let mut meta = self.meta.lock();
        meta.uid = opts.uid;
        meta.gid = opts.gid;
        meta.perm = opts.mode(self.dir.is_some(), file.readonly());
        if self.dir.is_none() {
            meta.size = file.size();
            meta.blocks = file.allocated() as u64 * u64::from(self.shared.cluster) / 512;
        }
        meta.atime.tv_sec = file.atime();
        meta.mtime.tv_sec = stored.unwrap_or(file.mtime());
        meta.ctime = meta.mtime;
    }
    fn refresh_dir(&self, state: &mut State, changed: bool) -> Result<()> {
        let (size, links) = state.fs.directory_stats(self.directory()?).map_err(errno)?;
        if changed {
            if let Some(file) = &self.file {
                let mut file = file.lock();
                state
                    .fs
                    .setattr(&mut file, None, Some(now()), None)
                    .map_err(errno)?;
                self.refresh(&file);
            }
            if self.shared.opts.flush {
                state.fs.sync().map_err(errno)?;
            }
        }
        let mut meta = self.meta.lock();
        meta.size = size;
        meta.blocks = size / 512;
        meta.nlink = links;
        Ok(())
    }

    fn update<T>(
        &self,
        change: impl FnOnce(&mut Filesystem<Source>, &mut File) -> fat::Result<T>,
    ) -> Result<T> {
        let mut state = self.shared.state.lock();
        state.reap(false)?;
        let mut file = self.file()?.lock();
        let result = change(&mut state.fs, &mut file).map_err(errno)?;
        self.refresh(&file);
        if self.shared.opts.flush {
            state.fs.sync().map_err(errno)?;
        }
        Ok(result)
    }
    /// Has the file end at `size`, with zeros where it had nothing.
    fn resize(&self, fs: &mut Filesystem<Source>, file: &mut File, size: u64) -> fat::Result<()> {
        let old = file.size();
        fs.truncate(file, size, now())?;
        *self.stored.lock() = None;
        self.meta.lock().size = size;
        self.resized(old, size);
        Ok(())
    }
    fn remove(&self, name: &[u8], dir: bool) -> Result<()> {
        let mut state = self.shared.state.lock();
        let entry = state
            .fs
            .remove(self.directory()?, text(name)?, dir)
            .map_err(errno)?;
        state.detach(&entry)?;
        self.refresh_dir(&mut state, true)
    }
}

impl Inode for Node {
    fn tag(&self) -> Option<&Tag> {
        Some(&self.tag)
    }

    fn metadata(&self) -> Metadata {
        *self.meta.lock()
    }
    fn block_size(&self) -> u32 {
        self.shared.cluster
    }
    fn usage(&self) -> Option<&FileUsage> {
        Some(&self.usage)
    }
    fn allows_utime(&self, cred: &Cred) -> bool {
        let opts = &self.shared.opts;
        opts.allow_utime & if cred.in_group(opts.gid) { 0o20 } else { 2 } != 0
    }
    fn awaits_access(&self, _times: AccessTimes) -> bool {
        !self.shared.opts.noatime && self.file.is_some() && !self.shared.read_only()
    }
    /// FAT has room for the day alone, so all reads of a day are one.
    fn accessed(&self, times: AccessTimes) {
        let today = now() / 86400 * 86400;
        if self.awaits_access(times) && self.metadata().atime.tv_sec != today {
            let _ = self.update(|fs, file| fs.setattr(file, Some(today), None, None));
        }
    }
    fn setattr(&self, attr: &SetAttr) -> Result<()> {
        let opts = &self.shared.opts;
        if self.shared.read_only() {
            return Err(Errno::EROFS);
        }
        if attr.uid.is_some_and(|uid| uid != opts.uid)
            || attr.gid.is_some_and(|gid| gid != opts.gid)
            || attr.perm.is_some_and(|mode| mode & !0o777 != 0)
        {
            return if opts.quiet {
                Ok(())
            } else {
                Err(Errno::EPERM)
            };
        }
        // FAT can only store the read-only bit. Linux silently discards
        // changes to permissions it cannot represent.
        let readonly = attr.perm.and_then(|mode| {
            let mode = mode & !opts.fmask;
            if self.dir.is_some() {
                None
            } else if mode == opts.mode(false, false) {
                Some(false)
            } else if mode == opts.mode(false, true) {
                Some(true)
            } else {
                None
            }
        });
        let stamp = |t: TimeSet| match t {
            TimeSet::Now => now(),
            TimeSet::At(Timespec { tv_sec, .. }) => tv_sec,
        };
        if self.file.is_none() {
            return Ok(());
        }
        self.update(|fs, file| {
            if let Some(size) = attr.size {
                self.resize(fs, file, size)?;
            }
            if attr.mtime.is_some() {
                *self.stored.lock() = None;
            }
            if attr.atime.is_some() || attr.mtime.is_some() || readonly.is_some() {
                fs.setattr(file, attr.atime.map(stamp), attr.mtime.map(stamp), readonly)?;
            }
            Ok(())
        })
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let mut done = 0;
        self.read_to(offset, buf.len(), &mut |piece| {
            buf[done..done + piece.len()].copy_from_slice(piece);
            done += piece.len();
            Ok(piece.len())
        })
    }
    fn read_to(&self, offset: u64, len: usize, sink: Sink<'_>) -> Result<usize> {
        self.data()?;
        self.through()?.read_cached(offset, len, sink)
    }
    fn write_at(&self, at: WriteAt, buf: &[u8]) -> Result<(usize, u64)> {
        self.update(|fs, file| {
            let offset = match at {
                WriteAt::Offset(n) => n,
                WriteAt::End => file.size(),
            };
            let old = file.size();
            let end = offset.saturating_add(buf.len() as u64);
            let n = fs
                .write(file, offset, buf, now())
                .inspect_err(|_| self.wrote_some(offset..end))?;
            if n > 0 {
                *self.stored.lock() = None;
                self.wrote(old, offset, &buf[..n]);
            }
            Ok((n, offset + n as u64))
        })
    }
    fn fallocate(&self, mode: FallocFlags, offset: u64, len: u64) -> Result<()> {
        if mode != FallocFlags(0) {
            return Err(Errno::EOPNOTSUPP);
        }
        let end = offset.checked_add(len).ok_or(Errno::EFBIG)?;
        self.update(|fs, file| {
            if end > file.size() {
                self.resize(fs, file, end)?;
            }
            Ok(())
        })
    }
    fn synchrony(&self) -> u32 {
        self.shared.synchrony.get()
    }
    fn fsync_told(&self, _: bool, told: &Told) -> Result<()> {
        if self.data.is_some() {
            self.arc()?.write_back()?;
        }
        {
            let mut state = self.shared.state.lock();
            state.reap(false)?;
            state.fs.sync().map_err(errno)?;
        }
        self.data
            .as_ref()
            .map_or(Ok(()), |data| data.lost.tell(told))
    }
    fn lost(&self) -> Option<&WriteErrors> {
        self.data.as_ref().map(|data| &data.lost)
    }
    fn with_page(&self, index: u64, _: bool, visit: &mut dyn FnMut(Option<&Page>)) -> Result<()> {
        let data = self.data.as_ref().ok_or(Errno::ENODEV)?;
        data.with_page(self.size(), index, visit)
    }
    fn with_pages(&self, range: Range<u64>, visit: &mut dyn FnMut(u64, &Page)) -> Result<()> {
        let data = self.data.as_ref().ok_or(Errno::ENODEV)?;
        data.with_pages(self.size(), range, visit);
        Ok(())
    }
    fn load_page(&self, index: u64, nearby: Nearby) -> Result<()> {
        let data = self.data()?;
        data.pages.stand_by(index);
        if matches!(data.pages.get(index), Lookup::Ready(_)) {
            return Ok(());
        }
        self.through()?.load_mapped(index, nearby)
    }
    fn arrival(&self, offset: u64, watcher: &Arc<dyn Watcher>) -> Arrival {
        self.data()
            .map_or(Arrival::Unknown, |data| data.arrival(offset, watcher))
    }
    fn will_map(&self, shared: bool) -> Result<()> {
        self.data.as_ref().ok_or(Errno::ENODEV)?.will_map();
        match shared {
            true => pages::start_writer(),
            false => Ok(()),
        }
    }
    fn will_run(&self) {
        if let Some(data) = &self.data {
            data.runs.store(true, Ordering::Relaxed);
        }
    }
    fn map_writable(&self) -> Result<()> {
        self.data()?.map_writable();
        Ok(())
    }
    fn unmap_writable(&self) {
        if let Some(data) = &self.data {
            data.unmap_writable();
            self.write_back_soon();
        }
    }
    fn writer_closed(&self) {
        self.write_back_soon();
    }
    fn tracks_writes(&self) -> bool {
        true
    }
    fn page_writable(&self, index: u64) -> bool {
        let data = self.data.as_ref();
        data.is_some_and(|data| data.is_dirty(index))
    }
    fn page_stored(&self, index: u64) -> bool {
        let takes = self.page_writable(index);
        if takes {
            self.touched();
        }
        takes
    }
    fn page_mkwrite(&self, index: u64) -> Result<()> {
        if self.shared.read_only() {
            return Err(Errno::EROFS);
        }
        let unsaved = &self.shared.unsaved;
        unsaved.wait_for_room(|| unsaved.each(|node| _ = node.start_write_back()))?;
        self.through()?.will_store(index)
    }
    fn will_need(&self, range: Range<u64>) {
        if let (Some(_), Ok(through)) = (&self.data, self.through()) {
            through.load_ahead(range);
        }
    }
    fn wont_need(&self, range: Range<u64>) {
        if let Some(data) = &self.data {
            data.drop_unused(range);
        }
    }
    fn cached(&self, range: Range<u64>) -> Result<Cached> {
        let data = self.data.as_ref();
        Ok(data.map_or_else(Cached::default, |data| data.cached(range)))
    }
    fn lookup(&self, name: &[u8]) -> Result<Arc<dyn Inode>> {
        let mut state = self.shared.state.lock();
        let entry = state
            .fs
            .lookup(self.directory()?, text(name)?)
            .map_err(errno)?;
        Ok(self.child(&mut state, &entry)?)
    }
    fn create(&self, name: &[u8], node: NewNode<'_>) -> Result<Arc<dyn Inode>> {
        let dir = match node.kind {
            NodeKind::Regular => false,
            NodeKind::Directory => true,
            _ => return Err(Errno::EPERM),
        };
        let mut state = self.shared.state.lock();
        state.reap(false)?;
        let entry = state
            .fs
            .create(
                self.directory()?,
                text(name)?,
                dir,
                node.perm & 0o222 == 0,
                now(),
            )
            .map_err(errno)?;
        self.refresh_dir(&mut state, true)?;
        Ok(self.child(&mut state, &entry)?)
    }
    fn link(&self, _: &[u8], _: &Arc<dyn Inode>) -> Result<()> {
        Err(Errno::EPERM)
    }
    fn unlink(&self, name: &[u8]) -> Result<()> {
        self.remove(name, false)
    }
    fn rmdir(&self, name: &[u8]) -> Result<()> {
        self.remove(name, true)
    }
    fn rename(
        &self,
        old: &[u8],
        new_dir: &Arc<dyn Inode>,
        new: &[u8],
        mode: RenameMode,
    ) -> Result<()> {
        let any: &dyn core::any::Any = &**new_dir;
        let dest = any
            .downcast_ref::<Self>()
            .filter(|n| Arc::ptr_eq(&self.shared, &n.shared))
            .ok_or(Errno::EXDEV)?;
        let replace = match mode {
            RenameMode::Replace => true,
            RenameMode::NoReplace => false,
            _ => return Err(Errno::EINVAL),
        };
        let mut state = self.shared.state.lock();
        state.reap(false)?;
        let (from, to, victim) = state
            .fs
            .rename(
                self.directory()?,
                text(old)?,
                dest.directory()?,
                text(new)?,
                replace,
            )
            .map_err(errno)?;
        if let Some(e) = victim {
            state.detach(&e)?;
        }
        if let Some(slot) = state.slots.remove(&from.position) {
            if let Some(node) = slot.node.upgrade() {
                node.file()?.lock().moved(&to);
            }
            state.slots.insert(to.position, slot);
        }
        if self.dir != dest.dir {
            dest.refresh_dir(&mut state, true)?;
        }
        self.refresh_dir(&mut state, true)
    }
    fn readdir(&self, cookie: u64, emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> Result<()> {
        let mut state = self.shared.state.lock();
        let entries = state.fs.list(self.directory()?).map_err(errno)?;
        for e in entries {
            if e.next > cookie
                && !emit(DirEntry {
                    ino: state.slot(&e).ino,
                    file_type: Some(kind(e.is_dir())),
                    name: e.name.as_bytes(),
                    next: e.next,
                })
            {
                break;
            }
        }
        Ok(())
    }
}
