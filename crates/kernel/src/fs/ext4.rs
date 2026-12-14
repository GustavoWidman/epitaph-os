//! ext4 on a block device, read-only: the `ext4` crate's reader behind
//! the VFS's inodes.
//!
//! Metadata comes through the block device's page cache, which the reader
//! borrows pages of without copying. File data has a page cache of its own
//! per inode: a missing page is read straight from the disk blocks the
//! extent tree names into the page that `read`, `mmap` and `execve` then
//! share. Sequential reads grow a read-ahead window up to 1 MiB and keep
//! the next window in flight; a fault reads the aligned 128 KiB around the
//! page it needs.
//!
//! Every change fails with `EROFS`. The inode and page interfaces are the
//! VFS's own, so writing needs a writer in the crate and dirty tracking
//! here, not new interfaces.

use alloc::{collections::BTreeMap, string::String, sync::Arc, vec::Vec};
use core::ops::{Deref, Range};

use abi::{Errno, Timespec};
use ext4::{BlockSource, Error, Filesystem, Options};
use vfs::{
    Dev, DirEntry, FileSystem, FileType, FsStats, Inode, Metadata, NewNode, Page, RenameMode,
    SetAttr, WriteAt, PAGE_SIZE,
};

use crate::{
    block::{
        cache::page_address,
        pages::{Lookup, Pages},
        Batch, BlockDevice, Segment, SECTOR_SIZE,
    },
    kprintln,
    sync::IrqSpinLock,
};

const PAGE: u64 = PAGE_SIZE as u64;
const EXT4_SUPER_MAGIC: i64 = 0xef53;
/// The first read-ahead window of a sequential reader, and the largest,
/// in pages.
const WINDOW_FIRST: u64 = 32;
const WINDOW_MAX: u64 = 256;
/// The aligned cluster of pages a fault reads.
const FAULT_CLUSTER: u64 = 32;

/// The filesystem's bytes, from the device's page cache.
pub struct Source {
    device: Arc<BlockDevice>,
}

/// Bytes of a cached device page.
pub struct Bytes {
    page: Arc<Page>,
    start: usize,
    len: usize,
}

impl Deref for Bytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        // SAFETY: the range lies inside the page, which the Arc keeps alive;
        // nothing writes a cached page of a read-only filesystem.
        unsafe { core::slice::from_raw_parts(self.page.as_ptr().add(self.start), self.len) }
    }
}

impl BlockSource for Source {
    type Bytes = Bytes;

    fn read(&self, offset: u64, len: usize) -> Result<Bytes, Error> {
        let start = (offset % PAGE) as usize;
        if start + len > PAGE_SIZE {
            return Err(Error::Io);
        }
        let page = self
            .device
            .cache
            .page(&self.device, offset / PAGE)
            .map_err(|_| Error::Io)?;
        Ok(Bytes { page, start, len })
    }
}

/// The errno a reader error becomes: damaged metadata is `EUCLEAN`, as
/// Linux reports it.
fn errno(err: Error) -> Errno {
    match err {
        Error::Io => Errno::EIO,
        Error::Corrupt(_) | Error::Checksum(_) => Errno::EUCLEAN,
        Error::Unsupported(_) => Errno::EINVAL,
        Error::NotDir => Errno::ENOTDIR,
        Error::NameTooLong => Errno::ENAMETOOLONG,
        Error::NoSpace => Errno::ENOSPC,
        Error::Exists => Errno::EEXIST,
        Error::NotFound => Errno::ENOENT,
        Error::NotEmpty => Errno::ENOTEMPTY,
        Error::IsDir => Errno::EISDIR,
        Error::TooManyLinks => Errno::EMLINK,
        Error::FileTooBig => Errno::EFBIG,
        Error::Invalid => Errno::EINVAL,
    }
}

/// Reports a reader error on the console once it reaches a caller, so a
/// damaged image says what is wrong.
fn report(err: Error) -> Errno {
    if !matches!(err, Error::NotDir | Error::NameTooLong) {
        kprintln!("Epitaph {err}");
    }
    errno(err)
}

struct Shared {
    fs: Filesystem<Source>,
    device: Arc<BlockDevice>,
    /// Every inode read so far, with its pages, so a second lookup hands
    /// out the same one and a file read again comes from memory. Only
    /// `drop_caches` lets them go. They hold the filesystem in turn, which
    /// lives as long as the kernel: nothing unmounts it.
    nodes: IrqSpinLock<BTreeMap<u32, Arc<Node>>>,
    /// The device name `mount` was given, for `/proc/mounts`.
    source: String,
}

pub struct Ext4Fs {
    shared: Arc<Shared>,
    root: Arc<Node>,
}

/// Mounts the ext4 filesystem on `device`, read-only: a read-write mount
/// fails with `EROFS`. A filesystem that does not fit its device, or uses
/// a feature the reader does not have, fails with `EINVAL` and says why.
pub fn mount(
    device: Arc<BlockDevice>,
    source: String,
    read_only: bool,
) -> Result<Arc<Ext4Fs>, Errno> {
    if !read_only {
        return Err(Errno::EROFS);
    }
    let fs = Filesystem::open(
        Source {
            device: device.clone(),
        },
        Options { read_only: true },
    )
    .map_err(report)?;
    let stats = fs.stats();
    let bytes = stats.blocks.checked_mul(u64::from(stats.block_size));
    if bytes.is_none_or(|bytes| bytes > device.bytes()) {
        kprintln!(
            "Epitaph ext4: {} blocks of {} bytes do not fit {}",
            stats.blocks,
            stats.block_size,
            device.name
        );
        return Err(Errno::EINVAL);
    }
    if fs.needs_recovery() {
        kprintln!(
            "Epitaph ext4: {} needs journal recovery; reading it as it is on disk",
            device.name
        );
    }
    let shared = Arc::new(Shared {
        fs,
        device,
        nodes: IrqSpinLock::new(BTreeMap::new()),
        source,
    });
    let root = Node::get(&shared, 2)?;
    if root.raw.file_type() != ext4::FileType::Directory {
        kprintln!("Epitaph ext4: the root is not a directory");
        return Err(Errno::EUCLEAN);
    }
    Ok(Arc::new(Ext4Fs { shared, root }))
}

impl FileSystem for Ext4Fs {
    fn root(&self) -> Arc<dyn Inode> {
        self.root.clone()
    }

    fn dev(&self) -> Dev {
        self.shared.device.dev
    }

    fn name(&self) -> &'static str {
        "ext4"
    }

    fn source(&self) -> Option<String> {
        Some(self.shared.source.clone())
    }

    fn read_only(&self) -> bool {
        true
    }

    fn stats(&self) -> Option<FsStats> {
        let stats = self.shared.fs.stats();
        let half = |at: usize| u64::from_le_bytes(stats.uuid[at..at + 8].try_into().unwrap());
        let fsid = half(0) ^ half(8);
        Some(FsStats {
            magic: EXT4_SUPER_MAGIC,
            block_size: u64::from(stats.block_size),
            blocks: stats.blocks,
            free_blocks: stats.free_blocks,
            available_blocks: stats.free_blocks.saturating_sub(stats.reserved_blocks),
            files: u64::from(stats.inodes),
            free_files: u64::from(stats.free_inodes),
            name_max: u64::from(stats.name_max),
            fsid: [fsid as i32, (fsid >> 32) as i32],
        })
    }

    fn drop_caches(&self) -> usize {
        // Inodes no one else holds go with their pages; the others keep
        // the pages someone maps or reads.
        let (unused, used): (Vec<Arc<Node>>, Vec<Arc<Node>>) = {
            let mut nodes = self.shared.nodes.lock();
            let all = core::mem::take(&mut *nodes);
            let (unused, used): (Vec<_>, Vec<_>) = all
                .into_values()
                .partition(|node| Arc::strong_count(node) == 1 && node.raw.ino != 2);
            nodes.extend(used.iter().map(|node| (node.raw.ino, node.clone())));
            (unused, used)
        };
        let dropped = unused.iter().map(|node| node.pages.len()).sum::<usize>();
        drop(unused);
        dropped
            + used
                .iter()
                .map(|node| node.pages.drop_unused())
                .sum::<usize>()
    }
}

/// Where a sequential reader of a file is, to size its read-ahead.
#[derive(Default)]
struct Readahead {
    /// The page after the last one read.
    next: u64,
    /// The pages the next read-ahead takes; 0 before a sequential run.
    window: u64,
    /// The end of what read-ahead has started.
    frontier: u64,
}

struct Node {
    shared: Arc<Shared>,
    raw: ext4::Inode,
    pages: Pages,
    readahead: IrqSpinLock<Readahead>,
    /// The names this directory was asked for: the inode each names, or
    /// `None` for a name it does not have. A read-only filesystem never
    /// changes them.
    names: IrqSpinLock<BTreeMap<Vec<u8>, Option<u32>>>,
}

impl Node {
    /// Inode `ino`, the one already in use if there is one.
    fn get(shared: &Arc<Shared>, ino: u32) -> Result<Arc<Node>, Errno> {
        if let Some(node) = shared.nodes.lock().get(&ino) {
            return Ok(node.clone());
        }
        let raw = shared.fs.inode(ino).map_err(report)?;
        let mut nodes = shared.nodes.lock();
        if let Some(node) = nodes.get(&ino) {
            return Ok(node.clone());
        }
        let node = Arc::new(Node {
            shared: shared.clone(),
            raw,
            pages: Pages::new(),
            readahead: IrqSpinLock::new(Readahead::default()),
            names: IrqSpinLock::new(BTreeMap::new()),
        });
        nodes.insert(ino, node.clone());
        Ok(node)
    }

    fn file_pages(&self) -> u64 {
        self.raw.size.div_ceil(PAGE)
    }

    /// Starts reading the pages of `range` the cache does not hold, and
    /// returns without waiting. Holes stay zero, and the part of a page
    /// past the end of the file too. A page whose blocks cannot be found
    /// ends the range there; that is an error only for the first page.
    fn load(&self, range: Range<u64>) -> Result<(), Errno> {
        let range = range.start..range.end.min(self.file_pages());
        if range.is_empty() {
            return Ok(());
        }
        let device = &self.shared.device;
        let fs = &self.shared.fs;
        let mut batch = Batch::new(device);
        let done = batch.completion();
        let block_size = u64::from(fs.block_size());
        let blocks_per_page = PAGE / block_size;
        let file_blocks = self.raw.size.div_ceil(block_size);
        // The last mapping found: logical start, physical start, length.
        let mut run: Option<(u64, Option<u64>, u64)> = None;
        for index in range.clone() {
            if !matches!(self.pages.get(index), Lookup::Absent) {
                continue;
            }
            if self.raw.is_inline() {
                // Inline data fits in the inode, so in page 0.
                let page = Arc::new(Page::new()?);
                let len = (self.raw.size as usize).min(PAGE_SIZE);
                // SAFETY: the page is new and no one else sees it yet.
                let bytes = unsafe { core::slice::from_raw_parts_mut(page.as_ptr(), len) };
                fs.read_inline(&self.raw, 0, bytes).map_err(report)?;
                self.pages.insert(index, page);
                continue;
            }
            // The disk fills the page but for holes, zeroed below.
            let page = Arc::new(Page::uninit()?);
            if !self.pages.begin(index, &page, &done) {
                continue;
            }
            let first = index * blocks_per_page;
            for at in 0..blocks_per_page as usize {
                let block = first + at as u64;
                let zero = || {
                    // SAFETY: the block lies inside the page, which only
                    // this load writes until it is ready.
                    unsafe {
                        core::ptr::write_bytes(
                            page.as_ptr().add(at * block_size as usize),
                            0,
                            block_size as usize,
                        )
                    }
                };
                if block >= file_blocks {
                    zero();
                    continue;
                }
                let physical = match run {
                    Some((start, physical, len)) if (start..start + len).contains(&block) => {
                        physical.map(|physical| physical + (block - start))
                    }
                    _ => match fs.map(&self.raw, block) {
                        Ok(mapping) => {
                            run = Some((block, mapping.physical, mapping.len.max(1)));
                            mapping.physical
                        }
                        Err(err) => {
                            self.pages.abandon(index, &done);
                            batch.submit();
                            return match index == range.start {
                                true => Err(report(err)),
                                false => Ok(()),
                            };
                        }
                    },
                };
                let Some(physical) = physical else {
                    zero();
                    continue;
                };
                let segment = Segment {
                    phys: page_address(&page, at * block_size as usize),
                    len: block_size as u32,
                };
                if let Err(err) = batch.read(physical * block_size / SECTOR_SIZE, segment) {
                    kprintln!(
                        "Epitaph ext4: inode {} maps block {physical} past the device",
                        self.raw.ino
                    );
                    self.pages.abandon(index, &done);
                    batch.submit();
                    return match index == range.start {
                        true => Err(err),
                        false => Ok(()),
                    };
                }
            }
        }
        batch.submit();
        Ok(())
    }

    /// The page at `index`, read with the pages of `ahead` the cache does
    /// not hold if it is missing.
    fn page(&self, index: u64, ahead: Range<u64>) -> Result<Arc<Page>, Errno> {
        loop {
            match self.pages.get(index) {
                Lookup::Ready(page) => return Ok(page),
                Lookup::Loading(page, done) => return self.pages.wait(index, page, &done),
                Lookup::Absent => self.load(index..ahead.end.max(index + 1))?,
            }
        }
    }

    /// The read-ahead for a read of pages `first..=last`: the range to read
    /// and wait for, and the range to start reading without waiting.
    fn plan(&self, first: u64, last: u64) -> (Range<u64>, Option<Range<u64>>) {
        let mut ra = self.readahead.lock();
        let sequential = first == ra.next || (first == 0 && ra.next == 0);
        ra.next = last + 1;
        if !sequential {
            ra.window = 0;
            ra.frontier = 0;
            return (first..last + 1, None);
        }
        if ra.window == 0 {
            ra.window = WINDOW_FIRST.max(last + 1 - first);
            ra.frontier = first + ra.window;
            return (first..ra.frontier, None);
        }
        // Keep a window in flight beyond the pages this read needs.
        if ra.frontier < last + 1 + ra.window {
            let start = ra.frontier.max(last + 1);
            ra.frontier = start + ra.window;
            let ahead = start..ra.frontier;
            ra.window = (ra.window * 2).min(WINDOW_MAX);
            return (first..last + 1, Some(ahead));
        }
        (first..last + 1, None)
    }

    /// Reads up to `len` bytes at `offset`, handing `sink` each page's
    /// piece straight from the page, with no lock held.
    fn read_pieces(
        &self,
        offset: u64,
        len: usize,
        sink: &mut dyn FnMut(&[u8]) -> Result<usize, Errno>,
    ) -> Result<usize, Errno> {
        self.data()?;
        let size = self.raw.size;
        if offset >= size || len == 0 {
            return Ok(0);
        }
        let len = len.min((size - offset) as usize);
        let (first, last) = (offset / PAGE, (offset + len as u64 - 1) / PAGE);
        let (wanted, ahead) = self.plan(first, last);
        if let Some(ahead) = ahead {
            // A page read ahead that fails fails its own reader later.
            let _ = self.load(ahead);
        }
        let mut done = 0;
        while done < len {
            let at = offset + done as u64;
            let (index, within) = (at / PAGE, (at % PAGE) as usize);
            let chunk = (PAGE_SIZE - within).min(len - done);
            let piece = self.page(index, wanted.clone()).and_then(|page| {
                // SAFETY: the range lies inside the page, which the Arc
                // keeps alive; nothing writes a page once it is ready.
                let piece =
                    unsafe { core::slice::from_raw_parts(page.as_ptr().add(within), chunk) };
                sink(piece)
            });
            match piece {
                Ok(taken) => {
                    done += taken;
                    if taken < chunk {
                        break;
                    }
                }
                Err(err) if done == 0 => return Err(err),
                Err(_) => break,
            }
        }
        Ok(done)
    }

    fn data(&self) -> Result<(), Errno> {
        match self.raw.file_type() {
            ext4::FileType::Regular => Ok(()),
            ext4::FileType::Directory => Err(Errno::EISDIR),
            _ => Err(Errno::EINVAL),
        }
    }
}

fn timespec(time: ext4::Time) -> Timespec {
    Timespec {
        tv_sec: time.sec,
        tv_nsec: i64::from(time.nsec),
    }
}

fn file_type(kind: ext4::FileType) -> FileType {
    match kind {
        ext4::FileType::Regular => FileType::Regular,
        ext4::FileType::Directory => FileType::Directory,
        ext4::FileType::Symlink => FileType::Symlink,
        ext4::FileType::CharDevice => FileType::CharDevice,
        ext4::FileType::BlockDevice => FileType::BlockDevice,
        ext4::FileType::Fifo => FileType::Fifo,
        ext4::FileType::Socket => FileType::Socket,
    }
}

impl Inode for Node {
    fn metadata(&self) -> Metadata {
        let raw = &self.raw;
        let mut blocks = raw.blocks;
        // Linux counts inline data as allocated storage too.
        if raw.is_inline() {
            blocks += raw.size.div_ceil(512);
        }
        Metadata {
            ino: u64::from(raw.ino),
            file_type: file_type(raw.file_type()),
            perm: raw.perm(),
            nlink: u32::from(raw.links),
            uid: raw.uid,
            gid: raw.gid,
            rdev: Dev::new(raw.rdev.0, raw.rdev.1),
            size: raw.size,
            blocks,
            atime: timespec(raw.atime),
            mtime: timespec(raw.mtime),
            ctime: timespec(raw.ctime),
        }
    }

    fn setattr(&self, _attr: &SetAttr) -> vfs::Result<()> {
        Err(Errno::EROFS)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> vfs::Result<usize> {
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
        self.read_pieces(offset, len, sink)
    }

    fn write_at(&self, _at: WriteAt, _buf: &[u8]) -> vfs::Result<(usize, u64)> {
        Err(Errno::EROFS)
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
        self.pages.with_ready(index, |page| match page {
            Some(page) => {
                visit(Some(page));
                Ok(())
            }
            None => Err(Errno::EAGAIN),
        })
    }

    fn load_page(&self, index: u64) -> vfs::Result<()> {
        self.data()?;
        if index >= self.file_pages() {
            return Err(Errno::ENXIO);
        }
        let start = index & !(FAULT_CLUSTER - 1);
        self.page(index, start..start + FAULT_CLUSTER).map(drop)
    }

    fn with_pages(&self, range: Range<u64>, visit: &mut dyn FnMut(u64, &Page)) -> vfs::Result<()> {
        self.data()?;
        let range = range.start..range.end.min(self.file_pages());
        self.pages.each_ready(range, visit);
        Ok(())
    }

    fn lookup(&self, name: &[u8]) -> vfs::Result<Arc<dyn Inode>> {
        if self.raw.file_type() != ext4::FileType::Directory {
            return Err(Errno::ENOTDIR);
        }
        let cached = self.names.lock().get(name).copied();
        let ino = match cached {
            Some(ino) => ino,
            None => {
                let ino = self
                    .shared
                    .fs
                    .lookup(&self.raw, name)
                    .map_err(report)?
                    .map(|entry| entry.ino);
                self.names.lock().insert(name.to_vec(), ino);
                ino
            }
        };
        let ino = ino.ok_or(Errno::ENOENT)?;
        Ok(Node::get(&self.shared, ino)?)
    }

    fn create(&self, _name: &[u8], _node: NewNode<'_>) -> vfs::Result<Arc<dyn Inode>> {
        Err(Errno::EROFS)
    }

    fn link(&self, _name: &[u8], _inode: &Arc<dyn Inode>) -> vfs::Result<()> {
        Err(Errno::EROFS)
    }

    fn unlink(&self, _name: &[u8]) -> vfs::Result<()> {
        Err(Errno::EROFS)
    }

    fn rmdir(&self, _name: &[u8]) -> vfs::Result<()> {
        Err(Errno::EROFS)
    }

    fn rename(
        &self,
        _old_name: &[u8],
        _new_dir: &Arc<dyn Inode>,
        _new_name: &[u8],
        _mode: RenameMode,
    ) -> vfs::Result<()> {
        Err(Errno::EROFS)
    }

    fn readdir(&self, cookie: u64, emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> vfs::Result<()> {
        self.shared
            .fs
            .read_dir(&self.raw, cookie, &mut |entry| {
                emit(DirEntry {
                    ino: u64::from(entry.ino),
                    file_type: file_type(entry.file_type),
                    name: entry.name,
                    next: entry.next,
                })
            })
            .map_err(report)
    }

    fn readlink(&self) -> vfs::Result<Vec<u8>> {
        if self.raw.file_type() != ext4::FileType::Symlink {
            return Err(Errno::EINVAL);
        }
        self.shared.fs.read_link(&self.raw).map_err(report)
    }

    fn getxattr(&self, name: &[u8]) -> vfs::Result<Vec<u8>> {
        let xattrs = self.shared.fs.xattrs(&self.raw).map_err(report)?;
        xattrs
            .into_iter()
            .find(|xattr| xattr.name == name)
            .map(|xattr| xattr.value)
            .ok_or(Errno::ENODATA)
    }

    fn listxattr(&self) -> vfs::Result<Vec<u8>> {
        let xattrs = self.shared.fs.xattrs(&self.raw).map_err(report)?;
        let mut names = Vec::new();
        for xattr in xattrs {
            names.extend_from_slice(&xattr.name);
            names.push(0);
        }
        Ok(names)
    }
}
