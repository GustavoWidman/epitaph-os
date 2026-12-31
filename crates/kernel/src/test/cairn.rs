//! Cairn mounted from a disk in memory that can lose power, fail and go
//! bad. What the kernel wrote is read back with the crate alone.

use alloc::{boxed::Box, collections::BTreeMap, format, string::String, sync::Arc, vec, vec::Vec};
use core::{
    ops::{Range, RangeInclusive},
    sync::atomic::{fence, AtomicBool, AtomicUsize, Ordering},
    time::Duration,
};

use abi::{Errno, FallocFlags, OpenFlags, Pod, Statx, Timespec, AT_FDCWD};
use cairn::{Device, Format, Volume, BLOCK};
use cred::UserNs;
use vfs::{
    ahead::Nearby, flags::STATX_DIOALIGN, Caller, Cred, FdTable, FileSystem, FsContext, Inode,
    LastWrites, NodeKind, OpenFile, RenameMode, SetAttr, TimeSet, TrimRange, Vfs, WriteAt,
    PAGE_SIZE,
};

use super::{
    check, rounds_of_race,
    sched::Join,
    storage::{new_node, one_name_goes, pattern, ram_device_with, short_of_memory},
    MostMemory, Test, TestResult,
};
use crate::{
    block::{Backend, BlockDevice, Driver, Op, Request, SECTOR_SIZE},
    dev,
    fs::cairn as cairnfs,
    mm::{
        self, contents,
        frame::{self, Purpose},
        user::{
            Access, AddressSpace, Backing, Fault, FileObject, Placement, Protection, Sharing,
            VmaName,
        },
        PhysAddr, VirtAddr,
    },
    percpu::{self, CpuSet},
    process::Mm,
    sched,
    sync::IrqSpinLock,
    time,
};

mod rest;

pub(super) const TESTS: &[Test] = &[
    ("read_write", read_write),
    ("unlinked_while_open", unlinked_while_open),
    ("gone_beside_a_writeback", gone_beside_a_writeback),
    ("reclaimed_while_they_go", reclaimed_while_they_go),
    ("synced_beside_removals", synced_beside_removals),
    ("large_files_go", large_files_go),
    ("names_go_one_by_one", names_go_one_by_one),
    ("ends_a_truncation", ends_a_truncation),
    ("synced_survives", synced_survives),
    ("found_in_the_log", found_in_the_log),
    ("mapped_pages", mapped_pages),
    ("mapped_stores_in_order", mapped_stores_in_order),
    ("stores_before_the_disk", stores_before_the_disk),
    ("holes", holes),
    ("unwritten_ends", unwritten_ends),
    ("full", full),
    ("full_of_small_files", full_of_small_files),
    ("promises_hold", promises_hold),
    ("promised_beside_a_writeback", promised_beside_a_writeback),
    ("trims", trims),
    ("trims_among_writers", trims_among_writers),
    ("reads_beside_a_checkpoint", reads_beside_a_checkpoint),
    ("leaves_beside_others", leaves_beside_others),
    ("leaves_that_go", leaves_that_go),
    ("changes_beside_a_checkpoint", changes_beside_a_checkpoint),
    ("changes_beside_a_superblock", changes_beside_a_superblock),
    ("room_from_a_checkpoint", room_from_a_checkpoint),
    ("checkpoint_without_memory", checkpoint_without_memory),
    ("overwrite_of_new_blocks", overwrite_of_new_blocks),
    ("failed_write", failed_write),
    ("shut_down", shut_down),
    ("lost_growth", lost_growth),
    ("refused_cuts", refused_cuts),
    ("mounted_during_an_unmount", mounted_during_an_unmount),
    ("changed_after_a_remount", changed_after_a_remount),
    ("synced_during_a_remount", synced_during_a_remount),
    ("bad_data", bad_data),
    ("bad_superblock", bad_superblock),
    ("damage_stops_writers", damage_stops_writers),
    ("direct_alignment", direct_alignment),
    ("units_at_every_cut", units_at_every_cut),
    ("units_in_a_full_volume", units_in_a_full_volume),
    ("units_beside_others", units_beside_others),
    ("direct_beside_a_read", direct_beside_a_read),
    ("short_of_memory", cairn_short_of_memory),
    ("synced_without_a_page", synced_without_a_page),
    ("logged_without_a_checkpoint", logged_without_a_checkpoint),
    ("unmounted_with_a_full_log", unmounted_with_a_full_log),
    ("resumes_with_open_files", rest::with_open_files),
    (
        "resumes_with_a_removed_directory",
        rest::with_a_removed_directory,
    ),
    ("resumes_as_it_was_mounted", rest::as_it_was_mounted),
    ("resumes_ten_times_in_a_row", rest::ten_times_in_a_row),
    ("resumes_no_other_volume", rest::no_other_volume),
    ("rests_without_a_change", rest::nothing_changes_at_rest),
    ("rests_not_with_everything", rest::what_stands_in_the_way),
    ("rests_not_without_memory", rest::without_memory),
    (
        "rests_not_on_a_silent_disk",
        rest::with_a_disk_that_is_silent,
    ),
    ("rests_with_a_loop_disk", rest::on_and_below_a_loop_disk),
];

/// The log takes the first 256 MiB of any volume. Of the rest there is
/// this much.
const DATA_BLOCKS: u32 = 4096;
const LOG_BLOCKS: u32 = 65538;
const LOG_SECTORS: u64 = LOG_BLOCKS as u64 * (BLOCK as u64 / SECTOR_SIZE);

type Sector = [u8; SECTOR_SIZE as usize];

/// So many sectors that follow each other are copied together when one of
/// them changes after a copy of the disk was made.
const CHUNK: u64 = 64;

type Chunk = [Option<Arc<Sector>>; CHUNK as usize];

/// The sectors of a disk that are not zero, in chunks. A copy shares them, as
/// each flush makes one.
#[derive(Clone, Default, PartialEq)]
struct Sectors(BTreeMap<u64, Arc<Chunk>>);

impl Sectors {
    fn get(&self, sector: u64, data: &mut [u8]) {
        for (at, piece) in (sector..).zip(data.chunks_mut(SECTOR_SIZE as usize)) {
            let chunk = self.0.get(&(at / CHUNK));
            match chunk.and_then(|chunk| chunk[(at % CHUNK) as usize].as_ref()) {
                Some(bytes) => piece.copy_from_slice(&bytes[..piece.len()]),
                None => piece.fill(0),
            }
        }
    }

    fn put(&mut self, sector: u64, data: &[u8]) {
        for (at, piece) in (sector..).zip(data.chunks(SECTOR_SIZE as usize)) {
            let chunk = self.0.entry(at / CHUNK);
            let chunk = chunk.or_insert_with(|| Arc::new([const { None }; CHUNK as usize]));
            // A test may fill the log with nothing.
            let is_none = at < LOG_SECTORS && piece.iter().all(|&byte| byte == 0);
            let sector = (!is_none).then(|| Arc::new(piece.try_into().unwrap()));
            Arc::make_mut(chunk)[(at % CHUNK) as usize] = sector;
        }
    }

    fn all(&self) -> impl Iterator<Item = &Arc<Sector>> {
        self.0.values().flat_map(|chunk| chunk.iter().flatten())
    }

    /// Those of `range`, to change them.
    fn all_mut(&mut self, range: Range<u64>) -> impl Iterator<Item = &mut Arc<Sector>> {
        let chunks = range.start / CHUNK..range.end.div_ceil(CHUNK);
        self.0.range_mut(chunks).flat_map(move |(&at, chunk)| {
            let sectors = (at * CHUNK..).zip(Arc::make_mut(chunk));
            let sectors = sectors.filter(|(sector, _)| range.contains(sector));
            sectors
                .filter_map(|(_, sector)| sector.as_mut())
                .collect::<Vec<_>>()
        })
    }
}

impl Device for Sectors {
    type Block = cairn::HeapBlock;

    fn blocks(&self) -> u32 {
        LOG_BLOCKS + DATA_BLOCKS
    }

    fn read_sectors(&mut self, sector: u64, data: &mut [u8]) -> cairn::Result<()> {
        self.get(sector, data);
        Ok(())
    }

    fn write_sectors(&mut self, sector: u64, data: &[u8]) -> cairn::Result<()> {
        self.put(sector, data);
        Ok(())
    }

    fn flush(&mut self) -> cairn::Result<()> {
        Ok(())
    }
}

/// What each sector of a discarded block reads as.
const WIPED: Sector = [0xa5; SECTOR_SIZE as usize];
const ALL: TrimRange = TrimRange {
    start: 0,
    len: u64::MAX,
    shortest: 0,
};

/// A disk with a cache that a power cut empties. What it is told to discard
/// is gone at once, from the cache and from under it.
#[derive(Default)]
struct Fragile {
    /// What reads find.
    written: IrqSpinLock<Sectors>,
    /// What the last flush made durable.
    durable: IrqSpinLock<Sectors>,
    fails_writes: AtomicBool,
    /// The first sector of a block that cannot be read until it is written.
    unreadable: IrqSpinLock<Option<u64>>,
    fails_discards: AtomicBool,
    /// Whether discards wait in `held`, wiped already.
    holds_discards: AtomicBool,
    /// Whether writes to blocks of files and nodes wait there as well, which
    /// reads find already.
    holds_writes: AtomicBool,
    /// Whether the next such write uses up the memory for the contents of
    /// files, in the thread that sends it, and whether one has.
    exhausts_memory: AtomicBool,
    has_exhausted: AtomicBool,
    /// Whether flushes wait there, which made durable what they found.
    holds_flushes: AtomicBool,
    /// Whether reads wait there too, with what they found.
    holds_reads: AtomicBool,
    held: IrqSpinLock<Vec<Request>>,
    /// How many requests came that were no reads.
    changes: AtomicUsize,
    /// Whether anything was written to what a discard under way has.
    clashed: AtomicBool,
    /// How many discards have waited.
    waited: AtomicUsize,
    /// What a power cut could have left at each request, while it is asked
    /// for.
    cuts: IrqSpinLock<Option<Cuts>>,
    /// Where writes go while there is no memory for `written`, and flushes do
    /// nothing.
    aside: IrqSpinLock<Option<Aside>>,
}

/// The bytes of writes, and for each its first sector and how many it has.
type Aside = (Vec<(u64, usize)>, Vec<u8>);

/// The disk after power cuts.
#[derive(Default)]
struct Cuts {
    images: Vec<Sectors>,
    /// The writes since the last flush, of which any may be on the disk.
    loose: Vec<(u64, Vec<u8>)>,
    seed: u32,
}

impl Cuts {
    /// Adds what the disk may have if the power goes right after the write of
    /// `data`: all that was written, all but a part of this write, and some
    /// of the writes since the last flush.
    fn add(&mut self, durable: &Sectors, sector: u64, data: Vec<u8>) {
        let mut random = || {
            self.seed = self
                .seed
                .wrapping_mul(1_664_525)
                .wrapping_add(1_013_904_223);
            (self.seed >> 8) as usize
        };
        let mut before = durable.clone();
        for (at, data) in &self.loose {
            before.put(*at, data);
        }
        let part = random() % (data.len() / SECTOR_SIZE as usize) * SECTOR_SIZE as usize;
        before.put(sector, &data[..part]);
        let mut all = before.clone();
        all.put(sector, &data);
        self.loose.push((sector, data));
        let mut some = durable.clone();
        for (at, data) in &self.loose {
            if random() % 2 == 0 {
                some.put(*at, data);
            }
        }
        self.images.extend([before, all, some]);
    }
}

impl Driver for Fragile {
    fn submit(&self, requests: Vec<Request>) {
        for request in requests {
            if request.op != Op::Read {
                self.changes.fetch_add(1, Ordering::Relaxed);
            }
            let is_to_place = request.op == Op::Write
                && request.sector >= u64::from(LOG_BLOCKS) * BLOCK as u64 / SECTOR_SIZE;
            if is_to_place && self.exhausts_memory.swap(false, Ordering::AcqRel) {
                let is_short = short_of_memory(|| ()).is_ok();
                self.has_exhausted.store(is_short, Ordering::Release);
            }
            let fails = match request.op {
                Op::Read => self.unreadable.lock().is_some_and(|sector| {
                    (request.sector..request.sector + request.sectors).contains(&sector)
                }),
                Op::Discard => self.fails_discards.load(Ordering::Relaxed),
                _ => self.fails_writes.load(Ordering::Relaxed),
            };
            if request.op == Op::Write {
                let end = request.sector + request.sectors;
                self.unreadable
                    .lock()
                    .take_if(|sector| (request.sector..end).contains(sector));
                let meets = |held: &Request| {
                    held.op == Op::Discard
                        && held.sector < end
                        && request.sector < held.sector + held.sectors
                };
                if self.held.lock().iter().any(meets) {
                    self.clashed.store(true, Ordering::Relaxed);
                }
            }
            if !fails {
                self.serve(&request);
            }
            // Decided under the lock that `release` takes, or a request could
            // join the ones that wait after the last release.
            let mut held = self.held.lock();
            let is_held = match request.op {
                Op::Discard => self.holds_discards.load(Ordering::Relaxed),
                Op::Write => is_to_place && self.holds_writes.load(Ordering::Relaxed),
                Op::Read => self.holds_reads.load(Ordering::Relaxed),
                Op::Flush => self.holds_flushes.load(Ordering::Relaxed),
                _ => false,
            };
            if is_held {
                if request.op == Op::Discard {
                    self.waited.fetch_add(1, Ordering::Relaxed);
                }
                held.push(request);
                continue;
            }
            drop(held);
            request.done.complete(!fails);
        }
    }
}

impl Fragile {
    /// Ends the requests that wait. The disk takes the data of a write only
    /// now, as a real one may at any time until it is done.
    fn release(&self) {
        let held = core::mem::take(&mut *self.held.lock());
        for request in held {
            if request.op == Op::Write {
                self.serve(&request);
            }
            request.done.complete(true);
        }
    }

    /// How many sectors of the disk are full of `byte`.
    fn count(&self, byte: u8) -> usize {
        let written = self.written.lock();
        let is_full = |sector: &&Arc<Sector>| sector.iter().all(|&b| b == byte);
        written.all().filter(is_full).count()
    }

    fn serve(&self, request: &Request) {
        if let Some((places, bytes)) = &mut *self.aside.lock() {
            let segments = request.segments.iter();
            for segment in segments.filter(|_| request.op == Op::Write) {
                let memory = PhysAddr::new(segment.phys).to_virt().as_ptr::<u8>();
                // SAFETY: as below.
                let some = unsafe { core::slice::from_raw_parts(memory, segment.len as usize) };
                assert!(bytes.capacity() - bytes.len() >= some.len() && places.len() < 100);
                bytes.extend_from_slice(some);
            }
            if request.op == Op::Write {
                places.push((request.sector, (request.sectors * SECTOR_SIZE) as usize));
            }
            return;
        }
        if request.op == Op::Flush {
            let written = self.written.lock().clone();
            *self.durable.lock() = written;
            if let Some(cuts) = &mut *self.cuts.lock() {
                cuts.loose.clear();
            }
            return;
        }
        if request.op == Op::Discard {
            let wiped = Arc::new(WIPED);
            for sectors in [&self.written, &self.durable] {
                let range = request.sector..request.sector + request.sectors;
                for sector in sectors.lock().all_mut(range) {
                    *sector = wiped.clone();
                }
            }
            return;
        }
        let mut written = self.written.lock();
        let mut at = request.sector;
        for segment in &request.segments {
            let memory = PhysAddr::new(segment.phys).to_virt().as_ptr::<u8>();
            let len = segment.len as usize;
            // SAFETY: the segment is memory the request's owner keeps for
            // the request, and lets nobody change until it is complete.
            unsafe {
                match request.op {
                    Op::Read => written.get(at, core::slice::from_raw_parts_mut(memory, len)),
                    _ => written.put(at, core::slice::from_raw_parts(memory, len)),
                }
            }
            at += u64::from(segment.len) / SECTOR_SIZE;
        }
        let mut cuts = self.cuts.lock();
        if let (Op::Write, Some(cuts)) = (request.op, &mut *cuts) {
            let mut data = vec![0; (request.sectors * SECTOR_SIZE) as usize];
            written.get(request.sector, &mut data);
            cuts.add(&self.durable.lock(), request.sector, data);
        }
    }

    /// What `f` comes to, and what a power cut could have left at each
    /// request that the disk got meanwhile.
    fn cut<T>(&self, f: impl FnOnce() -> T) -> (T, Vec<Sectors>) {
        *self.cuts.lock() = Some(Cuts::default());
        let result = f();
        let cuts = self.cuts.lock().take();
        (result, cuts.map_or_else(Vec::new, |cuts| cuts.images))
    }
}

fn device_of(sectors: Sectors, discards: bool) -> (Arc<BlockDevice>, Arc<Fragile>) {
    device_within(sectors, discards, None)
}

/// A device that takes at most `most` sectors in a request, if there is a
/// limit.
fn device_within(
    sectors: Sectors,
    discards: bool,
    most: Option<u64>,
) -> (Arc<BlockDevice>, Arc<Fragile>) {
    let disk = Arc::new(Fragile {
        written: IrqSpinLock::new(sectors.clone()),
        durable: IrqSpinLock::new(sectors),
        ..Fragile::default()
    });
    let size = u64::from(LOG_BLOCKS + DATA_BLOCKS) * BLOCK as u64;
    let (device, _) = ram_device_with(Vec::new(), size, |made| {
        made.driver = Backend::Hardware(disk.clone());
        made.features.discard = discards;
        made.limits.discard_granularity = BLOCK as u32;
        made.limits.max_discard_sectors = 1024;
        if let Some(most) = most {
            made.limits.max_sectors = most;
        }
    });
    (device, disk)
}

fn mount(sectors: Sectors) -> Result<(Arc<cairnfs::CairnFs>, Arc<Fragile>), &'static str> {
    let (device, disk) = device_of(sectors, true);
    let fs =
        cairnfs::mount(device, b"ram".to_vec(), false).map_err(|_| "the volume did not mount")?;
    Ok((fs, disk))
}

/// See [`one_name_goes`].
fn names_go_one_by_one() -> TestResult {
    one_name_goes(&*writable()?.root(), cairnfs::names_kept)
}

/// An empty volume, which is mounted.
pub(super) fn writable() -> Result<Arc<dyn FileSystem>, &'static str> {
    Ok(mount(empty()?)?.0)
}

/// Makes `file` the disk of an empty volume.
pub(super) fn format_in(file: &OpenFile) -> TestResult {
    let sectors = empty()?;
    let size = i64::from(sectors.blocks()) * BLOCK as i64;
    let made = file.truncate(size);
    made.map_err(|_| "the file does not get the size of a disk")?;
    for (&at, chunk) in &sectors.0 {
        for (sector, bytes) in (at * CHUNK..).zip(chunk.iter()) {
            let Some(bytes) = bytes else { continue };
            let written = file.pwrite(&bytes[..], (sector * SECTOR_SIZE) as i64);
            written.map_err(|_| "writing the volume failed")?;
        }
    }
    Ok(())
}

fn empty() -> Result<Sectors, &'static str> {
    let format = Format {
        uuid: [7; 16],
        label: b"test",
        secret: [1; 16],
        now: 1,
    };
    let volume =
        Volume::format(Sectors::default(), &format).map_err(|_| "the volume was not made")?;
    Ok(volume.into_device())
}

/// The volume as the crate finds it in `sectors`, which stay as they are.
fn open(sectors: Sectors) -> Result<Volume<Sectors>, &'static str> {
    Volume::mount(sectors).map_err(|_| "the disk has no good volume")
}

/// The object that `volume` has under `name` in its root.
fn named(volume: &mut Volume<Sectors>, name: &[u8]) -> cairn::Result<u64> {
    volume.look(|volume| volume.lookup(cairn::ROOT, name))
}

/// What the file at `path` has in `volume`.
fn contents(volume: &mut Volume<Sectors>, path: &[&[u8]]) -> Result<Vec<u8>, &'static str> {
    let mut id = cairn::ROOT;
    for name in path {
        id = volume
            .look(|volume| volume.lookup(id, name))
            .map_err(|_| "a name is missing on the disk")?;
    }
    let inode = volume.look(|volume| volume.inode(id));
    let size = inode.map_err(|_| "an inode is missing")?.size;
    let mut data = vec![0; size];
    let read = volume.read(id, 0, &mut data);
    check(read == Ok(size), "a file does not read on the disk")?;
    Ok(data)
}

fn file(dir: &Arc<dyn Inode>, name: &[u8], data: &[u8]) -> Result<Arc<dyn Inode>, &'static str> {
    let file = dir
        .create(name, new_node(NodeKind::Regular))
        .map_err(|_| "creating a file failed")?;
    file.write_at(WriteAt::Offset(0), data)
        .map_err(|_| "writing failed")?;
    Ok(file)
}

fn reads(file: &Arc<dyn Inode>, data: &[u8]) -> bool {
    let mut back = vec![0; data.len() + 1];
    file.read_at(0, &mut back) == Ok(data.len()) && back[..data.len()] == *data
}

fn resize(file: &Arc<dyn Inode>, size: u64) -> TestResult {
    let attr = SetAttr {
        size: Some(size),
        ..SetAttr::default()
    };
    file.setattr(&attr).map_err(|_| "truncate failed")
}

/// Files written, renamed, linked, truncated and removed are on the disk as
/// written once the volume unmounts, and pages the cache let go of read back
/// from the disk.
fn read_write() -> TestResult {
    const LEN: usize = 5 * PAGE_SIZE + 300;
    let (fs, disk) = mount(empty()?)?;
    let root = fs.root();
    let before = fs.stats().ok_or("no statfs counts")?;
    let dir = root
        .create(b"dir", new_node(NodeKind::Directory))
        .map_err(|_| "mkdir failed")?;
    let data = pattern(3, LEN);
    let big = file(&dir, b"data", &data)?;
    check(
        root.known().is_some() && dir.known().is_some() && big.known().is_none(),
        "only directories should take part in the table of names",
    )?;
    check(
        big.metadata().blocks == 48,
        "blocks promised to a file do not count as its own",
    )?;
    big.fsync(false).map_err(|_| "fsync failed")?;
    let after = fs.stats().ok_or("no statfs counts")?;
    check(
        after.free_blocks + 6 <= before.free_blocks,
        "statfs did not count the blocks the file took",
    )?;
    check(
        big.metadata().blocks == 48,
        "wrong count of a file's blocks",
    )?;
    dir.link(b"again", &big).map_err(|_| "link failed")?;
    dir.rename(b"data", &root, b"moved", RenameMode::NoReplace)
        .map_err(|_| "rename failed")?;
    check(big.metadata().nlink == 2, "wrong count of links")?;
    let small = file(&root, b"small", b"kept in the tree")?;
    small
        .write_at(WriteAt::End, &pattern(4, 2 * PAGE_SIZE))
        .map_err(|_| "growing a small file failed")?;
    resize(&small, 100)?;
    let link = NodeKind::Symlink { target: b"moved" };
    let link = root
        .create(b"link", new_node(link))
        .map_err(|_| "symlink failed")?;
    check(
        link.readlink().is_ok_and(|target| target == b"moved"),
        "a link names something else",
    )?;
    big.setxattr(b"user.key", b"value", 0)
        .map_err(|_| "setting an attribute failed")?;
    check(
        big.getxattr(b"user.key").is_ok_and(|v| v == b"value")
            && big.listxattr().is_ok_and(|names| names == b"user.key\0"),
        "an attribute did not read back",
    )?;

    let many = root
        .create(b"many", new_node(NodeKind::Directory))
        .map_err(|_| "mkdir failed")?;
    for i in 0..200 {
        file(&many, format!("name-{i}").as_bytes(), b"x")?;
    }
    let mut listed = 0;
    let mut position = 0;
    // One name a call, as with the smallest buffer.
    loop {
        let from = position;
        many.readdir(position, &mut |entry| {
            if position != from {
                return false;
            }
            position = entry.next;
            listed += 1;
            true
        })
        .map_err(|_| "readdir failed")?;
        if position == from {
            break;
        }
    }
    check(listed == 200, "a listing missed or repeated names")?;
    check(
        root.rmdir(b"many") == Err(Errno::ENOTEMPTY),
        "a directory with names in it went",
    )?;
    for i in 0..200 {
        many.unlink(format!("name-{i}").as_bytes())
            .map_err(|_| "unlink failed")?;
    }
    root.rmdir(b"many").map_err(|_| "rmdir failed")?;
    check(
        many.lookup(b"name-1").err() == Some(Errno::ENOENT),
        "a removed directory has names",
    )?;
    fs.sync().map_err(|_| "sync failed")?;

    check(
        crate::fs::caches::reclaim(usize::MAX) > 0,
        "reclaim let go of no page",
    )?;
    check(
        reads(&big, &data),
        "a reclaimed page read back otherwise than written",
    )?;
    drop((big, small, link, many, dir, root));
    fs.unmounted();
    drop(fs);

    let left = core::mem::take(&mut *disk.durable.lock());
    let mut volume = open(left)?;
    check(
        contents(&mut volume, &[b"moved"])? == data
            && contents(&mut volume, &[b"dir", b"again"])? == data,
        "a file differs on the disk",
    )?;
    let mut small = b"kept in the tree".to_vec();
    small.extend_from_slice(&pattern(4, 2 * PAGE_SIZE));
    small.truncate(100);
    check(
        contents(&mut volume, &[b"small"])? == small,
        "the truncated file differs on the disk",
    )?;
    check(
        named(&mut volume, b"many") == Err(cairn::Error::Missing),
        "a removed directory is still on the disk",
    )
}

/// A file unlinked while open keeps its data until the last reference goes,
/// and its space is free once it does.
fn unlinked_while_open() -> TestResult {
    let (fs, disk) = mount(empty()?)?;
    let root = fs.root();
    fs.sync().map_err(|_| "sync failed")?;
    let data = pattern(9, 8 * PAGE_SIZE);
    let doomed = file(&root, b"doomed", &data)?;
    root.unlink(b"doomed").map_err(|_| "unlink failed")?;
    fs.sync().map_err(|_| "sync failed")?;
    crate::fs::caches::reclaim(usize::MAX);
    check(reads(&doomed, &data), "an unlinked open file lost its data")?;
    check(doomed.metadata().nlink == 0, "an unlinked file has a link")?;
    let held = |fs: &cairnfs::CairnFs| {
        fs.stats()
            .map(|stats| (stats.free_blocks, stats.free_files))
    };
    let with = held(&fs).ok_or("no statfs counts")?;
    let handle = doomed.handle().ok_or("a file has no handle")?;
    check(
        fs.by_handle(&handle).is_ok(),
        "an unlinked open file has no handle",
    )?;
    // Its pages and times still wait to be written then.
    doomed
        .write_at(WriteAt::Offset(0), &data)
        .map_err(|_| "writing an unlinked file failed")?;
    drop(doomed);
    check(
        matches!(fs.by_handle(&handle), Err(Errno::ESTALE)),
        "a file that nobody has any more was found",
    )?;
    fs.sync().map_err(|_| "sync failed")?;
    check(
        matches!(fs.by_handle(&handle), Err(Errno::ESTALE)),
        "a file that is gone was found",
    )?;
    let without = held(&fs).ok_or("no statfs counts")?;
    check(
        without.0 >= with.0 + 8,
        "the last reference went and the file's space did not come back",
    )?;
    drop(root);
    fs.unmounted();
    drop(fs);
    let left = core::mem::take(&mut *disk.durable.lock());
    let mut volume = open(left)?;
    check(
        named(&mut volume, b"doomed") == Err(cairn::Error::Missing),
        "the unlinked file is on the disk",
    )
}

/// After a `sync` the blocks of files that nobody has any more are free, even
/// if another thread writes files back meanwhile.
fn gone_beside_a_writeback() -> TestResult {
    let (fs, _disk) = mount(empty()?)?;
    let root = fs.root();
    let data = pattern(3, 4 * PAGE_SIZE);
    let free = |fs: &cairnfs::CairnFs| {
        fs.sync().map_err(|_| "sync failed")?;
        fs.stats()
            .map(|stats| stats.free_blocks)
            .ok_or("no statfs counts")
    };
    let before = free(&fs)?;
    let mut least = before;
    for _ in 0..20 {
        // Enough for a checkpoint between two of the waves they go in.
        for _ in 0..300 {
            let gone = file(&root, b"gone", &data)?;
            root.unlink(b"gone").map_err(|_| "unlink failed")?;
            drop(gone);
        }
        let join = Join::new();
        let other = fs.clone();
        join.spawn(move || other.sync().map_err(|_| "sync failed"))?;
        least = least.min(free(&fs)?);
        join.wait(1)?;
    }
    // A few nodes more or less, but not the blocks of ten files.
    check(least + 40 > before, "files that are gone keep their blocks")
}

/// A reclaim finds the pages of a file that is on its way out, whether a
/// commit frees it or the unlink itself.
fn reclaimed_while_they_go() -> TestResult {
    const PAGES: usize = 8;
    let (fs, _disk) = mount(empty()?)?;
    let root = fs.root();
    let data = pattern(3, PAGES * PAGE_SIZE);
    fs.reclaim_between();

    let held = file(&root, b"held", &data)?;
    root.unlink(b"held").map_err(|_| "unlink failed")?;
    drop(held);
    fs.dropped_between();
    // Nobody writes back what it has first.
    fs.take_checkpoint().map_err(|_| "a checkpoint failed")?;
    check(
        fs.dropped_between() == PAGES,
        "a reclaim missed pages of a file that a commit frees",
    )?;

    drop(file(&root, b"closed", &data)?);
    fs.sync().map_err(|_| "sync failed")?;
    fs.dropped_between();
    root.unlink(b"closed").map_err(|_| "unlink failed")?;
    check(
        fs.dropped_between() == PAGES,
        "a reclaim missed pages of a file that an unlink frees",
    )
}

/// A `sync` finds nothing wrong with a file that goes while it is on its way
/// to write it, by an unlink or by a rename over it.
fn synced_beside_removals() -> TestResult {
    let (fs, _disk) = mount(empty()?)?;
    let is_over = Arc::new(AtomicBool::new(false));
    let join = Join::new();
    let (other, over) = (fs.clone(), is_over.clone());
    join.spawn(move || {
        let mut result = Ok(());
        while !over.load(Ordering::Acquire) {
            result = result.and(other.sync());
        }
        result.map_err(|_| "a sync beside removals failed")
    })?;
    let root = fs.root();
    let removed = (|| {
        for round in 0..rounds_of_race(4000) {
            drop(file(&root, b"gone", b"data")?);
            if round % 2 == 0 {
                root.unlink(b"gone").map_err(|_| "unlink failed")?;
                continue;
            }
            drop(file(&root, b"new", b"data")?);
            root.rename(b"new", &root, b"gone", RenameMode::Replace)
                .map_err(|_| "a rename failed")?;
            root.unlink(b"gone").map_err(|_| "unlink failed")?;
        }
        Ok(())
    })();
    is_over.store(true, Ordering::Release);
    join.wait(1)?;
    removed?;
    fs.remount(true)
        .map_err(|_| "the volume did not become read-only")
}

/// How many extents a file has in the tests that count as large.
const EXTENTS: usize = 1200;
/// The size that they truncate it to, in the middle of a page with data.
const CUT: u64 = 200 * PAGE + 1;
const PAGE: u64 = PAGE_SIZE as u64;

/// A large file is freed in parts, whichever way it lost its last name, by the
/// next sync after nobody has it open. So is what it loses when it becomes
/// shorter, before the call returns. Others change the volume meanwhile.
fn large_files_go() -> TestResult {
    let (fs, disk) = mount(empty()?)?;
    let root = fs.root();
    fs.limit_leaves(256 << 10);
    let free = |fs: &cairnfs::CairnFs| {
        fs.stats()
            .map(|stats| stats.free_blocks as usize)
            .ok_or("no statfs counts")
    };
    // Every other page, so that no two are in one extent.
    let scattered = |name: &[u8]| {
        let file = file(&root, name, b"x")?;
        for i in 1..EXTENTS {
            file.write_at(WriteAt::Offset((2 * i * PAGE_SIZE) as u64), b"x")
                .map_err(|_| "a write failed")?;
            sched::yield_now();
        }
        fs.sync().map_err(|_| "sync failed")?;
        fs.drop_caches();
        Ok::<_, &'static str>(file)
    };

    let is_over = Arc::new(AtomicBool::new(false));
    let join = Join::new();
    let (others, over) = (root.clone(), is_over.clone());
    join.spawn(move || {
        while !over.load(Ordering::Acquire) {
            file(&others, b"beside", b"beside")?;
            others.unlink(b"beside").map_err(|_| "unlink failed")?;
            sched::yield_now();
        }
        Ok(())
    })?;
    let gone = || -> TestResult {
        drop(scattered(b"large")?);
        let mut volume = open(disk.durable.lock().clone())?;
        let id = named(&mut volume, b"large").map_err(|_| "a name is missing")?;
        volume.at_once = 2;
        check(volume.is_large(id), "the file is not large")?;
        drop(volume);
        let before = free(&fs)?;
        root.unlink(b"large").map_err(|_| "unlink failed")?;
        fs.sync().map_err(|_| "sync failed")?;
        let is_free = free(&fs)? > before + EXTENTS / 2;
        check(is_free, "an unlinked file keeps its blocks")?;

        drop(scattered(b"large")?);
        file(&root, b"new", b"new")?;
        let before = free(&fs)?;
        root.rename(b"new", &root, b"large", RenameMode::Replace)
            .map_err(|_| "rename failed")?;
        fs.sync().map_err(|_| "sync failed")?;
        let is_free = free(&fs)? > before + EXTENTS / 2;
        check(is_free, "a replaced file keeps its blocks")?;

        let held = scattered(b"held")?;
        let before = free(&fs)?;
        root.unlink(b"held").map_err(|_| "unlink failed")?;
        fs.sync().map_err(|_| "sync failed")?;
        let mut byte = [0];
        let read = held.read_at((2 * (EXTENTS - 1) * PAGE_SIZE) as u64, &mut byte);
        check(read == Ok(1) && byte == *b"x", "an open file lost its data")?;
        drop(held);
        fs.sync().map_err(|_| "sync failed")?;
        let is_free = free(&fs)? > before + EXTENTS / 2;
        check(is_free, "a closed file keeps its blocks")?;

        let cut = scattered(b"cut")?;
        let before = free(&fs)?;
        resize(&cut, CUT)?;
        let is_free = free(&fs)? > before + EXTENTS / 2;
        check(is_free, "a truncated file keeps its blocks")?;
        let last = 2 * (EXTENTS as u64 - 1) * PAGE;
        resize(&cut, last + 1)?;
        let mut bytes = [1; 2];
        let read = cut.read_at(CUT - 1, &mut bytes);
        check(
            read == Ok(2) && bytes == *b"x\0",
            "a file was cut too short",
        )?;
        let read = cut.read_at(last, &mut byte);
        check(read == Ok(1) && byte == [0], "a file has what was cut")
    };
    let gone = gone();
    is_over.store(true, Ordering::Release);
    join.wait(1)?;
    gone?;

    fs.sync().map_err(|_| "sync failed")?;
    let mut volume = open(disk.durable.lock().clone())?;
    check(
        contents(&mut volume, &[b"large"])? == b"new",
        "the new file is not in the place of the large one",
    )?;
    check(
        volume.release_orphans() == Ok(0),
        "a large file was left for the next mount",
    )
}

/// A volume that a crash left halfway through a truncation ends it once it can
/// be written, also for who has had the file open before that.
fn ends_a_truncation() -> TestResult {
    let mut volume = open(empty()?)?;
    volume.at_once = 2;
    let id = (|| {
        let id = volume.file(cairn::ROOT, b"cut", b"")?;
        for i in 0..EXTENTS {
            volume.write(id, 2 * i * PAGE_SIZE, b"xy")?;
        }
        Ok::<_, cairn::Error>(id)
    })()
    .map_err(|_| "a file was not made")?;
    let part = volume.truncate_part(id, CUT as usize);
    check(part == Ok(false), "the file is not large")?;
    volume.fsync(id).map_err(|_| "fsync failed")?;

    let (device, _disk) = device_of(volume.into_device(), true);
    let fs = cairnfs::mount(device, b"ram".to_vec(), true)
        .map_err(|_| "the volume did not mount for reading")?;
    let root = fs.root();
    let file = root.lookup(b"cut").map_err(|_| "a name is missing")?;
    check(
        file.metadata().size > CUT,
        "a mount for reading cut the file",
    )?;
    let mut bytes = [0; 2];
    let read = file.read_at(CUT - 1, &mut bytes);
    check(read == Ok(2) && bytes == *b"xy", "the file reads wrong")?;
    let last = (file.metadata().size - 1) / PAGE;
    let read = file.read_at(last * PAGE, &mut bytes);
    check(read == Ok(2), "the last page cannot be read")?;
    let (mm, address) = mapped(fs.clone(), b"/cut", last)?;
    let touch = || mm.with(|space| space.handle_fault(address, Access::Read));
    check(touch() == Ok(()), "the last page cannot be mapped")?;

    fs.remount(false).map_err(|_| "remounting failed")?;
    check(file.metadata().size == CUT, "the truncation did not end")?;
    check(
        file.read_at(CUT, &mut bytes) == Ok(0),
        "the file has bytes after its end",
    )?;
    check(
        touch() == Err(Fault::Bus),
        "a program still has a page after the end of the file",
    )?;
    resize(&file, CUT + 1)?;
    let read = file.read_at(CUT - 1, &mut bytes);
    check(read == Ok(2) && bytes == *b"x\0", "a file has what was cut")
}

/// A process that has the page at `index` of the file at `path` mapped, and
/// where.
fn mapped(
    fs: Arc<cairnfs::CairnFs>,
    path: &[u8],
    index: u64,
) -> Result<(Arc<Mm>, VirtAddr), &'static str> {
    let vfs = Vfs::new(fs, Arc::new(dev::Devices));
    let (context, files) = (FsContext::new(vfs.root()), FdTable::new(0));
    let caller = Caller {
        fs: &context,
        files: &files,
        cred: &Arc::new(Cred::root()),
    };
    let file = vfs
        .open(&caller, AT_FDCWD, path, OpenFlags::O_RDONLY, 0)
        .map_err(|_| "a file was not opened")?;
    let object = FileObject::new(file, true).map_err(|_| "a file has no pages to map")?;
    let mut space = AddressSpace::new().map_err(|_| "no memory for an address space")?;
    let address = space
        .map(
            Placement::Anywhere,
            PAGE_SIZE,
            Protection::READ,
            Sharing::Shared,
            Backing::Object {
                object: Arc::new(object),
                first_page: index,
            },
            VmaName::Anonymous,
        )
        .map_err(|_| "mapping a file failed")?;
    Ok((Mm::new(space, UserNs::INITIAL), address))
}

/// What `fsync` returned for is there after a power cut, with the names of
/// its directory, and so is what came before it.
fn synced_survives() -> TestResult {
    let (fs, disk) = mount(empty()?)?;
    let root = fs.root();
    let cut = || open(disk.durable.lock().clone());
    let first = pattern(1, 3 * PAGE_SIZE + 5);
    let one = file(&root, b"one", &first)?;
    one.fsync(false).map_err(|_| "fsync failed")?;
    check(
        contents(&mut cut()?, &[b"one"])? == first,
        "a synced file is not on the disk",
    )?;

    // A replacement: the old contents or the new, whatever the moment.
    let second = pattern(2, 2 * PAGE_SIZE);
    file(&root, b"new", &second)?;
    root.rename(b"new", &root, b"one", RenameMode::Replace)
        .map_err(|_| "rename failed")?;
    let found = contents(&mut cut()?, &[b"one"])?;
    check(
        found == first || found == second,
        "a replaced file has neither contents",
    )?;
    root.fsync(false)
        .map_err(|_| "fsync of a directory failed")?;
    check(
        contents(&mut cut()?, &[b"one"])? == second,
        "a synced rename is not on the disk",
    )?;

    // Overwrites and appends of one file, each synced.
    let log = file(&root, b"log", b"")?;
    let mut wanted = Vec::new();
    for i in 0..40 {
        let piece = pattern(i, 700);
        log.write_at(WriteAt::End, &piece)
            .map_err(|_| "an append failed")?;
        wanted.extend_from_slice(&piece);
        log.write_at(WriteAt::Offset(10), &[i as u8; 20])
            .map_err(|_| "an overwrite failed")?;
        wanted[10..30].fill(i as u8);
        log.fsync(true).map_err(|_| "fdatasync failed")?;
        check(
            contents(&mut cut()?, &[b"log"])? == wanted,
            "synced writes are not on the disk",
        )?;
    }
    Ok(())
}

/// A mount after a crash that left the disk its power finds records that
/// only the cache of the disk has. An `fsync` of what they say makes them
/// durable.
fn found_in_the_log() -> TestResult {
    let (fs, disk) = mount(empty()?)?;
    fs.sync().map_err(|_| "sync failed")?;
    let durable = disk.durable.lock().clone();
    let data = pattern(3, 3 * PAGE_SIZE);
    let new = file(&fs.root(), b"new", &data)?;
    new.fsync(false).map_err(|_| "fsync failed")?;
    let written = disk.written.lock().clone();

    let (device, disk) = device_of(written, true);
    *disk.durable.lock() = durable;
    let fs = cairnfs::mount(device, b"ram".to_vec(), false)
        .map_err(|_| "the volume did not mount after a crash")?;
    let new = fs
        .root()
        .lookup(b"new")
        .map_err(|_| "the mount did not read the log")?;
    new.fsync(false).map_err(|_| "fsync failed after a crash")?;
    let mut volume = open(disk.durable.lock().clone())?;
    check(
        contents(&mut volume, &[b"new"])? == data,
        "an fsync did not make durable what a mount found",
    )
}

/// A mapping reads the pages of a file, and stores through it are written
/// back.
fn mapped_pages() -> TestResult {
    let (fs, disk) = mount(empty()?)?;
    let root = fs.root();
    let mut data = pattern(6, 3 * PAGE_SIZE);
    let mapped = file(&root, b"mapped", &data)?;
    fs.sync().map_err(|_| "sync failed")?;
    crate::fs::caches::reclaim(usize::MAX);
    mapped
        .load_page(1, Nearby::Unknown)
        .map_err(|_| "a page did not load")?;
    check(!mapped.page_stored(1), "a clean page takes stores")?;
    mapped.map_writable().map_err(|_| "mapping failed")?;
    mapped
        .page_mkwrite(1)
        .map_err(|_| "a page takes no stores")?;
    check(mapped.page_writable(1), "a page forgot that it is written")?;
    // As a program sees it: what it saw is followed by something later, while
    // stores that nobody looks between may share a time.
    let before = mapped.metadata_to_show().mtime;
    check(mapped.page_stored(1), "a dirty page takes no stores")?;
    let after = mapped.metadata().mtime;
    let moved = (after.tv_sec, after.tv_nsec) > (before.tv_sec, before.tv_nsec);
    check(moved, "a store left the time of the file")?;
    mapped
        .with_page(1, false, &mut |page| {
            if let Some(page) = page {
                contents::fill(page, 100..106, |bytes| bytes.copy_from_slice(b"stored"));
            }
        })
        .map_err(|_| "a loaded page is gone")?;
    data[PAGE_SIZE + 100..][..6].copy_from_slice(b"stored");
    mapped.fsync(false).map_err(|_| "fsync failed")?;
    check(!mapped.page_writable(1), "a clean page takes stores")?;
    mapped.unmap_writable();
    let mut volume = open(disk.durable.lock().clone())?;
    check(
        contents(&mut volume, &[b"mapped"])? == data,
        "a store through a mapping is not on the disk",
    )
}

fn mapped_stores_in_order() -> TestResult {
    let (fs, _) = mount(empty()?)?;
    super::file_map::stores_in_order(fs)
}

/// Fills the page `index` of `file` with `byte`, as stores through a mapping
/// do.
fn store_mapped(file: &Arc<dyn Inode>, index: u64, byte: u8) -> TestResult {
    file.page_mkwrite(index)
        .map_err(|_| "a page takes no stores")?;
    let mut has_stored = false;
    file.with_page(index, false, &mut |page| {
        if let Some(page) = page {
            contents::fill(page, 0..PAGE_SIZE, |bytes| bytes.fill(byte));
            has_stored = true;
        }
    })
    .map_err(|_| "a loaded page is gone")?;
    check(has_stored, "a loaded page is gone")
}

/// Stores through a mapping between the moment a page goes to the volume and
/// the one at which the disk takes its data: once for pages that go straight
/// to their blocks, and once for pages in the log, which a checkpoint sends
/// there. After a power cut each page is as it was before the stores or, if
/// the flusher came by, after them. A disk that got the page of the cache
/// itself has other data than the checksum is of.
fn stores_before_the_disk() -> TestResult {
    /// Enough to go straight to blocks.
    const PAGES: usize = 32;
    const LOGGED: usize = 2;
    let (fs, disk) = mount(empty()?)?;
    let mapped = file(&fs.root(), b"mapped", &[0; PAGES * PAGE_SIZE])?;
    fs.sync().map_err(|_| "sync failed")?;
    mapped
        .write_at(WriteAt::Offset(0), &[1; PAGES * PAGE_SIZE])
        .map_err(|_| "writing failed")?;
    mapped.map_writable().map_err(|_| "mapping failed")?;
    let on_disk = |old: u8, new: u8, pages: usize| -> TestResult {
        let mut volume = open(disk.durable.lock().clone())?;
        let data = contents(&mut volume, &[b"mapped"])?;
        let mut pages = data.chunks(PAGE_SIZE).take(pages);
        check(
            pages.all(|page| [old, new].iter().any(|byte| page.iter().all(|b| b == byte))),
            "a page has neither the old data nor the new",
        )
    };

    disk.holds_writes.store(true, Ordering::Relaxed);
    let join = Join::new();
    let other = mapped.clone();
    join.spawn(move || other.fsync(false).map_err(|_| "fsync failed"))?;
    let is_waiting = waits_for(|| !disk.held.lock().is_empty());
    mapped.ready_ahead(1..16);
    let is_ahead = (1..16).any(|index| mapped.page_writable(index));
    let stored = (0..PAGES as u64).try_for_each(|index| store_mapped(&mapped, index, 2));
    disk.holds_writes.store(false, Ordering::Relaxed);
    disk.release();
    join.wait(1)?;
    stored?;
    check(is_waiting, "no write of the pages waited")?;
    check(
        !is_ahead,
        "pages on their way to the disk took stores ahead",
    )?;
    on_disk(1, 2, PAGES)?;

    fs.sync().map_err(|_| "sync failed")?;
    fs.take_checkpoint().map_err(|_| "no checkpoint")?;
    mapped
        .write_at(WriteAt::Offset(0), &[3; LOGGED * PAGE_SIZE])
        .map_err(|_| "writing failed")?;
    mapped.fsync(false).map_err(|_| "fsync failed")?;
    (0..LOGGED as u64).try_for_each(|index| store_mapped(&mapped, index, 4))?;
    fs.take_checkpoint().map_err(|_| "no checkpoint")?;
    mapped.unmap_writable();
    on_disk(3, 4, LOGGED)
}

/// Holes read as zeros and take no space, writes fill them, and a punch
/// makes one.
fn holes() -> TestResult {
    const FAR: usize = 40 * PAGE_SIZE;
    let (fs, disk) = mount(empty()?)?;
    let root = fs.root();
    let sparse = file(&root, b"sparse", b"start")?;
    let end = pattern(8, 2 * PAGE_SIZE);
    sparse
        .write_at(WriteAt::Offset(FAR as u64), &end)
        .map_err(|_| "a write past the end failed")?;
    let mut data = vec![0; FAR + end.len()];
    data[..5].copy_from_slice(b"start");
    data[FAR..].copy_from_slice(&end);
    check(reads(&sparse, &data), "a hole has something in it")?;
    fs.sync().map_err(|_| "sync failed")?;
    check(sparse.metadata().blocks <= 24, "a hole takes space")?;
    check(
        sparse.next_data(PAGE_SIZE as u64) == Ok(Some(FAR as u64..data.len() as u64)),
        "the data after the hole was not found",
    )?;
    let mode = FallocFlags::FALLOC_FL_PUNCH_HOLE | FallocFlags::FALLOC_FL_KEEP_SIZE;
    sparse
        .fallocate(mode, FAR as u64 - 10, PAGE_SIZE as u64 + 30)
        .map_err(|_| "punching a hole failed")?;
    data[FAR - 10..][..PAGE_SIZE + 30].fill(0);
    check(reads(&sparse, &data), "a punched hole has something in it")?;
    fs.sync().map_err(|_| "sync failed")?;
    crate::fs::caches::reclaim(usize::MAX);
    check(reads(&sparse, &data), "a punched hole came back")?;
    resize(&sparse, FAR as u64 + 20)?;
    resize(&sparse, data.len() as u64)?;
    data[FAR + 20..].fill(0);
    check(reads(&sparse, &data), "what a truncate cut came back")?;
    fs.sync().map_err(|_| "sync failed")?;
    let mut volume = open(disk.durable.lock().clone())?;
    check(
        contents(&mut volume, &[b"sparse"])? == data,
        "a sparse file differs on the disk",
    )
}

/// A file keeps its length when its end becomes a hole before any of it is on
/// the disk, also when a program sets the time of the file after that, and
/// then has the time that the program set.
fn unwritten_ends() -> TestResult {
    let (fs, disk) = mount(empty()?)?;
    let root = fs.root();
    let start = pattern(9, 2 * PAGE_SIZE);
    let mode = FallocFlags::FALLOC_FL_PUNCH_HOLE | FallocFlags::FALLOC_FL_KEEP_SIZE;
    let set = Timespec {
        tv_sec: 1_000_000_007,
        tv_nsec: 0,
    };
    let cases = [
        (&b"whole"[..], 4 * PAGE_SIZE, false),
        (b"part", 3 * PAGE_SIZE + 5, false),
        (b"whole, time set", 4 * PAGE_SIZE, true),
        (b"part, time set", 3 * PAGE_SIZE + 5, true),
    ];
    for (name, len, sets_time) in cases {
        let file = file(&root, name, &start)?;
        file.fsync(false).map_err(|_| "fsync failed")?;
        let from = start.len() as u64;
        file.write_at(WriteAt::Offset(from), &vec![1; len])
            .map_err(|_| "a write past the end failed")?;
        file.fallocate(mode, from, len as u64)
            .map_err(|_| "punching a hole failed")?;
        if sets_time {
            let attr = SetAttr {
                mtime: Some(TimeSet::At(set)),
                ..SetAttr::default()
            };
            file.setattr(&attr).map_err(|_| "setting a time failed")?;
        }
        file.fsync(false).map_err(|_| "fsync failed")?;
        let mut data = start.clone();
        data.resize(start.len() + len, 0);
        check(reads(&file, &data), "a punched end does not read as zeros")?;
        let mut volume = open(disk.durable.lock().clone())?;
        check(
            contents(&mut volume, &[name])? == data,
            "a file with a punched end differs on the disk",
        )?;
        let id = named(&mut volume, name);
        let inode = id.and_then(|id| volume.look(|volume| volume.inode(id)));
        let mtime = inode.map_err(|_| "an inode is missing")?.mtime;
        check(
            !sets_time || mtime == set.tv_sec * 1_000_000_000,
            "the disk does not have the time that was set",
        )?;
    }
    Ok(())
}

/// A write to a full volume says so at once, what was written before stays,
/// and removing files makes room again.
fn full() -> TestResult {
    let (fs, disk) = mount(empty()?)?;
    let root = fs.root();
    let kept = pattern(5, 4 * PAGE_SIZE);
    file(&root, b"kept", &kept)?;
    let filler = file(&root, b"filler", b"")?;
    let piece = pattern(4, 64 * PAGE_SIZE);
    let mut written = 0;
    let end = loop {
        match filler.write_at(WriteAt::End, &piece) {
            Ok((count, _)) => written += count,
            Err(err) => break err,
        }
        if written > DATA_BLOCKS as usize * BLOCK {
            return Err("a volume took more than it has room for");
        }
    };
    check(end == Errno::ENOSPC, "a full volume gave another error")?;
    check(
        written > DATA_BLOCKS as usize * BLOCK / 2,
        "a volume was full too early",
    )?;
    filler
        .fsync(false)
        .map_err(|_| "a promised block was not there")?;
    // What has blocks can still be written over.
    let new = pattern(6, kept.len());
    let kept = root.lookup(b"kept").map_err(|_| "a file is gone")?;
    kept.write_at(WriteAt::Offset(0), &new)
        .map_err(|_| "a full volume takes no overwrite")?;
    kept.fsync(false)
        .map_err(|_| "an overwrite of a full volume was lost")?;
    root.unlink(b"filler")
        .map_err(|_| "a full volume lets nothing go")?;
    drop(filler);
    fs.sync().map_err(|_| "sync failed")?;
    let again = file(&root, b"again", &piece)?;
    again.fsync(false).map_err(|_| "fsync failed")?;
    let mut volume = open(disk.durable.lock().clone())?;
    check(
        contents(&mut volume, &[b"kept"])? == new && contents(&mut volume, &[b"again"])? == piece,
        "a file differs after the volume was full",
    )
}

/// A trim wipes what a removed file had, but not before a checkpoint, and
/// nothing else. A disk that fails a discard or knows none says so.
fn trims() -> TestResult {
    const LEN: usize = 64 * PAGE_SIZE;
    const SECTORS: usize = LEN / SECTOR_SIZE as usize;
    let (fs, disk) = mount(empty()?)?;
    let root = fs.root();
    let kept = vec![0x3e; LEN];
    file(&root, b"kept", &kept)?;
    file(&root, b"gone", &[0xc7; LEN])?;
    fs.sync().map_err(|_| "sync failed")?;
    root.unlink(b"gone").map_err(|_| "unlink failed")?;
    check(fs.may_trim().is_ok(), "the volume takes no trim")?;
    check(
        fs.trim(ALL).is_ok_and(|bytes| bytes > 0) && disk.count(0xc7) == SECTORS,
        "a trim took blocks that a power cut gives back",
    )?;
    let mut before = open(disk.durable.lock().clone())?;
    check(
        contents(&mut before, &[b"gone"])? == [0xc7; LEN],
        "a removed file changed before its removal was durable",
    )?;
    drop(root);
    fs.unmounted();
    drop(fs);

    let (fs, disk) = mount(core::mem::take(&mut *disk.durable.lock()))?;
    disk.fails_discards.store(true, Ordering::Relaxed);
    check(
        fs.trim(ALL) == Err(Errno::EIO),
        "a failed discard was not reported",
    )?;
    disk.fails_discards.store(false, Ordering::Relaxed);
    let free = fs.stats().ok_or("no statfs counts")?.free_blocks;
    check(
        fs.trim(ALL) == Ok(free * BLOCK as u64),
        "a trim after a failed one did not take every free block",
    )?;
    check(
        disk.count(0xc7) == 0 && disk.count(0x3e) == SECTORS,
        "a trim left a removed file or took another",
    )?;
    check(fs.trim(ALL) == Ok(0), "blocks were discarded twice")?;
    let root = fs.root();
    file(&root, b"new", &kept)?;
    fs.sync()
        .map_err(|_| "sync failed after a failed discard")?;
    let mut volume = open(disk.durable.lock().clone())?;
    check(
        contents(&mut volume, &[b"kept"])? == kept && contents(&mut volume, &[b"new"])? == kept,
        "a file differs after a trim",
    )?;

    let (device, _) = device_of(empty()?, false);
    let fs =
        cairnfs::mount(device, b"ram".to_vec(), false).map_err(|_| "the volume did not mount")?;
    check(
        fs.may_trim() == Err(Errno::EOPNOTSUPP),
        "a trim began on a disk without discards",
    )
}

/// Files are written to a volume with little more room than each needs,
/// while one trim after the other has all of that. Who writes waits for the
/// disk, and never finds the volume full.
fn trims_among_writers() -> TestResult {
    const LEN: usize = 64 * PAGE_SIZE;
    /// What a file needs with what stays for names and nodes.
    const ROOM: u64 = 160;
    let (fs, disk) = mount(empty()?)?;
    let root = fs.root();
    let filler = file(&root, b"filler", b"")?;
    loop {
        let available = fs.stats().ok_or("no statfs counts")?.available_blocks;
        let len = available.saturating_sub(ROOM).min(64) as usize * PAGE_SIZE;
        if len == 0 {
            break;
        }
        filler
            .write_at(WriteAt::End, &vec![0x3e; len])
            .map_err(|_| "the volume was full too early")?;
        filler.fsync(false).map_err(|_| "fsync failed")?;
    }
    fs.sync().map_err(|_| "sync failed")?;

    let over = Arc::new(AtomicBool::new(false));
    let join = Join::new();
    disk.holds_discards.store(true, Ordering::Relaxed);
    let (slow, end) = (disk.clone(), over.clone());
    join.spawn(move || {
        while !end.load(Ordering::Acquire) {
            // Each waits for a millisecond at least.
            let waits = !slow.held.lock().is_empty();
            sched::sleep(Duration::from_millis(1));
            if waits {
                slow.release();
            }
        }
        slow.holds_discards.store(false, Ordering::Release);
        slow.release();
        Ok(())
    })?;
    let (trimmed, end) = (fs.clone(), over.clone());
    join.spawn(move || {
        while !end.load(Ordering::Acquire) {
            trimmed.trim(ALL).map_err(|_| "a trim failed")?;
            sched::yield_now();
        }
        Ok(())
    })?;
    let mut met = 0;
    let written = (0..100).try_for_each(|i| {
        let data = pattern(i, LEN);
        let before = disk.waited.load(Ordering::Relaxed);
        let is_met = || disk.waited.load(Ordering::Relaxed) != before;
        let new = file(&root, b"new", &data)?;
        // With one CPU a trim only comes while this one waits. It finds
        // nothing if it had every free block before.
        let limit = time::now() + Duration::from_millis(20);
        while !is_met() && time::now() < limit {
            sched::yield_now();
        }
        new.fsync(false)
            .map_err(|_| "a file found no room beside a trim")?;
        met += usize::from(is_met());
        crate::fs::caches::reclaim(usize::MAX);
        check(reads(&new, &data), "a file lost its contents to a trim")?;
        root.unlink(b"new").map_err(|_| "unlink failed")
    });
    over.store(true, Ordering::Release);
    join.wait(2)?;
    written?;
    check(met > 0, "no file met a trim")?;
    check(
        !disk.clashed.load(Ordering::Relaxed),
        "blocks were written while the disk discarded them",
    )?;
    fs.sync().map_err(|_| "sync failed")?;
    let mut volume = open(disk.durable.lock().clone())?;
    let left = contents(&mut volume, &[b"filler"])?;
    check(
        left.len() as u64 == filler.metadata().size && left.iter().all(|&byte| byte == 0x3e),
        "a trim took what a file has",
    )
}

/// While a checkpoint sends many overwrites to their places and the disk
/// takes none of them, others look up names and read files.
fn reads_beside_a_checkpoint() -> TestResult {
    // Half of them do not make the volume take a checkpoint by itself.
    const PAGES: usize = 1536;
    let (fs, disk) = mount(empty()?)?;
    let root = fs.root();
    let mut data = vec![0x3e; PAGES * PAGE_SIZE];
    let db = file(&root, b"db", &data)?;
    let other = pattern(1, 8 * PAGE_SIZE);
    file(&root, b"other", &other)?;
    fs.sync().map_err(|_| "sync failed")?;
    for index in (0..PAGES).step_by(2) {
        let at = index * PAGE_SIZE;
        let page = pattern(index as u32, PAGE_SIZE);
        db.write_at(WriteAt::Offset(at as u64), &page)
            .map_err(|_| "a page was not written")?;
        data[at..at + PAGE_SIZE].copy_from_slice(&page);
    }
    fs.sync().map_err(|_| "sync of the overwrites failed")?;
    drop(db);
    fs.drop_caches();

    disk.holds_writes.store(true, Ordering::Relaxed);
    let join = Join::new();
    let closed = fs.clone();
    join.spawn(move || {
        closed
            .remount(true)
            .map_err(|_| "the volume did not become read-only")
    })?;
    let is_sending = waits_for(|| !disk.held.lock().is_empty());
    let has_read = Arc::new(AtomicBool::new(false));
    let (dir, done) = (root.clone(), has_read.clone());
    join.spawn(move || {
        let other_file = dir.lookup(b"other").map_err(|_| "a name is missing")?;
        check(reads(&other_file, &other), "a file reads wrong")?;
        done.store(true, Ordering::Release);
        Ok(())
    })?;
    let has_read = waits_for(|| has_read.load(Ordering::Acquire));
    let is_held = !disk.held.lock().is_empty();
    disk.holds_writes.store(false, Ordering::Relaxed);
    disk.release();
    join.wait(2)?;
    check(is_sending && is_held, "no write of the checkpoint waited")?;
    check(has_read, "a reader waited for a checkpoint")?;
    let mut volume = open(disk.durable.lock().clone())?;
    check(
        contents(&mut volume, &[b"db"])? == data,
        "a file differs after a checkpoint in parts",
    )
}

/// Who waits for the disk to read a part of the tree keeps nobody else from
/// the volume, and two who need the same part read it once.
fn leaves_beside_others() -> TestResult {
    let (fs, disk) = mount(empty()?)?;
    let root = fs.root();
    for i in 0..1000 {
        file(&root, format!("{i}").as_bytes(), &[7; 100])?;
    }
    drop(root);
    fs.unmounted();
    let left = core::mem::take(&mut *disk.durable.lock());
    let (fs, disk) = mount(left)?;
    let root = fs.root();

    disk.holds_reads.store(true, Ordering::Relaxed);
    let join = Join::new();
    let found = Arc::new(IrqSpinLock::new(Vec::new()));
    for _ in 0..2 {
        let (root, found) = (root.clone(), found.clone());
        join.spawn(move || {
            let file = root.lookup(b"500").map_err(|_| "a name is missing")?;
            found.lock().push(file.metadata().ino);
            Ok(())
        })?;
        // The second one gets as far as it can.
        sched::sleep(Duration::from_millis(20));
    }
    let is_reading = waits_for(|| !disk.held.lock().is_empty());
    let has_changed = Arc::new(AtomicBool::new(false));
    let (dir, done) = (root.clone(), has_changed.clone());
    join.spawn(move || {
        let mode = SetAttr {
            perm: Some(0o700),
            ..SetAttr::default()
        };
        dir.setattr(&mode).map_err(|_| "a mode was not set")?;
        done.store(true, Ordering::Release);
        Ok(())
    })?;
    let has_changed = waits_for(|| has_changed.load(Ordering::Acquire));
    let reads = disk.held.lock().len();
    disk.holds_reads.store(false, Ordering::Relaxed);
    // One that came to the disk just before may be held only now.
    let are_over = waits_for(|| {
        disk.release();
        found.lock().len() == 2
    });
    join.wait(3)?;
    check(is_reading, "no name had to be read")?;
    check(has_changed, "a change waited for a read of others")?;
    check(reads == 1, "two who need the same part read it twice")?;
    let found = found.lock();
    check(are_over && found[0] == found[1], "a name has two files")
}

/// Files that one thread overwrites as a whole while others read them.
struct Versions {
    /// The version of each file that is being written, or was last.
    begun: Vec<AtomicUsize>,
    /// The last one whose write has returned.
    done: Vec<AtomicUsize>,
}

impl Versions {
    /// Bytes of each file, few enough for an item of the tree.
    const SIZE: usize = 700;

    fn new(files: usize) -> Versions {
        let none = || (0..files).map(|_| AtomicUsize::new(0)).collect();
        Versions {
            begun: none(),
            done: none(),
        }
    }

    /// What a version of a file has, which no other version of any file
    /// resembles.
    fn content(file: usize, version: usize) -> Vec<u8> {
        let words = (0..Self::SIZE.div_ceil(8) as u64).flat_map(|at| {
            let mut word = ((file as u64) << 40 | (version as u64) << 16 | at)
                .wrapping_add(1)
                .wrapping_mul(0x9e37_79b9_7f4a_7c15);
            word = (word ^ word >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            word = (word ^ word >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
            (word ^ word >> 31).to_le_bytes()
        });
        words.take(Self::SIZE).collect()
    }

    /// Whether each byte of `data` is that of one of these versions. A read
    /// takes no lock that keeps a writer from the page, so it can have a part
    /// of what is being written beside a part of what was there.
    fn is_of(data: &[u8], file: usize, versions: RangeInclusive<usize>) -> bool {
        let versions: Vec<_> = versions.map(|at| Self::content(file, at)).collect();
        let is_known =
            |(at, byte): (usize, &u8)| versions.iter().any(|content| content[at] == *byte);
        data.len() == Self::SIZE && data.iter().enumerate().all(is_known)
    }

    fn write(&self, node: &Arc<dyn Inode>, file: usize) -> TestResult {
        let version = self.begun[file].load(Ordering::Relaxed) + 1;
        self.begun[file].store(version, Ordering::Relaxed);
        // Who reads a byte of it finds that it had begun.
        fence(Ordering::SeqCst);
        node.write_at(WriteAt::Offset(0), &Self::content(file, version))
            .map_err(|_| "an overwrite failed")?;
        self.done[file].store(version, Ordering::Release);
        Ok(())
    }

    /// Reads a file, which has to have what was last written before that or
    /// something that was written meanwhile.
    fn check(&self, node: &Arc<dyn Inode>, file: usize) -> TestResult {
        let mut data = vec![0; Self::SIZE + 1];
        let first = self.done[file].load(Ordering::Acquire);
        let read = node.read_at(0, &mut data);
        fence(Ordering::SeqCst);
        let last = self.begun[file].load(Ordering::Relaxed);
        data.truncate(read.map_err(|err| {
            crate::kprintln!("file {file}, version {first} to {last}: {err:?}");
            "a file cannot be read among writers"
        })?);
        if Self::is_of(&data, file, first..=last) {
            return Ok(());
        }
        crate::kprintln!(
            "file {file} should have version {first} to {last}, and has {} bytes:",
            data.len()
        );
        for (at, part) in data.chunks(64).enumerate() {
            crate::kprintln!("  from {}: {}", at * 64, self.origin(part, at * 64));
        }
        Err("a file differs among writers")
    }

    /// Whose bytes `part` has, which was read from the offset `at` on.
    fn origin(&self, part: &[u8], at: usize) -> String {
        if part.iter().all(|&byte| byte == 0) {
            return "zeros".into();
        }
        for (file, begun) in self.begun.iter().enumerate() {
            for version in 0..=begun.load(Ordering::Relaxed) {
                if Self::content(file, version).get(at..at + part.len()) == Some(part) {
                    return format!("file {file}, version {version}");
                }
            }
        }
        format!("{part:02x?}")
    }
}

/// A tree four times as large as its leaves may be, with readers, a writer
/// and somebody who wants memory back. What they read is what was written, and
/// after a power cut everything is there that was synced.
fn leaves_that_go() -> TestResult {
    const FILES: usize = 1500;
    const MOST: usize = 256 << 10;
    /// The next of a row of numbers in no order.
    fn chosen(state: &mut usize) -> usize {
        *state = (*state * 1_103_515_245 + 12_345) % (1 << 31);
        (*state >> 8) % FILES
    }
    let is_of = Versions::is_of;
    check(
        is_of(&Versions::content(5, 2), 5, 1..=2)
            && !is_of(&Versions::content(5, 0), 5, 1..=2)
            && !is_of(&Versions::content(6, 2), 5, 1..=2)
            && !is_of(&[0; Versions::SIZE], 5, 1..=2),
        "wrong content would pass",
    )?;
    let name = |i: usize| format!("{i}");
    let versions = Arc::new(Versions::new(FILES));
    let (fs, disk) = mount(empty()?)?;
    let root = fs.root();
    for i in 0..FILES {
        file(&root, name(i).as_bytes(), &Versions::content(i, 0))?;
        sched::yield_now();
    }
    drop(root);
    fs.unmounted();
    let left = core::mem::take(&mut *disk.durable.lock());
    let (fs, disk) = mount(left)?;
    let root = fs.root();
    for i in 0..FILES {
        let file = root.lookup(name(i).as_bytes());
        versions.check(&file.map_err(|_| "a name is missing")?, i)?;
    }
    check(fs.leaves().0 > 4 * MOST, "the tree is too small")?;
    fs.limit_leaves(MOST);

    // A read that must not wait has what it needs read, and then gets it.
    let held = root.lookup(b"77").map_err(|_| "a name is missing")?;
    fs.drop_caches();
    check(fs.leaves().1 < MOST / 8, "leaves stayed that could go")?;
    let is_read = waits_for(|| {
        let mut data = [0; Versions::SIZE];
        sched::attempt(|| held.read_at(0, &mut data)) == Ok(data.len()) && is_of(&data, 77, 0..=0)
    });
    check(is_read, "a read that must not wait never gets its page")?;
    drop(held);

    let before = cairnfs::last_resorts();
    let is_over = Arc::new(AtomicBool::new(false));
    let most = Arc::new(AtomicUsize::new(0));
    let join = Join::new();
    for reader in 0..2 {
        let (fs, root, versions) = (fs.clone(), root.clone(), versions.clone());
        let (is_over, most) = (is_over.clone(), most.clone());
        join.spawn(move || {
            let mut state = reader;
            while !is_over.load(Ordering::Acquire) {
                let i = chosen(&mut state);
                let file = root.lookup(name(i).as_bytes());
                versions.check(&file.map_err(|_| "a name is missing")?, i)?;
                most.fetch_max(fs.leaves().1, Ordering::Relaxed);
                sched::yield_now();
            }
            Ok(())
        })?;
    }
    let (reclaimed, over) = (fs.clone(), is_over.clone());
    join.spawn(move || {
        for round in 0.. {
            if over.load(Ordering::Acquire) {
                break;
            }
            match round % 8 {
                0 => drop(reclaimed.drop_caches()),
                _ => drop(crate::fs::caches::forget_unused(16)),
            }
            sched::sleep(Duration::from_millis(1));
        }
        Ok(())
    })?;

    let mut state = 7;
    let mut write = || -> TestResult {
        for round in 0..300 {
            let i = chosen(&mut state);
            let file = root.lookup(name(i).as_bytes());
            versions.write(&file.map_err(|_| "a name is missing for a writer")?, i)?;
            if round % 50 == 49 {
                fs.sync().map_err(|_| "a sync failed")?;
            }
            sched::yield_now();
        }
        Ok(())
    };
    let written = write();
    is_over.store(true, Ordering::Release);
    join.wait(3)?;
    written?;
    crate::kprintln!(
        "Epitaph cairn: {} readers kept the volume, {} since the start",
        cairnfs::last_resorts() - before,
        cairnfs::last_resorts()
    );
    check(
        most.load(Ordering::Relaxed) <= MOST,
        "leaves that could go take more than they may",
    )?;

    let mut volume = open(disk.durable.lock().clone())?;
    for (i, done) in versions.done.iter().enumerate() {
        let last = done.load(Ordering::Relaxed);
        let data = contents(&mut volume, &[name(i).as_bytes()])?;
        check(
            data == Versions::content(i, last),
            "a file differs after a power cut",
        )?;
    }
    Ok(())
}

/// Changes that make a volume need a checkpoint do not wait for it: while the
/// disk takes no data for its place, more of them come.
fn changes_beside_a_checkpoint() -> TestResult {
    const PAGES: usize = 1536;
    // The log would be full before that.
    const MOST_CHANGES: u32 = 40_000;
    let value = |count: u32| pattern(count, 3000);
    let (fs, disk) = mount(empty()?)?;
    let root = fs.root();
    let mut data = vec![0x3e; PAGES * PAGE_SIZE];
    let db = file(&root, b"db", &data)?;
    fs.sync().map_err(|_| "sync failed")?;
    for index in (0..PAGES).step_by(2) {
        let at = index * PAGE_SIZE;
        let page = pattern(index as u32, PAGE_SIZE);
        db.write_at(WriteAt::Offset(at as u64), &page)
            .map_err(|_| "a page was not written")?;
        data[at..at + PAGE_SIZE].copy_from_slice(&page);
    }
    fs.sync().map_err(|_| "sync of the overwrites failed")?;

    disk.holds_writes.store(true, Ordering::Relaxed);
    let last = Arc::new(AtomicUsize::new(0));
    let join = Join::new();
    let (theirs, count, file) = (disk.clone(), last.clone(), db.clone());
    join.spawn(move || {
        let set = |count| {
            file.setxattr(b"user.count", &value(count), 0)
                .map_err(|_| "an attribute was not set")
        };
        let mut changes = 0;
        while theirs.held.lock().is_empty() && changes < MOST_CHANGES {
            changes += 1;
            set(changes)?;
            // As a program does when it returns from a call.
            sched::yield_now();
        }
        for _ in 0..100 {
            changes += 1;
            set(changes)?;
        }
        count.store(changes as usize, Ordering::Release);
        Ok(())
    })?;
    let is_sending = waits_for(|| !disk.held.lock().is_empty());
    let is_over = waits_for(|| last.load(Ordering::Acquire) != 0);
    let is_held = !disk.held.lock().is_empty();
    disk.holds_writes.store(false, Ordering::Relaxed);
    let is_saved = waits_for(|| {
        disk.release();
        last.load(Ordering::Acquire) != 0 && fs.sync().is_ok()
    });
    join.wait(1)?;
    check(is_sending && is_held, "no write of a checkpoint waited")?;
    check(is_over, "a change waited for a checkpoint")?;
    check(is_saved, "sync failed after the checkpoint")?;
    let mut volume = open(disk.durable.lock().clone())?;
    check(
        contents(&mut volume, &[b"db"])? == data,
        "a file differs after a checkpoint in parts",
    )?;
    let id = db.metadata().ino;
    let last = last.load(Ordering::Acquire) as u32;
    check(
        volume
            .look(|volume| Ok(volume.attribute(id, b"user.count")? == value(last)))
            .is_ok_and(|is_last| is_last),
        "the last change is not there",
    )
}

/// Has `join` run a thread that takes a checkpoint of `fs`, and returns once
/// that waits for the disk to make its nodes durable. The disk ends no flush
/// from then on until it is told to.
fn begin_checkpoint(fs: &Arc<cairnfs::CairnFs>, disk: &Fragile, join: &Arc<Join>) -> TestResult {
    let is_flushing = || !disk.held.lock().is_empty();
    disk.holds_flushes.store(true, Ordering::Relaxed);
    let fs = fs.clone();
    join.spawn(move || fs.take_checkpoint().map_err(|_| "a checkpoint failed"))?;
    // The first empties the cache of the disk ahead of the checkpoint.
    let is_first = waits_for(is_flushing);
    disk.release();
    check(
        is_first && waits_for(is_flushing),
        "no flush of a checkpoint waited",
    )
}

/// While the disk makes a checkpoint durable, programs change files and look
/// at them. The disk has either all from before it or all that came until the
/// next `sync`.
fn changes_beside_a_superblock() -> TestResult {
    let (fs, disk) = mount(empty()?)?;
    let root = fs.root();
    let old = pattern(1, 8 * PAGE_SIZE);
    let kept = file(&root, b"kept", &old)?;
    file(&root, b"gone", &old)?;
    fs.sync().map_err(|_| "sync failed")?;
    fs.take_checkpoint().map_err(|_| "no first checkpoint")?;
    let join = Join::new();
    file(&root, b"before", &old)?;
    fs.sync().map_err(|_| "sync of a file failed")?;
    begin_checkpoint(&fs, &disk, &join)?;

    let is_over = Arc::new(AtomicBool::new(false));
    let (dir, over, new) = (root.clone(), is_over.clone(), pattern(2, 8 * PAGE_SIZE));
    let data = new.clone();
    join.spawn(move || {
        for i in 0..100 {
            dir.create(format!("new-{i}").as_bytes(), new_node(NodeKind::Regular))
                .map_err(|_| "no name beside a checkpoint")?;
        }
        dir.unlink(b"gone").map_err(|_| "unlink failed")?;
        kept.write_at(WriteAt::Offset(0), &data)
            .map_err(|_| "a write failed")?;
        kept.setxattr(b"user.note", b"beside", 0)
            .map_err(|_| "an attribute was not set")?;
        check(reads(&kept, &data), "a file reads wrong")?;
        over.store(true, Ordering::Release);
        Ok(())
    })?;
    let is_over = waits_for(|| is_over.load(Ordering::Acquire));
    let is_held = !disk.held.lock().is_empty();
    let cut = disk.durable.lock().clone();
    disk.holds_flushes.store(false, Ordering::Relaxed);
    disk.release();
    join.wait(2)?;
    check(is_held, "the checkpoint did not wait")?;
    check(is_over, "a change waited for a checkpoint")?;

    let mut volume = open(cut)?;
    for name in [&b"kept"[..], b"gone", b"before"] {
        check(
            contents(&mut volume, &[name])? == old,
            "a power cut during a checkpoint loses data",
        )?;
    }
    check(
        named(&mut volume, b"new-0").is_err(),
        "a name is durable before its record",
    )?;
    fs.sync().map_err(|_| "sync after the checkpoint failed")?;
    let mut volume = open(disk.durable.lock().clone())?;
    check(
        contents(&mut volume, &[b"kept"])? == new && contents(&mut volume, &[b"before"])? == old,
        "a file differs after a checkpoint",
    )?;
    check(
        named(&mut volume, b"new-99").is_ok() && named(&mut volume, b"gone").is_err(),
        "names differ after a checkpoint",
    )
}

/// Who needs the blocks that a checkpoint sets free gets them once another
/// thread has made it durable.
fn room_from_a_checkpoint() -> TestResult {
    // More than half of the volume.
    const PAGES: usize = 2400;
    let (fs, disk) = mount(empty()?)?;
    let root = fs.root();
    drop(file(&root, b"old", &vec![0x3e; PAGES * PAGE_SIZE])?);
    fs.sync().map_err(|_| "sync failed")?;
    fs.take_checkpoint().map_err(|_| "no first checkpoint")?;
    root.unlink(b"old").map_err(|_| "unlink failed")?;
    fs.sync().map_err(|_| "sync of the removal failed")?;
    let join = Join::new();
    begin_checkpoint(&fs, &disk, &join)?;

    let is_over = Arc::new(AtomicBool::new(false));
    let (dir, over) = (root.clone(), is_over.clone());
    join.spawn(move || {
        let made = file(&dir, b"new", &vec![0x3f; PAGES * PAGE_SIZE]);
        over.store(true, Ordering::Release);
        made?.fsync(false).map_err(|_| "fsync failed")
    })?;
    // The disk still has the file that this one takes the place of.
    sched::sleep(Duration::from_millis(100));
    let is_early =
        disk.count(0x3f) > (DATA_BLOCKS as usize - PAGES) * PAGE_SIZE / SECTOR_SIZE as usize;
    disk.holds_flushes.store(false, Ordering::Relaxed);
    disk.release();
    join.wait(2)?;
    check(!is_early, "a file has blocks of another too early")?;
    check(is_over.load(Ordering::Acquire), "a write did not end")?;
    let mut volume = open(disk.durable.lock().clone())?;
    let data = contents(&mut volume, &[b"new"])?;
    check(
        data.len() == PAGES * PAGE_SIZE && data.iter().all(|&byte| byte == 0x3f),
        "a file differs that waited for room",
    )
}

/// Who writes a checkpoint finds no memory for the contents of files, while a
/// change has the volume and waits for that checkpoint. What such an
/// allocation gives back needs no lock of that change.
fn checkpoint_without_memory() -> TestResult {
    let (fs, disk) = mount(empty()?)?;
    let root = fs.root();
    let mut data = vec![1; 40 * PAGE_SIZE];
    let db = file(&root, b"db", &data)?;
    fs.sync().map_err(|_| "sync failed")?;
    fs.take_checkpoint().map_err(|_| "no first checkpoint")?;
    // Without a sync, as the page waits for the first flush of the checkpoint
    // only while no flush has made its record durable.
    data[..PAGE_SIZE].fill(2);
    db.write_at(WriteAt::Offset(0), &data[..PAGE_SIZE])
        .map_err(|_| "a page was not written")?;
    fs.write_back().map_err(|_| "a writeback failed")?;
    let join = Join::new();
    begin_checkpoint(&fs, &disk, &join)?;

    let is_over = Arc::new(AtomicBool::new(false));
    let (same, over) = (fs.clone(), is_over.clone());
    join.spawn(move || {
        let result = same.take_checkpoint_in_a_change();
        over.store(true, Ordering::Release);
        result.map_err(|_| "a checkpoint in a change failed")
    })?;
    let is_named = Arc::new(AtomicBool::new(false));
    let (dir, made) = (root.clone(), is_named.clone());
    sched::sleep(Duration::from_millis(100));
    join.spawn(move || {
        let result = dir.create(b"name", new_node(NodeKind::Regular));
        made.store(true, Ordering::Release);
        result.map(drop).map_err(|_| "no name was made")
    })?;
    sched::sleep(Duration::from_millis(100));
    let is_waiting = !is_over.load(Ordering::Acquire) && !is_named.load(Ordering::Acquire);
    disk.exhausts_memory.store(true, Ordering::Release);
    disk.holds_flushes.store(false, Ordering::Relaxed);
    let ends = waits_for(|| {
        disk.release();
        is_over.load(Ordering::Acquire) && is_named.load(Ordering::Acquire)
    });
    check(is_waiting, "nobody had the volume and waited")?;
    check(ends, "a change waits for a checkpoint without memory")?;
    check(
        disk.has_exhausted.load(Ordering::Acquire),
        "the checkpoint found memory",
    )?;
    join.wait(3)?;
    fs.sync().map_err(|_| "sync failed at last")?;
    let mut volume = open(disk.durable.lock().clone())?;
    check(
        contents(&mut volume, &[b"db"])? == data && named(&mut volume, b"name").is_ok(),
        "the disk differs after a checkpoint without memory",
    )
}

/// What a large write put in new blocks takes a checkpoint before a small one
/// goes to its place. Nobody else waits for that.
fn overwrite_of_new_blocks() -> TestResult {
    let (fs, disk) = mount(empty()?)?;
    let root = fs.root();
    let mut data = pattern(1, 40 * PAGE_SIZE);
    let db = file(&root, b"db", &data)?;
    fs.sync().map_err(|_| "sync failed")?;
    let page = pattern(2, PAGE_SIZE);
    data[3 * PAGE_SIZE..][..PAGE_SIZE].copy_from_slice(&page);
    db.write_at(WriteAt::Offset(3 * PAGE), &page)
        .map_err(|_| "a write failed")?;

    disk.holds_flushes.store(true, Ordering::Relaxed);
    let is_over = Arc::new(AtomicBool::new(false));
    let is_named = Arc::new(AtomicBool::new(false));
    let join = Join::new();
    let (same, over) = (fs.clone(), is_over.clone());
    join.spawn(move || {
        same.write_back().map_err(|_| "a writeback failed")?;
        over.store(true, Ordering::Release);
        Ok(())
    })?;
    // One flush comes before the checkpoint, and does not have the volume.
    let is_flushing = (0..2).all(|_| {
        disk.release();
        waits_for(|| !disk.held.lock().is_empty())
    });
    let (dir, named) = (root.clone(), is_named.clone());
    join.spawn(move || {
        dir.create(b"name", new_node(NodeKind::Regular))
            .map_err(|_| "no name beside a checkpoint")?;
        named.store(true, Ordering::Release);
        Ok(())
    })?;
    let is_named = waits_for(|| is_named.load(Ordering::Acquire));
    let is_early = is_over.load(Ordering::Acquire);
    disk.holds_flushes.store(false, Ordering::Relaxed);
    let is_over = waits_for(|| {
        disk.release();
        is_over.load(Ordering::Acquire)
    });
    join.wait(2)?;
    check(is_flushing, "no checkpoint was taken")?;
    check(is_named, "a name waited for the overwrite of a file")?;
    check(!is_early && is_over, "an overwrite did not wait")?;
    fs.sync().map_err(|_| "sync failed at last")?;
    let mut volume = open(disk.durable.lock().clone())?;
    check(
        contents(&mut volume, &[b"db"])? == data,
        "a file differs that was written over",
    )
}

/// Files with less than a block go into the tree, where the last of them
/// find room as well.
fn full_of_small_files() -> TestResult {
    let (fs, disk) = mount(empty()?)?;
    let root = fs.root();
    let mut names = Vec::new();
    loop {
        let name = format!("small-{}", names.len());
        let Ok(small) = root.create(name.as_bytes(), new_node(NodeKind::Regular)) else {
            break;
        };
        match small.write_at(WriteAt::End, &pattern(names.len() as u32, 4000)) {
            Ok((4000, _)) => names.push(name),
            Err(Errno::ENOSPC) => break,
            _ => return Err("a write to a full volume gave another error"),
        }
    }
    check(
        names.len() > DATA_BLOCKS as usize / 3,
        "a volume was full too early",
    )?;
    fs.sync().map_err(|_| "a promised place was not there")?;
    let mut volume = open(disk.durable.lock().clone())?;
    for (index, name) in names.iter().enumerate() {
        check(
            contents(&mut volume, &[name.as_bytes()])? == pattern(index as u32, 4000),
            "a small file differs after the volume was full",
        )?;
    }
    for name in &names {
        root.unlink(name.as_bytes())
            .map_err(|_| "a volume full of small files lets nothing go")?;
    }
    Ok(())
}

/// Attributes, holes and names take nothing of the room that dirty pages
/// were promised.
fn promises_hold() -> TestResult {
    let (fs, disk) = mount(empty()?)?;
    let root = fs.root();
    let holed = file(&root, b"holed", &pattern(1, 200 * PAGE_SIZE))?;
    fs.sync().map_err(|_| "sync failed")?;
    let filler = file(&root, b"filler", b"")?;
    let mut data = Vec::new();
    let piece = pattern(2, 16 * PAGE_SIZE);
    while filler.write_at(WriteAt::End, &piece).is_ok() {
        data.extend_from_slice(&piece);
    }
    let mut refused = [false; 3];
    for i in 0..2000 {
        let name = format!("user.{i}");
        let hole = (2 * (i % 100)) as u64 * PAGE_SIZE as u64;
        let changes = [
            root.setxattr(name.as_bytes(), &[1; 3000], 0),
            holed.fallocate(
                FallocFlags::FALLOC_FL_PUNCH_HOLE | FallocFlags::FALLOC_FL_KEEP_SIZE,
                hole,
                PAGE_SIZE as u64,
            ),
            root.create(name.as_bytes(), new_node(NodeKind::Regular))
                .map(drop),
        ];
        for (change, refused) in changes.into_iter().zip(&mut refused) {
            match change {
                Ok(()) => {}
                Err(Errno::ENOSPC) => *refused = true,
                Err(_) => return Err("a full volume gave another error"),
            }
        }
        if filler.write_at(WriteAt::End, &piece[..PAGE_SIZE]).is_ok() {
            data.extend_from_slice(&piece[..PAGE_SIZE]);
        }
    }
    check(refused[0], "a full volume takes any number of attributes")?;
    fs.sync().map_err(|_| "a promised block was not there")?;
    let mut volume = open(disk.durable.lock().clone())?;
    check(
        contents(&mut volume, &[b"filler"])? == data,
        "a file differs after the volume was full",
    )
}

/// A small file that is written while its writeback runs has a block promised
/// for what it holds then, as the writeback stores it as an item. A promise
/// that is missing shows with several CPUs only: with one, no write came
/// between the two steps that it has to come between, and the test shows no
/// more than that nothing hangs.
fn promised_beside_a_writeback() -> TestResult {
    /// The flusher writes the file back on its own now and then, between the
    /// last write and the look at what is promised.
    const BY_THE_FLUSHER: usize = 5;
    let (fs, _disk) = mount(empty()?)?;
    let small = file(&fs.root(), b"small", b"")?;
    let free = || {
        fs.stats()
            .map(|stats| stats.free_blocks)
            .ok_or("no statfs counts")
    };
    let mut without = 0;
    for _ in 0..rounds_of_race(2000) {
        small
            .write_at(WriteAt::End, b"first")
            .map_err(|_| "writing failed")?;
        let is_written = Arc::new(AtomicBool::new(false));
        let join = Join::new();
        let (other, written) = (small.clone(), is_written.clone());
        join.spawn(move || {
            let result = other.fsync(false).map_err(|_| "fsync failed");
            written.store(true, Ordering::Release);
            result
        })?;
        for _ in 0..PAGE_SIZE / 2 {
            if is_written.load(Ordering::Acquire) {
                break;
            }
            small
                .write_at(WriteAt::End, b"+")
                .map_err(|_| "writing failed")?;
            // The only CPU would do nothing else until its next tick.
            sched::yield_now();
        }
        join.wait(1)?;
        // The page is dirty after this, with a block promised to it.
        small
            .write_at(WriteAt::End, b"last")
            .map_err(|_| "writing failed")?;
        let before = free()?;
        resize(&small, 0)?;
        without += usize::from(free()? != before + 1);
    }
    check(
        without <= BY_THE_FLUSHER,
        "a dirty page has neither a block nor the promise of one",
    )
}

/// After a write that the disk refused, `fsync` fails, nothing more is
/// written, and the disk has what was durable before.
fn failed_write() -> TestResult {
    let (fs, disk) = mount(empty()?)?;
    let root = fs.root();
    let data = pattern(1, 2 * PAGE_SIZE);
    file(&root, b"good", &data)?
        .fsync(false)
        .map_err(|_| "fsync failed")?;
    let lost = file(&root, b"lost", &data)?;
    disk.fails_writes.store(true, Ordering::Relaxed);
    check(
        lost.fsync(false) == Err(Errno::EIO),
        "a failed write was not reported",
    )?;
    check(
        fs.sync() == Err(Errno::EIO),
        "syncfs does not tell of a failed write",
    )?;
    disk.fails_writes.store(false, Ordering::Relaxed);
    let before = disk.written.lock().all().count();
    check(
        lost.write_at(WriteAt::Offset(0), &data).is_err() || lost.fsync(false).is_err(),
        "a volume with a lost write takes more",
    )?;
    check(
        root.create(b"more", new_node(NodeKind::Regular)).is_err(),
        "a volume with a lost write takes names",
    )?;
    check(fs.sync().is_err(), "sync hid a lost write")?;
    check(
        disk.written.lock().all().count() == before,
        "something was written after a lost write",
    )?;
    let good = root.lookup(b"good").map_err(|_| "a file is gone")?;
    check(reads(&good, &data), "a file no longer reads")?;
    let mut volume = open(disk.written.lock().clone())?;
    check(
        contents(&mut volume, &[b"good"])? == data,
        "a lost write damaged another file",
    )
}

/// A volume that is shut down fails reads and changes, and its disk has what
/// was asked for last and gets nothing more, not even from the unmount.
fn shut_down() -> TestResult {
    let data = pattern(1, 3 * PAGE_SIZE);
    for last in [
        LastWrites::Everything,
        LastWrites::Changes,
        LastWrites::Nothing,
    ] {
        let (fs, disk) = mount(empty()?)?;
        let root = fs.root();
        let kept = file(&root, b"kept", &data)?;
        fs.sync().map_err(|_| "sync failed")?;
        kept.write_at(WriteAt::Offset(0), &pattern(2, PAGE_SIZE))
            .map_err(|_| "writing failed")?;
        file(&root, b"new", &data)?;
        check(fs.can_shut_down(), "the volume cannot be shut down")?;
        fs.shut_down(last).map_err(|_| "shutting down failed")?;
        let before = disk.written.lock().0.clone();
        check(
            kept.read_at(0, &mut [0; 8]) == Err(Errno::EIO)
                && kept.write_at(WriteAt::End, b"more") == Err(Errno::EIO)
                && kept.fsync(false) == Err(Errno::EIO)
                && fs.sync() == Err(Errno::EIO)
                && root.unlink(b"kept") == Err(Errno::EIO)
                && root.create(b"more", new_node(NodeKind::Regular)).err() == Some(Errno::EIO),
            "a volume that is shut down does not say so",
        )?;
        check(
            fs.remount(true) == Err(Errno::EROFS),
            "a volume that is shut down became read-only",
        )?;
        check(fs.shut_down(last) == Ok(()), "shutting down twice failed")?;
        fs.unmounted();
        let after = disk.written.lock().0.clone();
        check(before == after, "a volume that is shut down wrote")?;

        let mut volume = open(disk.durable.lock().clone())?;
        let has_new = named(&mut volume, b"new").is_ok();
        check(
            has_new == (last != LastWrites::Nothing),
            "the disk has other changes than the last",
        )?;
        let mut wanted = data.clone();
        if last == LastWrites::Everything {
            wanted[..PAGE_SIZE].copy_from_slice(&pattern(2, PAGE_SIZE));
            check(
                contents(&mut volume, &[b"new"])? == data,
                "a file was not written before the end",
            )?;
        }
        check(
            contents(&mut volume, &[b"kept"])? == wanted,
            "a file has other data than at the last write",
        )?;
    }
    Ok(())
}

/// Files that grew by data the disk refuses keep their new length, and what
/// was lost reads as written, as zeros or not at all. Each one who had them
/// open hears of it from `fsync`. The disk has the files as they were.
fn lost_growth() -> TestResult {
    let (fs, disk) = mount(empty()?)?;
    let root = fs.root();
    let (large, small) = (pattern(1, 70 * PAGE_SIZE), pattern(2, 5 * PAGE_SIZE));
    // The disk fails the write of the first. By the second the volume takes
    // none any more.
    let files = [(b"large", &large, 3 * PAGE_SIZE), (b"small", &small, 100)];
    let mut grown = Vec::new();
    for (name, data, old) in files {
        let grows = file(&root, name, &data[..old])?;
        grown.push((grows.clone(), [grows.told(), grows.told()], data, old));
    }
    fs.sync().map_err(|_| "sync failed")?;
    for (file, _, data, old) in &grown {
        file.write_at(WriteAt::End, &data[*old..])
            .map_err(|_| "a write that grows a file failed")?;
    }
    disk.fails_writes.store(true, Ordering::Relaxed);
    for (file, told, ..) in &grown {
        for told in told {
            check(
                file.fsync_told(false, told) == Err(Errno::EIO),
                "one who had the file open did not hear of the loss",
            )?;
        }
    }
    disk.fails_writes.store(false, Ordering::Relaxed);
    crate::fs::caches::reclaim(usize::MAX);
    let mut back = vec![0; PAGE_SIZE];
    for (file, _, data, old) in &grown {
        check(
            file.metadata().size == data.len() as u64,
            "a file lost its length with its data",
        )?;
        for (index, page) in data.chunks(PAGE_SIZE).enumerate() {
            let at = index * PAGE_SIZE;
            let kept = old.saturating_sub(at).min(PAGE_SIZE);
            let read = file.read_at(at as u64, &mut back);
            check(
                read == Err(Errno::EIO) && kept == 0
                    || read == Ok(PAGE_SIZE)
                        && back[..kept] == page[..kept]
                        && (back[kept..] == page[kept..] || back[kept..].iter().all(|&b| b == 0)),
                "a file reads as nobody wrote it",
            )?;
        }
    }
    let mut volume = open(disk.durable.lock().clone())?;
    for (name, data, old) in files {
        check(
            contents(&mut volume, &[name])? == data[..old],
            "a write that failed changed what was durable",
        )?;
    }
    Ok(())
}

/// What was written and is not on the disk yet can still be read after a
/// truncation or a hole that the volume could not make.
fn refused_cuts() -> TestResult {
    type Cut = fn(&Arc<dyn Inode>) -> Result<(), Errno>;
    let cuts: [Cut; 2] = [
        |file| {
            file.setattr(&SetAttr {
                size: Some(3 * PAGE_SIZE as u64 + 100),
                ..SetAttr::default()
            })
        },
        |file| {
            let mode = FallocFlags::FALLOC_FL_PUNCH_HOLE | FallocFlags::FALLOC_FL_KEEP_SIZE;
            file.fallocate(mode, 3 * PAGE_SIZE as u64 + 100, 40 * PAGE_SIZE as u64)
        },
    ];
    for cut in cuts {
        let (fs, disk) = mount(empty()?)?;
        // Only the log has these blocks, so a change of one takes a
        // checkpoint first.
        let mut data = pattern(1, 70 * PAGE_SIZE);
        let file = file(&fs.root(), b"file", &data)?;
        file.fsync(false).map_err(|_| "fsync failed")?;
        let new = pattern(7, 5 * PAGE_SIZE);
        data[20 * PAGE_SIZE..][..new.len()].copy_from_slice(&new);
        file.write_at(WriteAt::Offset(20 * PAGE_SIZE as u64), &new)
            .map_err(|_| "a write failed")?;
        disk.fails_writes.store(true, Ordering::Relaxed);
        check(
            cut(&file) == Err(Errno::EIO),
            "a failed cut was not reported",
        )?;
        check(
            reads(&file, &data),
            "a cut that failed took what was written",
        )?;
    }
    Ok(())
}

/// Waits for five seconds at most until something `is_so`, and returns
/// whether it is.
fn waits_for(is_so: impl Fn() -> bool) -> bool {
    (0..5000).any(|_| {
        sched::sleep(Duration::from_millis(1));
        is_so()
    })
}

/// A mount of a device whose filesystem is being unmounted for the last time
/// waits for that, and has a filesystem of its own that keeps what is written.
fn mounted_during_an_unmount() -> TestResult {
    let (device, disk) = device_of(empty()?, true);
    let mount = |device| {
        cairnfs::mount(device, b"ram".to_vec(), false).map_err(|_| "the volume did not mount")
    };
    let old = mount(device.clone())?;
    let data = pattern(3, 3 * PAGE_SIZE);
    file(&old.root(), b"old", &data)?;
    disk.holds_writes.store(true, Ordering::Relaxed);
    let join = Join::new();
    join.spawn(move || {
        old.unmounted();
        Ok(())
    })?;
    let is_waiting = waits_for(|| !disk.held.lock().is_empty());
    let new = Arc::new(IrqSpinLock::new(None));
    let made = new.clone();
    join.spawn(move || {
        let mounted = mount(device);
        let failed = mounted.is_err();
        *made.lock() = Some(mounted);
        check(!failed, "a mount failed during an unmount")
    })?;
    // Long enough for it to fail or to join what is going away.
    sched::sleep(Duration::from_millis(20));
    let came_early = new.lock().is_some();
    disk.holds_writes.store(false, Ordering::Relaxed);
    disk.release();
    join.wait(2)?;
    check(is_waiting, "no write of the unmount waited")?;
    check(!came_early, "a mount did not wait for the unmount")?;
    let new = new.lock().take().ok_or("no mount came back")??;
    let root = new.root();
    let kept = root.lookup(b"old").map_err(|_| "a name is missing")?;
    check(reads(&kept, &data), "a file differs")?;
    file(&root, b"new", &data)?;
    new.unmounted();
    let mut volume = open(disk.durable.lock().clone())?;
    check(
        contents(&mut volume, &[b"new"])? == data,
        "a file is gone that was written after the mount",
    )
}

/// A change on its way while the volume becomes read-only fails if it comes
/// after the last checkpoint, which would not have it. The volume takes
/// changes again only if its disk does.
fn changed_after_a_remount() -> TestResult {
    let (device, disk) = device_of(empty()?, true);
    let fs = cairnfs::mount(device.clone(), b"ram".to_vec(), false)
        .map_err(|_| "the volume did not mount")?;
    let data = pattern(4, 16 * PAGE_SIZE);
    let cut = file(&fs.root(), b"cut", &data)?;
    fs.sync().map_err(|_| "sync failed")?;
    crate::fs::caches::reclaim(usize::MAX);
    // To cut a page the file reads it, and does not have the volume then.
    disk.holds_reads.store(true, Ordering::Relaxed);
    let join = Join::new();
    let result = Arc::new(IrqSpinLock::new(None));
    let made = result.clone();
    join.spawn(move || {
        let attr = SetAttr {
            size: Some(PAGE_SIZE as u64 + 100),
            ..SetAttr::default()
        };
        *made.lock() = Some(cut.setattr(&attr));
        Ok(())
    })?;
    let is_waiting = waits_for(|| !disk.held.lock().is_empty());
    disk.holds_reads.store(false, Ordering::Relaxed);
    let turned = fs.remount(true);
    let came_early = result.lock().is_some();
    disk.release();
    join.wait(1)?;
    check(is_waiting && !came_early, "the truncation did not wait")?;
    check(turned.is_ok(), "the volume did not become read-only")?;
    check(
        *result.lock() == Some(Err(Errno::EROFS)),
        "a file was cut after the volume became read-only",
    )?;
    device.protect(true);
    let refused = fs.remount(false) == Err(Errno::EACCES);
    device.protect(false);
    check(refused, "a volume took changes on a read-only disk")?;
    fs.remount(false)
        .and_then(|()| fs.remount(true))
        .map_err(|_| "the volume did not take changes again")?;
    fs.unmounted();
    let mut volume = open(disk.durable.lock().clone())?;
    check(
        contents(&mut volume, &[b"cut"])? == data,
        "a file differs on the disk",
    )
}

/// Who asks for everything to be durable while the volume becomes read-only
/// waits for its last checkpoint.
fn synced_during_a_remount() -> TestResult {
    let (fs, disk) = mount(empty()?)?;
    file(&fs.root(), b"name", b"data")?;
    disk.holds_writes.store(true, Ordering::Relaxed);
    let join = Join::new();
    let turned = fs.clone();
    join.spawn(move || {
        turned
            .remount(true)
            .map_err(|_| "the volume did not become read-only")
    })?;
    let is_waiting = waits_for(|| !disk.held.lock().is_empty());
    let is_synced = Arc::new(AtomicBool::new(false));
    let (synced, done) = (fs.clone(), is_synced.clone());
    join.spawn(move || {
        let result = synced.sync().map_err(|_| "sync failed");
        done.store(true, Ordering::Release);
        result
    })?;
    // Long enough for one that does not wait.
    sched::sleep(Duration::from_millis(20));
    let came_early = is_synced.load(Ordering::Acquire);
    disk.holds_writes.store(false, Ordering::Relaxed);
    disk.release();
    join.wait(2)?;
    check(is_waiting, "no write of the checkpoint waited")?;
    check(!came_early, "a sync did not wait for the checkpoint")
}

/// Data that went bad on the disk is an error, not what the file has, and
/// the pages beside it read.
fn bad_data() -> TestResult {
    let (fs, disk) = mount(empty()?)?;
    let root = fs.root();
    // Less than this stays in the log until a checkpoint and is read from
    // memory until then.
    let data = pattern(2, 16 * PAGE_SIZE);
    let hurt = file(&root, b"hurt", &data)?;
    fs.sync().map_err(|_| "sync failed")?;
    crate::fs::caches::reclaim(usize::MAX);
    let page = &data[2 * PAGE_SIZE..3 * PAGE_SIZE];
    let mut found = 0;
    for sector in disk.written.lock().all_mut(0..u64::MAX) {
        if **sector == page[..SECTOR_SIZE as usize] {
            Arc::make_mut(sector)[77] ^= 1;
            found += 1;
        }
    }
    check(found == 1, "the page is not on the disk once")?;
    let mut back = vec![0; PAGE_SIZE];
    for (index, wanted) in data.chunks(PAGE_SIZE).enumerate() {
        let read = hurt.read_at((index * PAGE_SIZE) as u64, &mut back);
        match index {
            2 => check(read == Err(Errno::EIO), "bad data read as good")?,
            _ => check(
                read == Ok(PAGE_SIZE) && back == wanted,
                "good data beside bad does not read",
            )?,
        }
    }
    // Overwriting it whole mends it.
    hurt.write_at(WriteAt::Offset(2 * PAGE_SIZE as u64), page)
        .map_err(|_| "a bad page takes no new contents")?;
    fs.sync().map_err(|_| "sync failed")?;
    check(reads(&hurt, &data), "an overwritten bad page does not read")
}

/// A power cut can leave the superblock unreadable that was being written.
/// The volume mounts with the other one and mends it.
fn bad_superblock() -> TestResult {
    let (fs, disk) = mount(empty()?)?;
    let data = pattern(5, 3 * PAGE_SIZE);
    file(&fs.root(), b"kept", &data)?;
    fs.unmounted();
    let mut sectors = core::mem::take(&mut *disk.durable.lock());
    for slot in 0..2 {
        let (device, disk) = device_of(sectors, true);
        *disk.unreadable.lock() = Some(slot * BLOCK as u64 / SECTOR_SIZE);
        let fs = cairnfs::mount(device, b"ram".to_vec(), false)
            .map_err(|_| "a bad superblock kept the volume from mounting")?;
        let kept = fs.root().lookup(b"kept").map_err(|_| "a name is missing")?;
        check(reads(&kept, &data), "a file differs")?;
        fs.unmounted();
        check(
            disk.unreadable.lock().is_none(),
            "an unmount left a superblock bad",
        )?;
        sectors = core::mem::take(&mut *disk.durable.lock());
        check(
            open(sectors.clone())?.is_saved(),
            "the superblocks differ after an unmount",
        )?;
    }
    Ok(())
}

/// A record of the log, behind the last checkpoint, that gives the first
/// block of the file `id` a place where no file can have any.
fn misplace(sectors: &mut Sectors, id: u64) {
    let superblock = |slot: u64| {
        let mut block = vec![0; BLOCK];
        sectors.get(slot * (BLOCK / SECTOR_SIZE as usize) as u64, &mut block);
        block
    };
    let generation = |block: &[u8]| u64::from_le_bytes(block[8..16].try_into().unwrap());
    let [first, second] = [0, 1].map(superblock);
    let last = match generation(&first) > generation(&second) {
        true => first,
        false => second,
    };
    let head = u32::from_le_bytes(last[24..28].try_into().unwrap());

    let mut record = Vec::new();
    record.extend((generation(&last) + 1).to_le_bytes());
    record.extend(0u32.to_le_bytes());
    // An extent of one block.
    record.extend(id.to_le_bytes());
    record.push(4);
    record.extend(0u64.to_le_bytes());
    record.extend(16u32.to_le_bytes());
    record.extend(LOG_BLOCKS.to_le_bytes());
    record.extend(1u64.to_le_bytes());
    record.extend([0; 4]);
    let len = record.len() as u32 + 8;
    record.splice(..0, len.to_le_bytes());
    record.extend((!checksum::crc32c(!0, &record)).to_le_bytes());
    record.resize(SECTOR_SIZE as usize, 0);
    sectors.put(16 + u64::from(head), &record);
}

/// A change that fails halfway on a damaged volume leaves it as it is on the
/// disk. Nobody may write on, only to lose it.
fn damage_stops_writers() -> TestResult {
    let mut volume = open(empty()?)?;
    let hurt = volume
        .file(cairn::ROOT, b"hurt", &pattern(1, BLOCK))
        .and_then(|id| volume.checkpoint().map(|()| id))
        .map_err(|_| "a file was not made")?;
    let mut sectors = volume.into_device();
    misplace(&mut sectors, hurt);
    let (fs, disk) = mount(sectors)?;
    let root = fs.root();
    let other = file(&root, b"other", &pattern(2, PAGE_SIZE))?;
    check(
        root.unlink(b"hurt").is_err(),
        "a file went whose blocks are no file's",
    )?;
    check(
        other.write_at(WriteAt::Offset(0), b"more") == Err(Errno::EROFS)
            && root.create(b"new", new_node(NodeKind::Regular)).err() == Some(Errno::EROFS),
        "a volume that takes no changes took one",
    )?;
    let mut volume = open(disk.durable.lock().clone())?;
    check(
        named(&mut volume, b"hurt") == Ok(hurt),
        "a change that failed is on the disk",
    )
}

/// `statx` says how direct I/O has to be aligned.
fn direct_alignment() -> TestResult {
    let (fs, _disk) = mount(empty()?)?;
    let root = fs.root();
    let file = file(&root, b"file", &pattern(1, PAGE_SIZE))?;
    let told = |inode: &Arc<dyn Inode>| {
        let mut stat = <Statx as Pod>::zeroed();
        inode.statx_fields(STATX_DIOALIGN, &mut stat);
        (
            stat.stx_mask & STATX_DIOALIGN != 0,
            stat.stx_dio_mem_align,
            stat.stx_dio_offset_align,
        )
    };
    let sector = SECTOR_SIZE as u32;
    check(
        told(&file) == (true, sector, sector) && told(&root) == (false, 0, 0),
        "statx tells no alignment of a file, or one of a directory",
    )
}

/// The pages of the file that a unit of the next test is in, up to 16 long
/// and in the second 64 KiB.
const UNIT_FILE: usize = 40;
const UNIT_AT: usize = 16;

/// What the pages of a unit are before a direct write of it.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Before {
    /// Blocks that the last checkpoint knows.
    Settled,
    /// Blocks written since.
    New,
    /// Each in an extent of its own.
    Pieces,
    Hole,
    /// Every other page has no block.
    HalfAHole,
    /// Half of them were written to the page cache and wait there.
    Dirty,
    /// All of them do, and have no blocks.
    DirtyHole,
    /// The file ends where the unit starts.
    End,
    /// The file is an item in the tree and ends long before.
    Item,
}

/// Makes `file`, of [`UNIT_FILE`] pages, so that its unit is as `before`
/// says. Returns what a power cut may leave of it, then what it has.
fn prepare(
    fs: &Arc<cairnfs::CairnFs>,
    file: &Arc<dyn Inode>,
    other: &Arc<dyn Inode>,
    before: Before,
    pages: usize,
) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
    let mut data = pattern(1, UNIT_FILE * PAGE_SIZE);
    let write = |file: &Arc<dyn Inode>, page: usize, data: &[u8]| {
        file.write_at(WriteAt::Offset((page * PAGE_SIZE) as u64), data)
            .map_err(|_| "a write failed")
    };
    let unit = UNIT_AT * PAGE_SIZE..(UNIT_AT + pages) * PAGE_SIZE;
    match before {
        Before::End => data.truncate(unit.start),
        Before::Item => data.truncate(100),
        _ => {}
    }
    write(file, 0, &data)?;
    fs.sync().map_err(|_| "sync failed")?;
    if before != Before::New {
        fs.take_checkpoint().map_err(|_| "no checkpoint")?;
    }
    let punch = |from: usize, count: usize| {
        let mode = FallocFlags::FALLOC_FL_PUNCH_HOLE | FallocFlags::FALLOC_FL_KEEP_SIZE;
        file.fallocate(mode, (from * PAGE_SIZE) as u64, (count * PAGE_SIZE) as u64)
            .map_err(|_| "no hole was made")
    };
    match before {
        Before::Hole | Before::DirtyHole => {
            punch(UNIT_AT, pages)?;
            data[unit.clone()].fill(0);
        }
        Before::HalfAHole => {
            for page in (UNIT_AT..UNIT_AT + pages).step_by(2) {
                punch(page, 1)?;
                data[page * PAGE_SIZE..][..PAGE_SIZE].fill(0);
            }
        }
        Before::Pieces => {
            punch(UNIT_AT, pages)?;
            for page in (UNIT_AT..UNIT_AT + pages).rev() {
                write(file, page, &data[page * PAGE_SIZE..][..PAGE_SIZE])?;
                write(other, page, &[9; PAGE_SIZE])?;
                fs.sync().map_err(|_| "sync failed")?;
            }
        }
        _ => {}
    }
    file.fsync(false).map_err(|_| "fsync failed")?;
    if before != Before::New {
        fs.take_checkpoint().map_err(|_| "no checkpoint")?;
    }
    let on_disk = data.clone();
    let dirty = match before {
        Before::Dirty => pages.div_ceil(2),
        Before::DirtyHole => pages,
        _ => 0,
    };
    for page in UNIT_AT..UNIT_AT + dirty {
        let range = page * PAGE_SIZE..(page + 1) * PAGE_SIZE;
        data[range.clone()].copy_from_slice(&pattern(2, PAGE_SIZE));
        write(file, page, &data[range])?;
    }
    Ok((on_disk, data))
}

/// Whether no byte of `range` tells `a` from `b`, which may end before it.
fn is_same(a: &[u8], b: &[u8], range: Range<usize>) -> bool {
    let part = |data: &[u8]| {
        data.get(range.start..range.end.min(data.len()))
            .map(<[u8]>::to_vec)
    };
    part(a).unwrap_or_default() == part(b).unwrap_or_default()
}

/// Writes the unit with `O_DIRECT` and cuts the power at each request until a
/// checkpoint has put the data in its place. Every time the disk has all of
/// the write or nothing.
fn cut_a_unit(before: Before, pages: usize, most: Option<u64>, is_short: bool) -> TestResult {
    let (device, disk) = device_within(empty()?, true, most);
    let fs =
        cairnfs::mount(device, b"ram".to_vec(), false).map_err(|_| "the volume did not mount")?;
    let root = fs.root();
    let (db, other) = (file(&root, b"db", b"")?, file(&root, b"other", b"")?);
    let (on_disk, old) = prepare(&fs, &db, &other, before, pages)?;
    let unit = UNIT_AT * PAGE_SIZE..(UNIT_AT + pages) * PAGE_SIZE;
    let mut new = old.clone();
    new.resize(old.len().max(unit.end), 0);
    new[unit.clone()].copy_from_slice(&pattern(3, unit.len()));

    let write = || db.write_direct(WriteAt::Offset(unit.start as u64), &new[unit.clone()]);
    // Two changes of the volume would not be in one record then.
    fs.commit_between(true);
    let (written, cuts) = disk.cut(|| {
        let written = match is_short {
            true => short_of_memory(write)?,
            false => write(),
        };
        db.fsync(false).map_err(|_| "fsync failed")?;
        let durable = disk.durable.lock().clone();
        fs.take_checkpoint().map_err(|_| "no checkpoint")?;
        Ok::<_, &'static str>((written, durable))
    });
    let (written, synced) = written?;
    let is_written = match written {
        Ok((len, _)) if len == unit.len() => true,
        Err(Errno::ENOMEM) if is_short => false,
        _ => return Err("a direct write of a unit failed"),
    };
    let last = if is_written { &new } else { &old };
    check(reads(&db, last), "the cache differs from what was written")?;
    for sectors in [synced, disk.durable.lock().clone()] {
        let data = contents(&mut open(sectors)?, &[b"db"])?;
        check(data == *last, "the disk differs from what was synced")?;
    }
    check(cuts.len() >= 3 || !is_written, "nothing went to the disk")?;
    // Page by page, what was in the cache may go to the disk before.
    for sectors in cuts {
        let data = contents(&mut open(sectors)?, &[b"db"])?;
        let is_new = data.len() == new.len() && data[unit.clone()] == new[unit.clone()];
        let is_old = is_same(&data, &old, unit.clone()) || is_same(&data, &on_disk, unit.clone());
        let has_grown = data.len() > old.len();
        check(
            (is_new || is_old) && has_grown <= is_new,
            "a power cut leaves a part of a unit",
        )?;
    }
    Ok(())
}

/// A direct write of each length that `statx` tells is one change of the
/// volume, whatever the file has there, also when the device takes only small
/// requests and when memory is short.
fn units_at_every_cut() -> TestResult {
    let all = [
        Before::Settled,
        Before::New,
        Before::Pieces,
        Before::Hole,
        Before::HalfAHole,
        Before::Dirty,
        Before::DirtyHole,
        Before::End,
        Before::Item,
    ];
    for before in all {
        for pages in [1, 2, 4, 8, 16] {
            let ways = [(None, false), (Some(8), false), (None, true)];
            // The others make a difference for more than a page only, and take
            // time.
            let count = if matches!(pages, 2 | 16) { 3 } else { 1 };
            for (most, is_short) in ways.into_iter().take(count) {
                cut_a_unit(before, pages, most, is_short).inspect_err(|_| {
                    crate::log!(
                        Error,
                        "a unit of {pages} pages, {before:?}, at most {most:?} sectors, \
                         short of memory: {is_short}"
                    );
                })?;
            }
        }
    }
    Ok(())
}

/// In a volume without a free block a unit that has blocks can be written
/// again, whole, and one in a hole fails and leaves nothing.
fn units_in_a_full_volume() -> TestResult {
    let (fs, disk) = mount(empty()?)?;
    let root = fs.root();
    let mut data = pattern(1, 32 * PAGE_SIZE);
    let db = file(&root, b"db", &data)?;
    resize(&db, 48 * PAGE_SIZE as u64)?;
    data.resize(48 * PAGE_SIZE, 0);
    let filler = file(&root, b"filler", b"")?;
    let mut size = 64 * PAGE_SIZE;
    while size >= PAGE_SIZE {
        match filler.write_at(WriteAt::End, &vec![5; size]) {
            Ok(_) => {}
            Err(Errno::ENOSPC) => size /= 2,
            Err(_) => return Err("filling the volume failed"),
        }
    }
    fs.sync().map_err(|_| "sync failed")?;
    let hole = db.write_direct(WriteAt::Offset(32 * PAGE), &vec![3; 16 * PAGE_SIZE]);
    check(
        hole == Err(Errno::ENOSPC),
        "a full volume took a unit in a hole",
    )?;
    let mut new = data.clone();
    new[16 * PAGE_SIZE..32 * PAGE_SIZE].fill(4);
    fs.commit_between(true);
    let (written, cuts) = disk.cut(|| {
        db.write_direct(
            WriteAt::Offset(16 * PAGE),
            &new[16 * PAGE_SIZE..32 * PAGE_SIZE],
        )?;
        db.fsync(false)?;
        fs.take_checkpoint()
    });
    written.map_err(|_| "a full volume does not take an overwrite")?;
    for sectors in cuts {
        let found = contents(&mut open(sectors)?, &[b"db"])?;
        check(
            found == data || found == new,
            "a power cut leaves a part of a unit",
        )?;
    }
    let mut volume = open(disk.durable.lock().clone())?;
    check(
        contents(&mut volume, &[b"db"])? == new && reads(&db, &new),
        "a file differs after the volume was full",
    )
}

/// How many pages the unit has that has page `index` of a file of the next
/// test, and which page of it this is.
fn tile(index: usize) -> (usize, usize) {
    let pages = 1 << (index / 16 % 5);
    (pages, index % pages)
}

/// Whether the unit with page `index` is written with `O_DIRECT`. Those beside
/// it, in the same 64 KiB, are not.
fn is_direct(index: usize) -> bool {
    let (pages, _) = tile(index);
    pages == 16 || (index / pages).is_multiple_of(2)
}

/// Direct writes of units beside writebacks and commits of others, while
/// blocks come and go, pages of the same units are dirty, and pages beside
/// them in the same 64 KiB change in the page cache. A power cut leaves each
/// unit with one of the values that it had.
fn units_beside_others() -> TestResult {
    let start = time::now();
    let has_time = |round: &u32| {
        let took = time::now().saturating_duration_since(start);
        *round <= 2 || took < Duration::from_secs(4)
    };
    (1..=20).take_while(has_time).try_for_each(units_in_a_round)
}

/// Each round has a volume of its own, as the log on the disk grows with all
/// that is written and takes memory here.
fn units_in_a_round(round: u32) -> TestResult {
    const PAGES: usize = 160;
    let (fs, disk) = mount(empty()?)?;
    let db = file(&fs.root(), b"db", b"")?;
    resize(&db, (PAGES * PAGE_SIZE) as u64)?;
    fs.sync().map_err(|_| "sync failed")?;

    let writing = Arc::new(AtomicUsize::new(2));
    let join = Join::new();
    let writer = |body: Box<dyn FnOnce() -> TestResult + Send>| {
        let writing = writing.clone();
        join.spawn(move || {
            let result = body();
            writing.fetch_sub(1, Ordering::Release);
            result
        })
    };
    let at = |page: usize| WriteAt::Offset((page * PAGE_SIZE) as u64);
    let next = |seed: &mut u32| {
        *seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (*seed >> 8) as usize % PAGES
    };
    let file = db.clone();
    writer(Box::new(move || {
        let mut values = [0; PAGES];
        let mut seed = round;
        for step in 1..=200 {
            let index = next(&mut seed);
            if !is_direct(index) {
                continue;
            }
            let (pages, within) = tile(index);
            let first = index - within;
            let value: &mut u8 = &mut values[first];
            match seed >> 28 {
                0..=2 => {
                    *value = 0;
                    let mode = FallocFlags::FALLOC_FL_PUNCH_HOLE | FallocFlags::FALLOC_FL_KEEP_SIZE;
                    let range = (first * PAGE_SIZE) as u64;
                    file.fallocate(mode, range, (pages * PAGE_SIZE) as u64)
                        .map_err(|_| "no hole was made")?;
                }
                // Dirties a page of it with what it has.
                3..=6 => {
                    file.write_at(at(index), &[*value; PAGE_SIZE])
                        .map_err(|_| "a write failed")?;
                }
                _ => {
                    *value = value.wrapping_add(1);
                    file.write_direct(at(first), &vec![*value; pages * PAGE_SIZE])
                        .map_err(|_| "a direct write failed")?;
                }
            }
            if step % 8 == 0 {
                sched::sleep(Duration::from_millis(1));
            }
        }
        Ok(())
    }))?;
    let file = db.clone();
    writer(Box::new(move || {
        let mut seed = round ^ 0x5555;
        for step in 1..=400 {
            let index = next(&mut seed);
            if !is_direct(index) {
                file.write_at(at(index), &[step as u8; PAGE_SIZE])
                    .map_err(|_| "a write beside a unit failed")?;
            }
            if step % 16 == 0 {
                sched::sleep(Duration::from_millis(1));
            }
        }
        Ok(())
    }))?;
    let (same, left) = (fs.clone(), writing.clone());
    join.spawn(move || {
        while left.load(Ordering::Acquire) != 0 {
            same.sync().map_err(|_| "a sync failed")?;
            sched::yield_now();
        }
        Ok(())
    })?;
    let cut = || {
        let data = contents(&mut open(disk.durable.lock().clone())?, &[b"db"])?;
        for (index, page) in data.chunks(PAGE_SIZE).enumerate() {
            let first = data[(index - tile(index).1) * PAGE_SIZE];
            if is_direct(index) && page.iter().any(|&byte| byte != first) {
                return Err("a write of a unit is on the disk in part");
            }
        }
        Ok(())
    };
    let mut result = Ok(());
    while writing.load(Ordering::Acquire) != 0 {
        sched::sleep(Duration::from_millis(2));
        if result.is_ok() {
            result = cut();
        }
    }
    join.wait(3)?;
    let result = result.and_then(|()| cut());
    // The disk stays in memory until the volume is not mounted any more.
    fs.unmounted();
    result
}

/// A read that is on its way when a direct write comes to the same page does
/// not leave the old page in the cache.
fn direct_beside_a_read() -> TestResult {
    let (fs, disk) = mount(empty()?)?;
    let db = file(&fs.root(), b"db", &vec![1; 4 * PAGE_SIZE])?;
    fs.sync().map_err(|_| "sync failed")?;
    fs.take_checkpoint().map_err(|_| "no checkpoint")?;
    fs.drop_caches();
    // Has the volume read the leaf that says where the data is.
    check(db.next_data(0).is_ok(), "no data was found")?;
    disk.holds_reads.store(true, Ordering::Relaxed);
    let join = Join::new();
    let reader = db.clone();
    join.spawn(move || {
        let read = reader.read_at(0, &mut [0; PAGE_SIZE]);
        check(read == Ok(PAGE_SIZE), "a read beside a write failed")
    })?;
    let is_reading = waits_for(|| !disk.held.lock().is_empty());
    let is_over = Arc::new(AtomicBool::new(false));
    let (writer, over) = (db.clone(), is_over.clone());
    join.spawn(move || {
        let written = writer.write_direct(WriteAt::Offset(0), &vec![2; 4 * PAGE_SIZE]);
        over.store(true, Ordering::Release);
        check(written.is_ok(), "a write beside a read failed")
    })?;
    sched::sleep(Duration::from_millis(50));
    disk.holds_reads.store(false, Ordering::Relaxed);
    let is_over = waits_for(|| {
        disk.release();
        is_over.load(Ordering::Acquire)
    });
    join.wait(2)?;
    check(is_reading && is_over, "no read was on its way")?;
    check(
        reads(&db, &vec![2; 4 * PAGE_SIZE]),
        "the cache has what a direct write replaced",
    )
}

/// Files are written, synced and removed when there is no memory left for
/// the contents of files.
fn cairn_short_of_memory() -> TestResult {
    let (fs, disk) = mount(empty()?)?;
    let root = fs.root();
    // More than goes to the volume at once then, and not a whole page at
    // the end.
    let data = pattern(3, 100 * PAGE_SIZE + 5);
    let waiting = file(&root, b"waiting", &data)?;
    file(&root, b"gone", &data)?;
    let done = short_of_memory(|| {
        root.unlink(b"gone")?;
        waiting.fsync(false)?;
        fs.sync()
    })?;
    done.map_err(|err| match err {
        Errno::EIO => "a shortage of memory became an I/O error",
        _ => "writing back failed for want of memory",
    })?;
    let mut volume = open(disk.durable.lock().clone())?;
    check(
        contents(&mut volume, &[b"waiting"])? == data
            && named(&mut volume, b"gone") == Err(cairn::Error::Missing),
        "the disk differs from what was synced",
    )
}

/// With no page left at all, names go to the log a page at a time, by one that
/// the volume keeps for that. The volume is good afterwards, and so is what the
/// disk got.
fn synced_without_a_page() -> TestResult {
    const NAMES: usize = 200;
    let (fs, disk) = mount(empty()?)?;
    let root = fs.root();
    let name = |i: usize| format!("{i:0>100}").into_bytes();
    let make = |i| root.create(&name(i), new_node(NodeKind::Regular)).map(drop);
    // The heap has the small objects then that a sync takes.
    (0..NAMES).try_for_each(make).map_err(|_| "no names")?;
    fs.sync().map_err(|_| "no first sync")?;
    (NAMES..2 * NAMES)
        .try_for_each(make)
        .map_err(|_| "no names")?;
    *disk.aside.lock() = Some((Vec::with_capacity(100), Vec::with_capacity(1 << 20)));
    let (synced, has_page) = without_a_page(|| fs.sync());
    let (places, bytes) = disk.aside.lock().take().ok_or("nothing was set aside")?;
    let mut rest = &bytes[..];
    for (sector, len) in places {
        let (data, after) = rest.split_at(len);
        disk.written.lock().put(sector, data);
        rest = after;
    }
    check(!has_page, "a page was left")?;
    synced.map_err(|_| "a sync failed for want of a page")?;
    make(2 * NAMES).map_err(|_| "the volume takes no more changes")?;
    fs.sync().map_err(|_| "the volume failed")?;
    let mut volume = open(disk.durable.lock().clone())?;
    let are_there = (0..=2 * NAMES).all(|i| named(&mut volume, &name(i)).is_ok());
    check(are_there, "the disk lacks a name")
}

/// While this is there no checkpoint finds memory.
struct NoCheckpoints;

impl NoCheckpoints {
    fn begin() -> Self {
        cairnfs::CHECKPOINTS_LACK_MEMORY.store(true, Ordering::Release);
        Self
    }
}

impl Drop for NoCheckpoints {
    fn drop(&mut self) {
        cairnfs::CHECKPOINTS_LACK_MEMORY.store(false, Ordering::Release);
    }
}

/// Without memory for a checkpoint, `fsync`, `sync`, a change to read-only and
/// an unmount leave everything in the log. The next mount has it from there,
/// and takes the checkpoint once there is memory.
fn logged_without_a_checkpoint() -> TestResult {
    let (fs, disk) = mount(empty()?)?;
    let root = fs.root();
    let data = pattern(5, 40 * PAGE_SIZE + 5);
    file(&root, b"gone", &data)?;
    fs.sync().map_err(|_| "no first sync")?;
    fs.take_checkpoint().map_err(|_| "no first checkpoint")?;
    let lacks_memory = NoCheckpoints::begin();
    file(&root, b"synced", &data)?;
    check(
        fs.take_checkpoint() == Err(Errno::ENOMEM),
        "a checkpoint did without memory",
    )?;
    fs.always_holds_much(true);
    let synced = root.lookup(b"synced").map_err(|_| "a file is missing")?;
    synced.fsync(false).map_err(|_| "an fsync failed")?;
    let of_fsync = contents(&mut open(disk.durable.lock().clone())?, &[b"synced"])?;
    root.unlink(b"gone").map_err(|_| "a file stays")?;
    fs.sync().map_err(|_| "a sync failed")?;
    let of_sync = named(&mut open(disk.durable.lock().clone())?, b"gone");
    file(&root, b"turned", &data)?;
    fs.remount(true)
        .map_err(|_| "the volume did not become read-only")?;
    let of_turn = contents(&mut open(disk.durable.lock().clone())?, &[b"turned"])?;
    fs.remount(false)
        .map_err(|_| "the volume takes no changes")?;
    file(&root, b"unmounted", &data)?;
    fs.unmounted();
    let left = disk.durable.lock().clone();
    let mut volume = open(left.clone())?;
    let of_unmount = contents(&mut volume, &[b"unmounted"])?;
    check(
        [of_fsync, of_turn, of_unmount]
            .iter()
            .all(|read| *read == data)
            && of_sync == Err(cairn::Error::Missing),
        "the log lacks what was made durable",
    )?;
    check(volume.logged() > 0, "somebody took a checkpoint")?;

    let (fs, disk) = mount(left)?;
    let root = fs.root();
    for name in [&b"synced"[..], b"turned", b"unmounted"] {
        let file = root.lookup(name).map_err(|_| "a file is missing")?;
        check(reads(&file, &data), "a file differs after the mount")?;
    }
    drop(lacks_memory);
    fs.take_checkpoint()
        .map_err(|_| "no checkpoint with memory")?;
    fs.unmounted();
    let volume = open(disk.durable.lock().clone())?;
    check(volume.logged() == 0, "the log has changes all the same")
}

/// With a full log and no memory for a checkpoint, changes fail and leave the
/// volume as it is, and nobody waits. An unmount waits longer than for anything
/// else for the memory that writing the files back takes then.
fn unmounted_with_a_full_log() -> TestResult {
    // Goes to the log each time.
    const SIZE: usize = 15 * PAGE_SIZE;
    let (fs, disk) = mount(empty()?)?;
    let root = fs.root();
    let db = file(&root, b"db", &[0; SIZE])?;
    fs.sync().map_err(|_| "no first sync")?;
    fs.take_checkpoint().map_err(|_| "no first checkpoint")?;
    let lacks_memory = NoCheckpoints::begin();
    let overwrite = |data: &[u8]| {
        let written = db.write_at(WriteAt::Offset(0), data);
        written.map(drop).map_err(|_| "a write failed")
    };
    let mut rounds = 0;
    let full = loop {
        overwrite(&[0; SIZE])?;
        if let Err(err) = fs.write_back() {
            break err;
        }
        rounds += 1;
        check(rounds < 3000, "the log takes everything")?;
    };
    check(full == Errno::ENOMEM, "a full log is another error")?;
    let data = pattern(6, SIZE);
    overwrite(&data)?;
    let made = root.create(b"name", new_node(NodeKind::Regular));
    check(
        made.err() == Some(Errno::ENOMEM) && db.fsync(false) == Err(Errno::ENOMEM),
        "a change went to a full log",
    )?;
    let join = Join::new();
    join.spawn(move || {
        sched::sleep(Duration::from_millis(1200));
        drop(lacks_memory);
        Ok(())
    })?;
    fs.unmounted();
    join.wait(1)?;
    let mut volume = open(disk.durable.lock().clone())?;
    check(
        contents(&mut volume, &[b"db"])? == data
            && named(&mut volume, b"name") == Err(cairn::Error::Missing),
        "the disk differs after memory came back",
    )
}

/// What `work` comes to when no page is left for anybody, and whether there was
/// one all the same. It should take no more than small objects.
fn without_a_page<T>(work: impl FnOnce() -> T) -> (T, bool) {
    let mut held = Vec::with_capacity(mm::stats().total_bytes as usize / PAGE_SIZE);
    let _most = MostMemory::take();
    // The caches of the other CPUs have some.
    sched::set_affinity(&sched::current(), CpuSet(1 << percpu::this().id));
    while let Some(page) = frame::alloc_frame(Purpose::Contents) {
        held.push(page);
    }
    while let Some(page) = frame::alloc_row(0, Purpose::Urgent) {
        held.push(page);
    }
    let done = work();
    let left = frame::alloc_row(0, Purpose::Urgent);
    let has_page = left.is_some();
    for page in held.into_iter().chain(left) {
        frame::free_frames(page, 0);
    }
    sched::set_affinity(&sched::current(), CpuSet::ALL);
    (done, has_page)
}
