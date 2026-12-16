//! The block layer: disks, their partitions, requests built straight from
//! page frames, and the page cache of each block device.
//!
//! A caller gathers requests in a [`Batch`], which merges a request into the
//! one before it when it continues it on the disk, and hands them to the
//! disk's driver in one call. The driver starts them on the hardware queue
//! of the calling CPU, whose interrupt arrives on that CPU and signals the
//! batch's [`Completion`]. No lock is shared between queues, so CPUs submit
//! and complete in parallel.
//!
//! Every block device, a whole disk or a partition, keeps its own cache of
//! pages ([`cache`]), which filesystems read their metadata through and
//! `/dev/vda` reads through.

mod buffer;
pub use buffer::{Bounce, Submitted};
pub mod cache;
mod file;
pub mod loop_device;
pub mod nvme;
pub mod pages;
pub mod virtio_blk;
pub mod virtio_scsi;
pub mod watchdog;

use alloc::{collections::BTreeMap, format, string::String, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use abi::Errno;
use vfs::{Dev, Page, PollEvents, Watcher};

use crate::{
    device::{self, Device, What},
    kprintln, log,
    mm::PAGE_SIZE,
    sched::WaitQueue,
    sync::{IrqSpinLock, Mutex},
};

pub use cache::Cache;
pub use file::BlockFile;

/// The unit sectors are counted in, whatever the disk's logical block is.
pub const SECTOR_SIZE: u64 = 512;
/// The largest logical block of a disk the kernel takes, a page: the page
/// cache reads and writes no less at a time.
pub const MAX_LOGICAL_BLOCK: u32 = PAGE_SIZE as u32;
/// The sectors of one batch of written zeros: 8 MiB.
const ZEROS_AT_ONCE: u64 = 16384;
/// The major number of virtio disks, which Linux assigns as the first
/// dynamic block major.
pub(crate) const VIRTIO_MAJOR: u32 = 254;
/// The major numbers of SCSI disks, for 16 disks each.
pub(crate) const SCSI_MAJORS: [u32; 16] = [
    8, 65, 66, 67, 68, 69, 70, 71, 128, 129, 130, 131, 132, 133, 134, 135,
];
/// The major number whose minors go one by one to the devices that have no
/// numbers of their own: NVMe namespaces, and partitions past a disk's
/// 15th.
pub(crate) const EXTENDED_MAJOR: u32 = 259;
/// Minor numbers a virtio or SCSI disk takes: the disk and 15 partitions.
const MINORS_PER_DISK: u32 = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Read,
    Write,
    /// Makes earlier completed writes durable.
    Flush,
    /// Tells the device a range holds nothing worth keeping.
    Discard,
    /// Zeroes a range without sending the zeros.
    WriteZeroes,
}

/// A piece of memory, by physical address, that a request reads into or
/// writes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    pub phys: u64,
    pub len: u32,
}

/// One request to a disk, in sectors from the start of the disk.
pub struct Request {
    pub op: Op,
    pub sector: u64,
    /// Sectors it covers: the segments' total for reads and writes.
    pub sectors: u64,
    /// The memory of a read or write; empty for the other operations.
    pub segments: Vec<Segment>,
    /// Whether a write is on stable storage when it completes. Only set
    /// for a disk with [`Features::fua`].
    pub fua: bool,
    pub done: Arc<Completion>,
}

/// What a disk's driver does.
pub trait Driver: Send + Sync {
    /// Starts `requests`, each of whole logical blocks within the disk and
    /// its limits, on the hardware queue of the calling CPU. Each request's
    /// completion is signalled once.
    fn submit(&self, requests: Vec<Request>);

    /// Tells the hardware that the machine is about to lose power. Requests
    /// sent from here on may never complete. Called once for each disk of
    /// the hardware.
    fn shut_down(&self) {}
}

/// How large one request may grow.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_segments: usize,
    pub max_segment_bytes: u32,
    pub max_sectors: u64,
    /// Whether every segment must start on a page but for the first, and
    /// end on one but for the last.
    pub whole_pages: bool,
    /// The largest discard and write-zeroes requests, in sectors.
    pub max_discard_sectors: u64,
    pub max_write_zeroes_sectors: u64,
}

/// What a disk can do beyond reading.
#[derive(Clone, Copy, Debug, Default)]
pub struct Features {
    pub read_only: bool,
    /// Whether the disk has a cache that a flush empties.
    pub flush: bool,
    /// Whether the disk can write past that cache.
    pub fua: bool,
    pub discard: bool,
    pub write_zeroes: bool,
    /// Whether it may have parts that move, as a disk that does not say is
    /// taken to.
    pub rotational: bool,
}

/// The requests a disk or partition was sent, as `/proc/diskstats`
/// counts them: reads and writes with their sectors, discards with
/// theirs, and flushes. A write of zeroes counts as a write.
#[derive(Default)]
pub struct IoStats {
    pub reads: AtomicU64,
    pub read_sectors: AtomicU64,
    pub writes: AtomicU64,
    pub write_sectors: AtomicU64,
    pub discards: AtomicU64,
    pub discard_sectors: AtomicU64,
    pub flushes: AtomicU64,
}

impl IoStats {
    pub const fn new() -> Self {
        Self {
            reads: AtomicU64::new(0),
            read_sectors: AtomicU64::new(0),
            writes: AtomicU64::new(0),
            write_sectors: AtomicU64::new(0),
            discards: AtomicU64::new(0),
            discard_sectors: AtomicU64::new(0),
            flushes: AtomicU64::new(0),
        }
    }

    fn count(&self, op: Op, sectors: u64) {
        let (requests, covered) = match op {
            Op::Read => (&self.reads, Some(&self.read_sectors)),
            Op::Write | Op::WriteZeroes => (&self.writes, Some(&self.write_sectors)),
            Op::Discard => (&self.discards, Some(&self.discard_sectors)),
            Op::Flush => (&self.flushes, None),
        };
        requests.fetch_add(1, Ordering::Relaxed);
        if let Some(covered) = covered {
            covered.fetch_add(sectors, Ordering::Relaxed);
        }
    }
}

/// What a disk is, which gives it its name and its numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Virtio,
    Scsi,
    /// A namespace of a controller, both as Linux counts them.
    Nvme {
        controller: u32,
        namespace: u32,
    },
}

/// Hardware takes physical addresses. A file needs the pages themselves.
pub enum Backend {
    Hardware(Arc<dyn Driver>),
    File(Arc<loop_device::Loop>),
}

/// Geometry of a disk whose medium can change while a node is open.
pub struct Media {
    sectors: AtomicU64,
    block: AtomicU32,
    read_only: AtomicBool,
    sequence: AtomicU64,
    /// Pages prefetched on a cache miss.
    ahead: AtomicU64,
    /// Nanoseconds the worker spent handling requests, across bindings.
    busy: Arc<AtomicU64>,
}

impl Media {
    fn empty() -> Self {
        Self {
            sectors: AtomicU64::new(0),
            block: AtomicU32::new(SECTOR_SIZE as u32),
            read_only: AtomicBool::new(false),
            sequence: AtomicU64::new(0),
            ahead: AtomicU64::new(cache::READAHEAD),
            busy: Arc::default(),
        }
    }

    fn replace(&self, sectors: u64, block: u32, read_only: bool) {
        self.block.store(block, Ordering::Release);
        self.read_only.store(read_only, Ordering::Release);
        self.sectors.store(sectors, Ordering::Release);
        self.sequence.store(
            SEQUENCE.fetch_add(1, Ordering::Relaxed) + 1,
            Ordering::Release,
        );
    }
}

impl Disk {
    /// The file driver of a virtual disk.
    pub fn loop_device(&self) -> Option<&Arc<loop_device::Loop>> {
        match &self.driver {
            Backend::Hardware(_) => None,
            Backend::File(driver) => Some(driver),
        }
    }

    fn media(&self) -> Option<&Media> {
        self.loop_device().map(|driver| &driver.media)
    }

    /// The smallest transfer the medium accepts, in bytes.
    pub fn logical(&self) -> u32 {
        self.media()
            .map_or(self.sector_size, |m| m.block.load(Ordering::Acquire))
    }

    /// The physical block in bytes, equal to the logical one on a file.
    pub fn physical(&self) -> u32 {
        self.media().map_or(self.physical_sector_size, |m| {
            m.block.load(Ordering::Acquire)
        })
    }

    /// The read-ahead window, in pages.
    pub fn read_ahead(&self) -> u64 {
        self.media()
            .map_or(cache::READAHEAD, |m| m.ahead.load(Ordering::Relaxed))
    }

    /// Milliseconds spent serving file requests.
    pub fn busy_ms(&self) -> u64 {
        self.media()
            .map_or(0, |m| m.busy.load(Ordering::Relaxed) / 1_000_000)
    }

    /// Which medium is in the drive.
    pub fn diskseq(&self) -> u64 {
        self.media()
            .map_or(self.sequence, |m| m.sequence.load(Ordering::Acquire))
    }
}

/// A disk a driver found.
pub struct Disk {
    /// Given by [`add_disk`].
    pub name: String,
    pub sectors: u64,
    /// The logical block in bytes: the smallest unit the disk reads and
    /// writes, a power of two from 512 to [`MAX_LOGICAL_BLOCK`].
    pub sector_size: u32,
    /// The smallest unit it writes without reading first, in bytes.
    pub physical_sector_size: u32,
    pub features: Features,
    pub limits: Limits,
    pub driver: Backend,
    /// Every request sent to the disk, through any of its devices.
    pub stats: IoStats,
    /// Tells the disk from every other that was there before, given by
    /// [`add_disk`].
    pub sequence: u64,
    /// Opens of the disk and its partitions, also held over a rescan.
    pub users: Mutex<file::Users>,
    /// A name that no other disk in the world has, if it says one.
    pub wwid: Option<String>,
    /// The number its controller has for it, if that has several disks by
    /// number.
    pub namespace: Option<u32>,
}

/// What the disk says of a partition besides where it is.
pub struct Partition {
    pub number: u32,
    pub label: String,
    /// GPT GUID or the disk signature and partition number of a DOS disk.
    pub uuid: String,
}

impl Partition {
    /// The GUID as text: an entry has its first three fields low byte first.
    fn gpt_uuid(guid: [u8; 16]) -> String {
        const ORDER: [usize; 16] = [3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15];
        let mut text = String::new();
        for (at, &from) in ORDER.iter().enumerate() {
            if matches!(at, 4 | 6 | 8 | 10) {
                text.push('-');
            }
            text += &format!("{:02x}", guid[from]);
        }
        text
    }
}

/// A whole disk or one of its partitions: what a device node opens and a
/// filesystem mounts.
pub struct BlockDevice {
    pub disk: Arc<Disk>,
    pub name: String,
    pub dev: Dev,
    /// Where it starts on the disk, and its length, in sectors.
    pub start: u64,
    pub sectors: u64,
    /// What the table says of it, for a partition.
    pub partition: Option<Partition>,
    /// An opener may have found this device just before its removal.
    pub removed: AtomicBool,
    pub cache: Cache,
    /// The requests sent through this device; a whole disk's are the
    /// disk's.
    pub stats: IoStats,
}

impl BlockDevice {
    /// The requests sent to this device, as `/proc/diskstats` shows them.
    pub fn stats(&self) -> &IoStats {
        if self.is_whole() {
            &self.disk.stats
        } else {
            &self.stats
        }
    }

    fn is_whole(&self) -> bool {
        self.partition.is_none()
    }

    pub fn bytes(&self) -> u64 {
        self.sectors() * SECTOR_SIZE
    }

    /// The length of this partition or of the current medium.
    pub fn sectors(&self) -> u64 {
        if self.is_whole() {
            if let Some(media) = self.disk.media() {
                return media.sectors.load(Ordering::Acquire);
            }
        }
        self.sectors
    }

    pub fn read_only(&self) -> bool {
        self.disk.media().map_or(self.disk.features.read_only, |m| {
            m.read_only.load(Ordering::Acquire)
        })
    }

    /// Writes completed writes out to stable storage, when the disk has a
    /// cache that needs it.
    pub fn flush(&self) -> Result<(), Errno> {
        if !self.disk.features.flush {
            return Ok(());
        }
        let mut batch = Batch::new(self);
        batch.push(Op::Flush, 0, 0, None)?;
        batch.submit().wait()
    }

    /// Discards, or zeroes, the sectors of `runs`, each a start and a
    /// length, in requests as large as the disk takes, and waits for all of
    /// them together. A disk that cannot zero a range on its own is sent the
    /// zeros.
    pub fn erase(&self, op: Op, runs: impl IntoIterator<Item = (u64, u64)>) -> Result<(), Errno> {
        let most = match op {
            Op::Discard => self.disk.limits.max_discard_sectors,
            Op::WriteZeroes if !self.disk.features.write_zeroes => {
                return runs
                    .into_iter()
                    .try_for_each(|(sector, sectors)| self.write_zeros(sector, sectors))
            }
            Op::WriteZeroes => self.disk.limits.max_write_zeroes_sectors,
            _ => return Err(Errno::EINVAL),
        };
        // The drivers count in 32 bits; a whole number of logical blocks.
        let block_sectors = u64::from(self.disk.logical()) / SECTOR_SIZE;
        let most = most.min(1 << 31) / block_sectors * block_sectors;
        let mut batch = Batch::new(self);
        for (sector, sectors) in runs {
            let mut at = sector;
            let end = sector.checked_add(sectors).ok_or(Errno::EINVAL)?;
            while at < end {
                let len = (end - at).min(most.max(block_sectors));
                batch.push(op, at, len, None)?;
                at += len;
            }
        }
        batch.submit().wait()
    }

    /// Writes zeros over `sectors` sectors from `sector`, from one page
    /// over and over, [`ZEROS_AT_ONCE`] sectors at a time.
    fn write_zeros(&self, sector: u64, sectors: u64) -> Result<(), Errno> {
        let zeros = Page::new()?;
        let phys = cache::page_address(&zeros, 0);
        let end = sector.checked_add(sectors).ok_or(Errno::EINVAL)?;
        let mut at = sector;
        while at < end {
            let stop = end.min(at + ZEROS_AT_ONCE);
            let mut batch = Batch::new(self);
            while at < stop {
                let len = (stop - at).min(PAGE_SIZE as u64 / SECTOR_SIZE);
                let len_bytes = (len * SECTOR_SIZE) as u32;
                batch.write(
                    at,
                    Segment {
                        phys,
                        len: len_bytes,
                    },
                )?;
                at += len;
            }
            batch.submit().wait()?;
        }
        Ok(())
    }
}

/// Signals that a set of requests finished, and whether all went well.
pub struct Completion {
    pending: AtomicUsize,
    failed: AtomicBool,
    waiters: WaitQueue,
    /// Pages that the disk may write to until the requests finished, and
    /// that nobody wants any more.
    unwanted: IrqSpinLock<Vec<Arc<Page>>>,
    /// What else hears of the end.
    watchers: IrqSpinLock<Vec<Arc<dyn Watcher>>>,
}

impl Completion {
    /// A completion that one party, the batch being built, holds open.
    fn new() -> Arc<Completion> {
        Arc::new(Completion {
            pending: AtomicUsize::new(1),
            failed: AtomicBool::new(false),
            waiters: WaitQueue::new(),
            unwanted: IrqSpinLock::new(Vec::new()),
            watchers: IrqSpinLock::new(Vec::new()),
        })
    }

    /// Records one request's end; the driver calls it, maybe from an
    /// interrupt handler.
    pub fn complete(&self, ok: bool) {
        if !ok {
            self.failed.store(true, Ordering::Relaxed);
        }
        if self.pending.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.waiters.wake_all();
            for watcher in self.watchers.lock().drain(..) {
                watcher.wake(PollEvents::default());
            }
        }
    }

    /// Keeps the memory of `page`, which a request reads into, until the disk
    /// is done with it: each request has a reference to its completion.
    pub fn keep(&self, page: Arc<Page>) {
        if !self.is_done() {
            self.unwanted.lock().push(page);
        }
    }

    /// Wakes `watcher` once every request has finished, maybe from an
    /// interrupt handler; `false`, and it is not woken, if they have.
    pub fn watch(&self, watcher: Arc<dyn Watcher>) -> bool {
        let mut watchers = self.watchers.lock();
        // `complete` looks at the watchers after it counts down.
        if self.is_done() {
            return false;
        }
        watchers.push(watcher);
        true
    }

    /// Waits until a finished completion holds no watcher any more.
    pub fn settle(&self) {
        drop(self.watchers.lock());
    }

    pub fn is_done(&self) -> bool {
        self.pending.load(Ordering::Acquire) == 0
    }

    /// Whether every request finished, and well.
    pub fn succeeded(&self) -> bool {
        self.is_done() && !self.failed.load(Ordering::Relaxed)
    }

    /// Blocks until every request finished: `EIO` if any failed.
    pub fn wait(&self) -> Result<(), Errno> {
        self.waiters.wait_until(|| self.is_done().then_some(()));
        match self.failed.load(Ordering::Relaxed) {
            true => Err(Errno::EIO),
            false => Ok(()),
        }
    }
}

/// The part of a page or a direct I/O buffer named by a segment.
/// Segments can merge while the pages stay separate.
struct Piece {
    page: Option<Arc<Page>>,
    start: usize,
    len: usize,
}

/// Requests gathered for one block device before they go to its driver.
///
/// The batch holds its completion open until it is submitted, so a reader
/// that finds a page this batch will read waits for the read even before
/// the batch goes out.
pub struct Batch<'a> {
    device: &'a BlockDevice,
    requests: Vec<Request>,
    /// Memory retained only for disks that cannot do DMA.
    pieces: Vec<Piece>,
    done: Arc<Completion>,
    fua: bool,
    submitted: bool,
}

impl<'a> Batch<'a> {
    pub fn new(device: &'a BlockDevice) -> Batch<'a> {
        Batch {
            device,
            requests: Vec::new(),
            pieces: Vec::new(),
            done: Completion::new(),
            fua: false,
            submitted: false,
        }
    }

    /// Has every write added from here on reach stable storage before it
    /// completes. The disk has [`Features::fua`].
    pub fn write_through(mut self) -> Batch<'a> {
        self.fua = true;
        self
    }

    /// Adds a range of a page, retaining it for a driver that copies
    /// directly between the page and a file.
    pub fn page(
        &mut self,
        op: Op,
        sector: u64,
        page: &Arc<Page>,
        start: usize,
        len: usize,
    ) -> Result<(), Errno> {
        let segment = Segment {
            phys: cache::page_address(page, start),
            len: len as u32,
        };
        self.push(op, sector, len as u64 / SECTOR_SIZE, Some(segment))?;
        if self.device.disk.loop_device().is_some() {
            self.pieces.push(Piece {
                page: Some(page.clone()),
                start,
                len,
            });
        }
        Ok(())
    }

    /// Adds the part of a direct I/O buffer beginning at `pos`.
    fn buffer(&mut self, op: Op, sector: u64, segment: Segment, pos: usize) -> Result<(), Errno> {
        match op {
            Op::Read => self.read(sector, segment)?,
            Op::Write => self.write(sector, segment)?,
            _ => return Err(Errno::EINVAL),
        }
        if self.device.disk.loop_device().is_some() {
            self.pieces.push(Piece {
                page: None,
                start: pos,
                len: segment.len as usize,
            });
        }
        Ok(())
    }

    /// Adds a read of `segment` into memory from `sector` of the device.
    pub fn read(&mut self, sector: u64, segment: Segment) -> Result<(), Errno> {
        let sectors = u64::from(segment.len) / SECTOR_SIZE;
        self.push(Op::Read, sector, sectors, Some(segment))
    }

    /// Adds a write of `segment` to `sector` of the device.
    pub fn write(&mut self, sector: u64, segment: Segment) -> Result<(), Errno> {
        let sectors = u64::from(segment.len) / SECTOR_SIZE;
        self.push(Op::Write, sector, sectors, Some(segment))
    }

    /// Adds a request, merged into the last one when it continues it on the
    /// disk and the limits allow. `sector` counts from the start of the
    /// device; requests outside it, or not of whole logical blocks, fail
    /// with `EIO`.
    pub fn push(
        &mut self,
        op: Op,
        sector: u64,
        sectors: u64,
        segment: Option<Segment>,
    ) -> Result<(), Errno> {
        let disk = &self.device.disk;
        let read_only = self.device.read_only();
        let allowed = match op {
            Op::Read => true,
            Op::Write => !read_only,
            Op::Flush => disk.features.flush,
            Op::Discard => disk.features.discard && !read_only,
            Op::WriteZeroes => disk.features.write_zeroes && !read_only,
        };
        if !allowed {
            return Err(if read_only {
                Errno::EROFS
            } else {
                Errno::EOPNOTSUPP
            });
        }
        let end = sector.checked_add(sectors).ok_or(Errno::EIO)?;
        let block_sectors = u64::from(disk.logical()) / SECTOR_SIZE;
        if end > self.device.sectors() || (sector | sectors) & (block_sectors - 1) != 0 {
            return Err(Errno::EIO);
        }
        let sector = self.device.start + sector;
        if let (Some(last), Some(segment)) = (self.requests.last_mut(), segment) {
            if merges(last, op, sector, sectors, segment, &disk.limits) {
                last.sectors += sectors;
                match last.segments.last_mut() {
                    Some(tail)
                        if tail.phys + u64::from(tail.len) == segment.phys
                            && tail.len + segment.len <= disk.limits.max_segment_bytes =>
                    {
                        tail.len += segment.len;
                    }
                    _ => last.segments.push(segment),
                }
                return Ok(());
            }
        }
        self.done.pending.fetch_add(1, Ordering::AcqRel);
        self.requests.push(Request {
            op,
            sector,
            sectors,
            segments: segment.into_iter().collect(),
            fua: self.fua && op == Op::Write,
            done: self.done.clone(),
        });
        Ok(())
    }

    /// The completion [`Batch::submit`] returns, for a caller that hands
    /// it to others before submitting. It is not done until the batch is
    /// submitted and its requests finish, or the batch is dropped.
    pub fn completion(&self) -> Arc<Completion> {
        self.done.clone()
    }

    pub fn is_empty(&self) -> bool {
        self.requests.is_empty()
    }

    /// Hands every request to the driver and returns the completion that
    /// signals when all are done. An empty batch is done at once.
    pub fn submit(self) -> Arc<Completion> {
        self.send(None)
    }

    /// Sends a direct transfer and retains its buffer until the disk has
    /// returned every byte. Hardware only needs its bus addresses.
    pub fn submit_buffer(self, buffer: Bounce) -> (Arc<Completion>, Submitted) {
        if self.device.disk.loop_device().is_some() {
            let shared = Arc::new(Mutex::new(buffer));
            (self.send(Some(shared.clone())), Submitted::Shared(shared))
        } else {
            (self.submit(), Submitted::Dma(buffer))
        }
    }

    fn send(mut self, buffer: Option<Arc<Mutex<Bounce>>>) -> Arc<Completion> {
        let requests = core::mem::take(&mut self.requests);
        let whole = self.device.is_whole();
        for request in &requests {
            self.device.disk.stats.count(request.op, request.sectors);
            if !whole {
                self.device.stats.count(request.op, request.sectors);
            }
        }
        if !requests.is_empty() {
            match &self.device.disk.driver {
                Backend::Hardware(driver) => driver.submit(requests),
                Backend::File(driver) => {
                    driver.submit(requests, core::mem::take(&mut self.pieces), buffer)
                }
            }
        }
        self.submitted = true;
        self.done.complete(true);
        self.done.clone()
    }
}

impl Drop for Batch<'_> {
    /// Fails a batch dropped without being submitted, with its requests.
    fn drop(&mut self) {
        if !self.submitted {
            for _ in self.requests.drain(..) {
                self.done.complete(false);
            }
            self.done.complete(false);
        }
    }
}

fn merges(
    last: &Request,
    op: Op,
    sector: u64,
    sectors: u64,
    segment: Segment,
    limits: &Limits,
) -> bool {
    let tail_end = last
        .segments
        .last()
        .map_or(0, |tail| tail.phys + u64::from(tail.len));
    let contiguous_memory = tail_end == segment.phys;
    let on_pages = (tail_end | segment.phys).is_multiple_of(PAGE_SIZE as u64);
    matches!(op, Op::Read | Op::Write)
        && last.op == op
        && last.sector + last.sectors == sector
        && last.sectors + sectors <= limits.max_sectors
        && (contiguous_memory
            || last.segments.len() < limits.max_segments && (on_pages || !limits.whole_pages))
}

static DEVICES: IrqSpinLock<BTreeMap<Dev, Arc<BlockDevice>>> = IrqSpinLock::new(BTreeMap::new());
/// How many disks of each family were named, and the extended minors given.
static VIRTIO_DISKS: AtomicU32 = AtomicU32::new(0);
static SCSI_DISKS: AtomicU32 = AtomicU32::new(0);
static EXTENDED_MINORS: AtomicU32 = AtomicU32::new(0);
/// The sequence number last given to a disk.
static SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// The numbers of a disk and its partitions.
enum Numbers {
    /// A range of [`MINORS_PER_DISK`] minors that starts with the disk's.
    Range(Dev),
    /// Whichever extended minor comes next, for each device.
    Extended,
}

impl Numbers {
    /// The number of partition `partition`, or of the disk itself for 0.
    fn of(&self, partition: u32) -> Dev {
        match self {
            Numbers::Range(first) if partition < MINORS_PER_DISK => {
                Dev::new(first.major, first.minor + partition)
            }
            _ => Dev::new(
                EXTENDED_MAJOR,
                EXTENDED_MINORS.fetch_add(1, Ordering::Relaxed),
            ),
        }
    }
}

impl Kind {
    /// The name and the numbers of the next disk of this kind, as Linux
    /// gives them.
    fn identity(self) -> (String, Numbers) {
        match self {
            Kind::Virtio => {
                let index = VIRTIO_DISKS.fetch_add(1, Ordering::Relaxed);
                let first = Dev::new(VIRTIO_MAJOR, index * MINORS_PER_DISK);
                (format!("vd{}", letters(index)), Numbers::Range(first))
            }
            Kind::Scsi => {
                let index = SCSI_DISKS.fetch_add(1, Ordering::Relaxed);
                let numbers = match SCSI_MAJORS.get(index as usize / 16) {
                    Some(&major) => Numbers::Range(Dev::new(major, index % 16 * MINORS_PER_DISK)),
                    None => Numbers::Extended,
                };
                (format!("sd{}", letters(index)), numbers)
            }
            Kind::Nvme {
                controller,
                namespace,
            } => (format!("nvme{controller}n{namespace}"), Numbers::Extended),
        }
    }
}

/// `a` to `z`, then `aa` and on: the name of the disk numbered `index`.
fn letters(mut index: u32) -> String {
    let mut name = String::new();
    loop {
        name.insert(0, char::from(b'a' + (index % 26) as u8));
        if index < 26 {
            return name;
        }
        index = index / 26 - 1;
    }
}

/// The name of partition `number` of the disk `disk`, which a `p` sets off
/// from a name that ends in a digit.
fn partition_name(disk: &str, number: u32) -> String {
    match disk.ends_with(|last: char| last.is_ascii_digit()) {
        true => format!("{disk}p{number}"),
        false => format!("{disk}{number}"),
    }
}

/// Makes `disk`, which is on the device `on`, and the partitions of its GPT
/// available as block devices, named as Linux names disks of its `kind`, in
/// the order they arrive.
pub fn add_disk(on: &Arc<Device>, kind: Kind, mut disk: Disk) {
    let (name, numbers) = kind.identity();
    disk.name = name;
    disk.sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed) + 1;
    let whole = whole_disk(disk, numbers.of(0));
    let disk = &whole.disk;
    kprintln!(
        "Epitaph disk {} sectors={} sector_size={} read_only={} flush={} fua={} discard={} write_zeroes={}",
        disk.name,
        disk.sectors,
        disk.sector_size,
        disk.features.read_only,
        disk.features.flush,
        disk.features.fua,
        disk.features.discard,
        disk.features.write_zeroes,
    );
    let partitions = partitions(&whole, &numbers);
    let on = publish(Some(on), whole);
    for partition in partitions {
        publish(Some(&on), partition);
    }
}

fn whole_disk(disk: Disk, dev: Dev) -> Arc<BlockDevice> {
    let disk = Arc::new(disk);
    Arc::new(BlockDevice {
        disk: disk.clone(),
        name: disk.name.clone(),
        dev,
        start: 0,
        sectors: disk.sectors,
        partition: None,
        removed: AtomicBool::new(false),
        cache: Cache::new(),
        stats: IoStats::new(),
    })
}

/// Publishes the node before announcing it, so udev can open it at once.
fn publish(on: Option<&Arc<Device>>, block: Arc<BlockDevice>) -> Arc<Device> {
    DEVICES.lock().insert(block.dev, block.clone());
    if let Err(err) = crate::fs::add_block(&block) {
        log!(
            Warning,
            "Epitaph cannot create /dev/{}: {err:?}",
            block.name
        );
    }
    device::add(on, block.name.clone(), What::Block(block))
}

/// The caller holds the disk's opens while replacing its partitions.
fn withdraw(entry: &Arc<Device>) {
    if let What::Block(block) = &entry.what {
        block.removed.store(true, Ordering::Release);
        DEVICES.lock().remove(&block.dev);
        crate::fs::remove_block(block);
        device::remove(entry);
    }
}

impl BlockDevice {
    fn numbers(&self) -> Numbers {
        if self.dev.major == VIRTIO_MAJOR || SCSI_MAJORS.contains(&self.dev.major) {
            Numbers::Range(self.dev)
        } else {
            Numbers::Extended
        }
    }

    /// Adds or removes a single partition, as parted does before a rescan.
    fn edit_partition(&self, part: &abi::BlkpgPartition, add: bool) -> Result<(), Errno> {
        const MAX_PARTITIONS: i32 = 256;
        if !self.is_whole() || part.pno <= 0 {
            return Err(Errno::EINVAL);
        }
        let users = self.disk.users.lock();
        let entries = device::all();
        let number = part.pno as u32;
        let mut parent = None;
        let mut target = None;
        let mut overlap = false;
        let start = part.start as u64;
        let len = part.length as u64;
        if add
            && (number >= MAX_PARTITIONS as u32
                || part.start < 0
                || part.length <= 0
                || part.start.checked_add(part.length).is_none()
                || start + len > self.bytes()
                || !(start | len).is_multiple_of(u64::from(self.disk.logical())))
        {
            return Err(Errno::EINVAL);
        }
        for entry in &entries {
            let What::Block(child) = &entry.what else {
                continue;
            };
            if !Arc::ptr_eq(&self.disk, &child.disk) {
                continue;
            }
            let Some(extent) = &child.partition else {
                parent = Some(entry);
                continue;
            };
            if extent.number == number {
                target = Some((entry, child));
            }
            let at = child.start * SECTOR_SIZE;
            overlap |= add && start < at + child.bytes() && at < start + len;
        }
        if !add {
            let (entry, child) = target.ok_or(Errno::ENXIO)?;
            if users.partitions.contains_key(&child.dev) {
                return Err(Errno::EBUSY);
            }
            withdraw(entry);
        } else {
            if target.is_some() || overlap {
                return Err(Errno::EBUSY);
            }
            let entry = Partition {
                number,
                uuid: String::new(),
                label: String::new(),
            };
            let unit = u64::from(self.disk.logical());
            let child = partition(self, &self.numbers(), entry, start / unit, len / unit);
            publish(Some(parent.ok_or(Errno::ENXIO)?), child);
        }
        Ok(())
    }

    /// Drops the partition devices and reads the table from disk again.
    /// An open partition keeps its number and extent until its last close.
    fn rescan(&self, users: &file::Users) -> Result<(), Errno> {
        if !self.is_whole() {
            return Err(Errno::EINVAL);
        }
        if !users.partitions.is_empty() {
            return Err(Errno::EBUSY);
        }
        let entries = device::all();
        let on = entries
            .iter()
            .find(
                |entry| matches!(&entry.what, What::Block(block) if core::ptr::eq(self, &**block)),
            )
            .ok_or(Errno::ENODEV)?;
        for entry in &entries {
            if entry
                .parent
                .as_ref()
                .is_some_and(|parent| Arc::ptr_eq(parent, on))
            {
                withdraw(entry);
            }
        }
        self.cache.drop_unused();
        let numbers = self.numbers();
        if self.bytes() != 0 {
            for partition in partitions(self, &numbers) {
                publish(Some(on), partition);
            }
        }
        Ok(())
    }
}

/// Builds a partition from an extent in units of the disk's logical block.
fn partition(
    whole: &BlockDevice,
    numbers: &Numbers,
    entry: Partition,
    first: u64,
    count: u64,
) -> Arc<BlockDevice> {
    let per_sector = u64::from(whole.disk.logical()) / SECTOR_SIZE;
    let start = first * per_sector;
    let sectors = count * per_sector;
    let name = partition_name(&whole.name, entry.number);
    kprintln!("Epitaph partition {name} start={start} sectors={sectors}");
    Arc::new(BlockDevice {
        disk: whole.disk.clone(),
        name,
        dev: numbers.of(entry.number),
        start,
        sectors,
        partition: Some(entry),
        removed: AtomicBool::new(false),
        cache: Cache::new(),
        stats: IoStats::new(),
    })
}

/// The four primary entries of a DOS partition table. A protective MBR
/// alone does not make a damaged GPT into a disk with one partition.
fn primary(whole: &BlockDevice, numbers: &Numbers, sectors: u64) -> Vec<Arc<BlockDevice>> {
    const SIGNATURE: usize = 440;
    const TABLE: usize = 446;
    const ENTRY: usize = 16;
    const END: usize = 510;
    const GPT: u8 = 0xee;
    let mut boot = [0; SECTOR_SIZE as usize];
    if whole.bytes() < SECTOR_SIZE
        || whole.cache.read(whole, 0, &mut boot).is_err()
        || boot[END..] != [0x55, 0xaa]
    {
        return Vec::new();
    }
    let entries = boot[TABLE..END].as_chunks::<ENTRY>().0.iter();
    if entries
        .clone()
        .any(|entry| !matches!(entry[0], 0 | 0x80) || entry[4] == GPT)
    {
        return Vec::new();
    }
    let word = |bytes: &[u8]| {
        u32::from_le_bytes(bytes.try_into().expect("four bytes in a partition entry"))
    };
    let signature = word(&boot[SIGNATURE..SIGNATURE + 4]);
    entries
        .enumerate()
        .filter_map(|(index, entry)| {
            let first = u64::from(word(&entry[8..12]));
            let count = u64::from(word(&entry[12..16]));
            if entry[4] == 0 || count == 0 || first + count > sectors {
                return None;
            }
            let number = index as u32 + 1;
            let uuid = format!("{signature:08x}-{number:02x}");
            Some(partition(
                whole,
                numbers,
                Partition {
                    number,
                    uuid,
                    label: String::new(),
                },
                first,
                count,
            ))
        })
        .collect()
}

/// The partitions of `whole`, numbered as Linux numbers them.
fn partitions(whole: &BlockDevice, numbers: &Numbers) -> Vec<Arc<BlockDevice>> {
    let sector_size = whole.disk.logical() as usize;
    let per_sector = sector_size as u64 / SECTOR_SIZE;
    let sectors = whole.sectors() / per_sector;
    let table = gpt::read_partitions(sector_size, sectors, |lba, buf: &mut [u8]| {
        whole.cache.read(whole, lba * sector_size as u64, buf)
    });
    match table {
        Ok(Some(found)) => found
            .into_iter()
            .map(|part| {
                let sectors = part.sectors();
                let entry = Partition {
                    number: part.number,
                    label: char::decode_utf16(part.name)
                        .map(|char| char.unwrap_or(char::REPLACEMENT_CHARACTER))
                        .collect(),
                    uuid: Partition::gpt_uuid(part.unique_guid),
                };
                partition(whole, numbers, entry, part.first_lba, sectors)
            })
            .collect(),
        Ok(None) => primary(whole, numbers, sectors),
        Err(err) => {
            log!(
                Warning,
                "Epitaph disk {} has an unreadable GPT: {err:?}",
                whole.name
            );
            Vec::new()
        }
    }
}

/// Empties the disks' own caches and shuts their hardware down, before the
/// machine is powered off or reset. What filesystems still hold in memory
/// is lost, as on Linux.
pub fn shut_down() {
    let mut disks = devices();
    disks.retain(|device| device.is_whole());
    for disk in &disks {
        if let Err(err) = disk.flush() {
            log!(
                Error,
                "Epitaph disk {}: the last flush failed: {err:?}",
                disk.name
            );
        }
    }
    for disk in &disks {
        if let Backend::Hardware(driver) = &disk.disk.driver {
            driver.shut_down();
        }
    }
}

/// The block device numbered `dev`.
pub fn device(dev: Dev) -> Option<Arc<BlockDevice>> {
    DEVICES.lock().get(&dev).cloned()
}

/// Every block device, disks before their partitions.
pub fn devices() -> Vec<Arc<BlockDevice>> {
    DEVICES.lock().values().cloned().collect()
}
