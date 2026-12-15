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

pub mod cache;
mod file;
pub mod pages;
pub mod virtio_blk;

use alloc::{collections::BTreeMap, format, string::String, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use abi::Errno;
use vfs::Dev;

use crate::{kprintln, sched::WaitQueue, sync::IrqSpinLock};

pub use cache::Cache;
pub use file::BlockFile;

pub const SECTOR_SIZE: u64 = 512;
/// The major number of virtio disks, which Linux assigns as the first
/// dynamic block major.
pub const VIRTIO_MAJOR: u32 = 254;
/// Minor numbers each disk takes: the disk and up to 15 partitions.
pub const MINORS_PER_DISK: u32 = 16;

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
    pub done: Arc<Completion>,
}

/// What a disk's driver does.
pub trait Driver: Send + Sync {
    /// Starts `requests`, each within the disk and its limits, on the
    /// hardware queue of the calling CPU. Each request's completion is
    /// signalled once.
    fn submit(&self, requests: Vec<Request>);
}

/// How large one request may grow.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_segments: usize,
    pub max_segment_bytes: u32,
    pub max_sectors: u64,
    /// The largest discard and write-zeroes requests, in sectors.
    pub max_discard_sectors: u64,
    pub max_write_zeroes_sectors: u64,
}

/// What a disk can do beyond reading.
#[derive(Clone, Copy, Debug, Default)]
pub struct Features {
    pub read_only: bool,
    pub flush: bool,
    pub discard: bool,
    pub write_zeroes: bool,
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

/// A disk a driver found.
pub struct Disk {
    pub name: String,
    pub sectors: u64,
    /// The smallest unit the disk writes, in bytes.
    pub sector_size: u32,
    pub features: Features,
    pub limits: Limits,
    pub driver: Arc<dyn Driver>,
    /// Every request sent to the disk, through any of its devices.
    pub stats: IoStats,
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
        self.name == self.disk.name
    }

    pub fn bytes(&self) -> u64 {
        self.sectors * SECTOR_SIZE
    }

    pub fn read_only(&self) -> bool {
        self.disk.features.read_only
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

    /// Discards, or zeroes, `sectors` sectors from `sector`, in requests
    /// as large as the disk takes.
    pub fn erase(&self, op: Op, sector: u64, sectors: u64) -> Result<(), Errno> {
        let most = match op {
            Op::Discard => self.disk.limits.max_discard_sectors,
            Op::WriteZeroes => self.disk.limits.max_write_zeroes_sectors,
            _ => return Err(Errno::EINVAL),
        };
        let mut batch = Batch::new(self);
        let mut at = sector;
        let end = sector.checked_add(sectors).ok_or(Errno::EINVAL)?;
        while at < end {
            let len = (end - at).min(most.max(1)).min(u64::from(u32::MAX));
            batch.push(op, at, len, None)?;
            at += len;
        }
        batch.submit().wait()
    }
}

/// Signals that a set of requests finished, and whether all went well.
pub struct Completion {
    pending: AtomicUsize,
    failed: AtomicBool,
    waiters: WaitQueue,
}

impl Completion {
    /// A completion that one party, the batch being built, holds open.
    fn new() -> Arc<Completion> {
        Arc::new(Completion {
            pending: AtomicUsize::new(1),
            failed: AtomicBool::new(false),
            waiters: WaitQueue::new(),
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
        }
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

/// Requests gathered for one block device before they go to its driver.
///
/// The batch holds its completion open until it is submitted, so a reader
/// that finds a page this batch will read waits for the read even before
/// the batch goes out.
pub struct Batch<'a> {
    device: &'a BlockDevice,
    requests: Vec<Request>,
    done: Arc<Completion>,
    submitted: bool,
}

impl<'a> Batch<'a> {
    pub fn new(device: &'a BlockDevice) -> Batch<'a> {
        Batch {
            device,
            requests: Vec::new(),
            done: Completion::new(),
            submitted: false,
        }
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
    /// device; requests outside it fail with `EIO`.
    pub fn push(
        &mut self,
        op: Op,
        sector: u64,
        sectors: u64,
        segment: Option<Segment>,
    ) -> Result<(), Errno> {
        let disk = &self.device.disk;
        let allowed = match op {
            Op::Read => true,
            Op::Write => !disk.features.read_only,
            Op::Flush => disk.features.flush,
            Op::Discard => disk.features.discard && !disk.features.read_only,
            Op::WriteZeroes => disk.features.write_zeroes && !disk.features.read_only,
        };
        if !allowed {
            return Err(if disk.features.read_only {
                Errno::EROFS
            } else {
                Errno::EOPNOTSUPP
            });
        }
        let end = sector.checked_add(sectors).ok_or(Errno::EIO)?;
        if end > self.device.sectors {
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
    pub fn submit(mut self) -> Arc<Completion> {
        let requests = core::mem::take(&mut self.requests);
        let whole = self.device.is_whole();
        for request in &requests {
            self.device.disk.stats.count(request.op, request.sectors);
            if !whole {
                self.device.stats.count(request.op, request.sectors);
            }
        }
        if !requests.is_empty() {
            self.device.disk.driver.submit(requests);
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
    let contiguous_memory = last
        .segments
        .last()
        .is_some_and(|tail| tail.phys + u64::from(tail.len) == segment.phys);
    matches!(op, Op::Read | Op::Write)
        && last.op == op
        && last.sector + last.sectors == sector
        && last.sectors + sectors <= limits.max_sectors
        && (contiguous_memory || last.segments.len() < limits.max_segments)
}

static DEVICES: IrqSpinLock<BTreeMap<Dev, Arc<BlockDevice>>> = IrqSpinLock::new(BTreeMap::new());
static DISKS: AtomicU32 = AtomicU32::new(0);

/// Makes `disk` and the partitions of its GPT available as block devices,
/// named `vda`, `vda1` and so on in the order disks arrive.
pub fn add_disk(mut disk: Disk) {
    let index = DISKS.fetch_add(1, Ordering::Relaxed);
    if index >= 26 {
        kprintln!("Epitaph ignores a disk past vdz");
        return;
    }
    disk.name = format!("vd{}", char::from(b'a' + index as u8));
    let disk = Arc::new(disk);
    let first_minor = index * MINORS_PER_DISK;
    let whole = Arc::new(BlockDevice {
        disk: disk.clone(),
        name: disk.name.clone(),
        dev: Dev::new(VIRTIO_MAJOR, first_minor),
        start: 0,
        sectors: disk.sectors,
        cache: Cache::new(),
        stats: IoStats::new(),
    });
    kprintln!(
        "Epitaph disk {} sectors={} sector_size={} read_only={} flush={} discard={} write_zeroes={}",
        disk.name,
        disk.sectors,
        disk.sector_size,
        disk.features.read_only,
        disk.features.flush,
        disk.features.discard,
        disk.features.write_zeroes,
    );
    let partitions = partitions(&whole);
    let mut devices = DEVICES.lock();
    devices.insert(whole.dev, whole);
    for partition in partitions {
        devices.insert(partition.dev, partition);
    }
}

/// The partitions of `whole`'s GPT, numbered as Linux numbers them. A
/// partition past the 15 a disk's minors leave room for is left out.
fn partitions(whole: &Arc<BlockDevice>) -> Vec<Arc<BlockDevice>> {
    let sector_size = whole.disk.sector_size as usize;
    let per_sector = sector_size as u64 / SECTOR_SIZE;
    let sectors = whole.sectors / per_sector;
    let table = gpt::read_partitions(sector_size, sectors, |lba, buf: &mut [u8]| {
        whole.cache.read(whole, lba * sector_size as u64, buf)
    });
    let found = match table {
        Ok(Some(found)) => found,
        Ok(None) => return Vec::new(),
        Err(err) => {
            kprintln!("Epitaph disk {} has an unreadable GPT: {err:?}", whole.name);
            return Vec::new();
        }
    };
    found
        .into_iter()
        .filter(|partition| partition.number < MINORS_PER_DISK)
        .map(|partition| {
            let name = format!("{}{}", whole.name, partition.number);
            kprintln!(
                "Epitaph partition {name} start={} sectors={}",
                partition.first_lba * per_sector,
                partition.sectors() * per_sector,
            );
            Arc::new(BlockDevice {
                disk: whole.disk.clone(),
                name,
                dev: Dev::new(whole.dev.major, whole.dev.minor + partition.number),
                start: partition.first_lba * per_sector,
                sectors: partition.sectors() * per_sector,
                cache: Cache::new(),
                stats: IoStats::new(),
            })
        })
        .collect()
}

/// The block device numbered `dev`.
pub fn device(dev: Dev) -> Option<Arc<BlockDevice>> {
    DEVICES.lock().get(&dev).cloned()
}

/// Every block device, disks before their partitions.
pub fn devices() -> Vec<Arc<BlockDevice>> {
    DEVICES.lock().values().cloned().collect()
}
