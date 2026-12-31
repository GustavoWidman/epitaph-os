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

pub mod ahci;
mod buffer;
pub use buffer::{Bounce, Submitted};
pub mod cache;
mod file;
pub mod filled;
pub(crate) mod known;
pub mod loop_device;
pub(crate) mod lower;
pub mod mapper;
mod names;
pub mod nvme;
pub mod pages;
mod partition;
pub(crate) mod settings;
pub(crate) mod stack;
mod stats;
pub use stats::{paging, Counted, IoStats, Paged};
pub mod virtio_blk;
pub mod virtio_scsi;
pub mod watchdog;
pub mod zram;

use alloc::{collections::BTreeMap, string::String, sync::Arc, vec::Vec};
use core::{
    sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
    time::Duration,
};

use ::cgroup::{io::Counts, Id};
use ::paged::{Pieces, Row};
use abi::Errno;
use vfs::{Dev, Page, PollEvents, Watcher, WriteErrors};

use crate::{
    device::{self, Device, What},
    kprintln, log,
    mm::{PhysAddr, PAGE_SIZE},
    sched::{self, WaitQueue},
    sync::{IrqSpinLock, Mutex},
    time::{self, Instant},
};

pub use cache::Cache;
pub use file::BlockFile;
use names::{Identity, Number, Taken};
pub(crate) use partition::name_of as partition_name;
use partition::partitions;
pub use partition::{uuid, Partition};

/// The unit sectors are counted in, whatever the disk's logical block is.
pub const SECTOR_SIZE: u64 = 512;
/// How many of them a page is.
const PAGE_SECTORS: u64 = PAGE_SIZE as u64 / SECTOR_SIZE;
/// The largest logical block of a disk the kernel takes, a page: the page
/// cache reads and writes no less at a time.
pub const MAX_LOGICAL_BLOCK: u32 = PAGE_SIZE as u32;
/// The sectors of one batch of written zeros: 8 MiB.
const ZEROS_AT_ONCE: u64 = 16384;
/// The major number of virtio disks, which Linux assigns as the first
/// dynamic block major.
pub(crate) const VIRTIO_MAJOR: u32 = 254;
pub(crate) const OPTICAL_MAJOR: u32 = 11;
/// The major numbers of SCSI disks, for 16 disks each.
pub(crate) const SCSI_MAJORS: [u32; 16] = [
    8, 65, 66, 67, 68, 69, 70, 71, 128, 129, 130, 131, 132, 133, 134, 135,
];
/// The major number whose minors go to the devices that have no numbers of
/// their own: NVMe namespaces, and partitions past a disk's 15th.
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
    pub(crate) done: stats::Ticket,
}

/// What happens to the machine after the block layer flushes each disk.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Shutdown {
    PowerOff,
    Restart,
    /// Another kernel starts in this one's place, and the devices must reach
    /// none of this one's memory by then.
    NextKernel,
}

/// What a disk's driver does.
pub trait Driver: Send + Sync {
    /// Starts `requests`, each of whole logical blocks within the disk and
    /// its limits, on the hardware queue of the calling CPU. Each request's
    /// completion is signalled once.
    fn submit(&self, requests: Vec<Request>);

    /// Prepares the disk for power off or a restart. Requests
    /// sent from here on may never complete. Called once for each disk of
    /// the hardware.
    fn shut_down(&self, _how: Shutdown) {}

    /// How long [`Driver::shut_down`] may take, if the disk says that it needs
    /// more than others.
    fn shutdown_limit(&self, _how: Shutdown) -> Duration {
        Duration::ZERO
    }

    /// Geometry and generation of a removable medium.
    fn media(&self) -> Option<&Media> {
        None
    }
    /// Check for media changes before a new open.
    fn refresh(&self, _device: &BlockDevice) {}
    /// Byte offset of the first aligned logical block.
    fn alignment(&self) -> u32 {
        0
    }
    fn ioctl(&self, _device: &BlockDevice, _cmd: u32, _arg: u64) -> Result<u64, Errno> {
        Err(Errno::ENOTTY)
    }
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
    /// The smallest range the disk can discard, in bytes.
    pub discard_granularity: u32,
}

impl Limits {
    /// The most bytes of one segment in one request.
    fn most_bytes(&self) -> u32 {
        let request = self.max_sectors.saturating_mul(SECTOR_SIZE);
        request.min(self.max_segment_bytes.into()) as u32
    }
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

/// What a disk is, which gives it its name and its numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Virtio,
    Scsi,
    Optical,
    /// A namespace of a controller, both as Linux counts them.
    Nvme {
        controller: u32,
        namespace: u32,
    },
}

/// What serves the requests of a disk.
pub enum Backend {
    /// Hardware takes physical addresses.
    Hardware(Arc<dyn Driver>),
    /// A file needs the memory itself.
    File(Arc<loop_device::Loop>),
    /// Other disks, by a table.
    Mapped(Arc<mapper::Mapped>),
    /// Memory, where pages take less room.
    Memory(Arc<zram::Zram>),
}

/// Geometry of a disk whose medium can change while a node is open.
pub struct Media {
    sectors: AtomicU64,
    block: AtomicU32,
    /// The physical block, if it is larger.
    physical: AtomicU32,
    read_only: AtomicBool,
    sequence: AtomicU64,
    /// The smallest range that what is under the disk gives back, 0 if none.
    discard_granularity: AtomicU32,
}

impl Media {
    fn empty() -> Self {
        Self::again(0)
    }

    /// That of a disk which the last kernel had with the number `sequence`,
    /// before anything is in it.
    fn again(sequence: u64) -> Self {
        Self {
            sectors: AtomicU64::new(0),
            block: AtomicU32::new(SECTOR_SIZE as u32),
            physical: AtomicU32::new(0),
            read_only: AtomicBool::new(false),
            sequence: AtomicU64::new(sequence),
            discard_granularity: AtomicU32::new(0),
        }
    }

    fn replace(&self, sectors: u64, block: u32, read_only: bool) {
        self.set(sectors, block, read_only);
        self.sequence.store(next_sequence(), Ordering::Release);
    }

    /// [`Media::replace`] for one that keeps its number.
    fn set(&self, sectors: u64, block: u32, read_only: bool) {
        self.block.store(block, Ordering::Release);
        self.read_only.store(read_only, Ordering::Release);
        self.sectors.store(sectors, Ordering::Release);
    }
}

impl Disk {
    fn refresh(&self, device: &BlockDevice) {
        if let Backend::Hardware(driver) = &self.driver {
            driver.refresh(device);
        }
    }

    /// The file driver of a virtual disk.
    pub fn loop_device(&self) -> Option<&Arc<loop_device::Loop>> {
        match &self.driver {
            Backend::File(driver) => Some(driver),
            _ => None,
        }
    }

    /// The table of a disk that is made of others.
    pub fn mapped(&self) -> Option<&Arc<mapper::Mapped>> {
        match &self.driver {
            Backend::Mapped(driver) => Some(driver),
            _ => None,
        }
    }

    /// The driver of a disk in memory.
    pub fn in_memory(&self) -> Option<&Arc<zram::Zram>> {
        match &self.driver {
            Backend::Memory(driver) => Some(driver),
            _ => None,
        }
    }

    /// Whether it never has partitions, whatever is on it.
    fn has_no_partitions(&self) -> bool {
        matches!(self.driver, Backend::Mapped(_) | Backend::Memory(_))
    }

    /// What it can do, which for a disk made of others is what they can.
    pub fn features(&self) -> Features {
        self.mapped()
            .map_or(self.features, |driver| driver.features())
    }

    /// The devices whose sectors its own are, for a disk made of others or
    /// of a file. `ENXIO` for a loop disk without one.
    fn below(&self) -> Result<Vec<Arc<BlockDevice>>, Errno> {
        match &self.driver {
            Backend::Hardware(_) | Backend::Memory(_) => Ok(Vec::new()),
            Backend::File(driver) => driver.below(),
            Backend::Mapped(driver) => Ok(driver.below()),
        }
    }

    /// Calls `look` with the disk, with each that it is made of and with all
    /// that those are made of, once each, until it fails.
    pub fn visit(
        self: &Arc<Self>,
        look: &mut dyn FnMut(&Arc<Disk>) -> Result<(), Errno>,
    ) -> Result<(), Errno> {
        let mut found = alloc::vec![self.clone()];
        let mut next = 0;
        while let Some(disk) = found.get(next).cloned() {
            next += 1;
            look(&disk)?;
            for lower in disk.below()? {
                if !found.iter().any(|disk| Arc::ptr_eq(disk, &lower.disk)) {
                    found.push(lower.disk.clone());
                }
            }
        }
        Ok(())
    }

    /// Whether a loop disk has some of its sectors, so that what it is asked
    /// for may be up to another filesystem.
    pub fn is_on_a_loop(self: &Arc<Self>) -> bool {
        let mut is_on = false;
        // It ends at a loop disk without a file, which has been looked at.
        let _ = self.visit(&mut |disk| {
            is_on |= disk.loop_device().is_some();
            Ok(())
        });
        is_on
    }

    /// Whether the sectors of `lower` are among those that it is made of, in
    /// as many steps as it takes. A disk is not on itself.
    pub fn is_on(self: &Arc<Self>, lower: &Arc<Self>) -> Result<bool, Errno> {
        let mut is_there = false;
        self.visit(&mut |found| {
            is_there |= Arc::ptr_eq(found, lower);
            Ok(())
        })?;
        Ok(is_there && !Arc::ptr_eq(self, lower))
    }

    fn media(&self) -> Option<&Media> {
        match &self.driver {
            Backend::Hardware(driver) => driver.media(),
            Backend::File(driver) => Some(&driver.media),
            Backend::Mapped(driver) => Some(driver.media()),
            Backend::Memory(driver) => Some(&driver.media),
        }
    }

    pub fn removable(&self) -> bool {
        matches!(&self.driver, Backend::Hardware(driver) if driver.media().is_some())
    }

    /// The smallest transfer the medium accepts, in bytes.
    pub fn logical(&self) -> u32 {
        self.media()
            .map_or(self.sector_size, |m| m.block.load(Ordering::Acquire))
    }

    /// The physical block in bytes, equal to the logical one on a file.
    pub fn physical(&self) -> u32 {
        self.media().map_or(self.physical_sector_size, |m| {
            let block = m.block.load(Ordering::Acquire);
            block.max(m.physical.load(Ordering::Acquire))
        })
    }

    /// The smallest range the disk can discard, in bytes, 0 for a disk that
    /// discards nothing. A disk made of others or of a file has what is under
    /// it now.
    pub fn discard_granularity(&self) -> u32 {
        match &self.driver {
            Backend::File(driver) => driver.media.discard_granularity.load(Ordering::Acquire),
            Backend::Mapped(driver) => driver.media().discard_granularity.load(Ordering::Acquire),
            Backend::Hardware(_) | Backend::Memory(_) if self.features.discard => {
                self.limits.discard_granularity
            }
            Backend::Hardware(_) | Backend::Memory(_) => 0,
        }
    }

    pub fn discards(&self) -> bool {
        self.discard_granularity() != 0
    }

    /// The most pages that a read-ahead of the disk or of a file on it
    /// takes. Reads that begin after a change go by it.
    pub fn read_ahead(&self) -> u64 {
        self.ahead.pages()
    }

    pub fn set_read_ahead(&self, pages: u64) {
        self.ahead.0.store(pages, Ordering::Relaxed);
    }

    /// Which medium is in the drive.
    pub fn diskseq(&self) -> u64 {
        self.media()
            .map_or(self.sequence, |m| m.sequence.load(Ordering::Acquire))
    }
}

/// The pages of [`Disk::read_ahead`].
pub struct Window(AtomicU64);

impl Window {
    fn pages(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

impl Default for Window {
    fn default() -> Self {
        Self(AtomicU64::new(vfs::ahead::MOST))
    }
}

/// How a driver found a disk.
pub struct Origin {
    pub kind: Kind,
    /// It was there when the machine started, where drivers look first.
    pub is_probed: bool,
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
    /// What the driver found. [`Disk::features`] is what holds now.
    pub features: Features,
    pub limits: Limits,
    pub driver: Backend,
    /// Every request sent to the disk, through any of its devices.
    pub stats: Counted,
    /// Tells the disk from every other that was there before, given by
    /// [`add_disk`].
    pub sequence: u64,
    /// Given by [`add_disk`].
    pub index: Option<Taken>,
    /// How a driver found it.
    pub origin: Option<Origin>,
    /// Opens of the disk and its partitions, also held over a rescan.
    pub users: Mutex<file::Users>,
    pub ahead: Window,
    /// A name that no other disk in the world has, if it says one.
    pub wwid: Option<String>,
    /// The number its controller has for it, if that has several disks by
    /// number.
    pub namespace: Option<u32>,
}

/// Whether `BLKROSET` made a device read-only. A partition is so with its
/// disk.
#[derive(Default)]
pub struct Protection {
    own: Arc<AtomicBool>,
    whole: Option<Arc<AtomicBool>>,
}

impl Protection {
    /// The one of a new partition of this disk.
    fn of_partition(&self) -> Self {
        Self {
            own: Arc::default(),
            whole: Some(self.own.clone()),
        }
    }

    fn is_on(&self) -> bool {
        let whole = self.whole.iter();
        whole
            .chain([&self.own])
            .any(|on| on.load(Ordering::Acquire))
    }
}

/// A whole disk or one of its partitions: what a device node opens and a
/// filesystem mounts.
pub struct BlockDevice {
    pub disk: Arc<Disk>,
    pub name: String,
    pub dev: Dev,
    /// Its minor number, if that is an extended one.
    pub minor: Option<Taken>,
    /// Where it starts on the disk, in sectors.
    pub start: u64,
    /// Its length in sectors. `BLKPG` changes that of a partition in use.
    pub sectors: AtomicU64,
    /// What the table says of it, for a partition.
    pub partition: Option<Partition>,
    /// An opener may have found this device just before its removal.
    pub removed: AtomicBool,
    /// Whether it is a swap area, whose slots only swap writes: writes
    /// through its file fail with `ETXTBSY`.
    pub swap: AtomicBool,
    pub protection: Protection,
    pub cache: Cache,
    /// The writes through the cache that the disk did not take.
    pub lost: WriteErrors,
    /// The requests sent through this partition; a whole disk's are the
    /// disk's.
    pub stats: Option<Counted>,
}

impl BlockDevice {
    /// The requests sent to this device, as `/proc/diskstats` shows them.
    pub fn stats(&self) -> &IoStats {
        self.stats.as_ref().unwrap_or(&self.disk.stats)
    }

    pub fn is_whole(&self) -> bool {
        self.partition.is_none()
    }

    pub fn alignment(&self) -> u32 {
        let Backend::Hardware(driver) = &self.disk.driver else {
            return 0;
        };
        let size = u64::from(self.disk.physical());
        ((u64::from(driver.alignment()) + size - self.start * SECTOR_SIZE % size) % size) as u32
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
        self.sectors.load(Ordering::Acquire)
    }

    /// Whether programs may not write to it, nor mount it to write.
    pub fn read_only(&self) -> bool {
        self.protection.is_on() || !self.takes_writes()
    }

    /// Whether the disk itself takes writes. A filesystem that was mounted
    /// before `BLKROSET` still writes to it, as on Linux.
    pub fn takes_writes(&self) -> bool {
        !match self.disk.media() {
            Some(media) => media.read_only.load(Ordering::Acquire),
            None => self.disk.features.read_only,
        }
    }

    /// The driver of the hardware that it is on; none if a program made it.
    pub fn hardware(&self) -> Option<&Arc<dyn Driver>> {
        match &self.disk.driver {
            Backend::Hardware(driver) => Some(driver),
            Backend::File(_) | Backend::Mapped(_) | Backend::Memory(_) => None,
        }
    }

    /// Whether `BLKROSET` made this very device read-only.
    pub fn is_protected(&self) -> bool {
        self.protection.own.load(Ordering::Acquire)
    }

    /// Does what `BLKROSET` asks.
    pub fn protect(&self, read_only: bool) {
        self.protection.own.store(read_only, Ordering::Release);
    }

    /// Writes completed writes out to stable storage, when the disk has a
    /// cache that needs it.
    pub fn flush(&self) -> Result<(), Errno> {
        match self.start_flush()? {
            Some(done) => done.wait(),
            None => Ok(()),
        }
    }

    /// Starts what [`BlockDevice::flush`] does, if there is anything to do.
    fn start_flush(&self) -> Result<Option<Arc<Completion>>, Errno> {
        if !self.disk.features().flush {
            return Ok(None);
        }
        let mut batch = Batch::new(self);
        batch.push(Op::Flush, 0, 0, None)?;
        Ok(Some(batch.submit()))
    }

    /// Discards, or zeroes, the sectors of `runs`, each a start and a
    /// length, in requests as large as the disk takes, and waits for all of
    /// them together. A disk that cannot zero a range on its own is sent the
    /// zeros.
    pub fn erase(&self, op: Op, runs: impl IntoIterator<Item = (u64, u64)>) -> Result<(), Errno> {
        if op == Op::WriteZeroes && !self.disk.features().write_zeroes {
            return runs
                .into_iter()
                .try_for_each(|(sector, sectors)| self.write_zeros(sector, sectors));
        }
        self.erasure(op, runs)?.submit().wait()
    }

    /// Starts to discard the sectors of `runs`, each a start and a length.
    /// Nobody may write to them before the completion. They are what a
    /// filesystem let go of for anybody, so they count for no group.
    pub fn discard(
        &self,
        runs: impl IntoIterator<Item = (u64, u64)>,
    ) -> Result<Arc<Completion>, Errno> {
        Ok(self.erasure(Op::Discard, runs)?.paid_by(0).submit())
    }

    /// Counts `bytes` for the control group `group`, if it is not 0, as one
    /// request. They are its share of a write that counts for nobody, as when a
    /// filesystem has data of several groups in one record of its log. A mapped
    /// disk on one other passes it on to that. Of one on several, nobody knows
    /// which has the bytes.
    pub fn count_share(&self, group: Id, bytes: u64) {
        if group == 0 {
            return;
        }
        let mut sent = Counts::default();
        (sent.requests[1], sent.bytes[1]) = (1, bytes);
        self.disk.stats.count(group, sent);
        if let Some(lower) = self.disk.mapped().and_then(|disk| disk.only_below()) {
            lower.count_share(group, bytes);
        }
    }

    /// The requests that erase the sectors of `runs`.
    fn erasure(
        &self,
        op: Op,
        runs: impl IntoIterator<Item = (u64, u64)>,
    ) -> Result<Batch<'_>, Errno> {
        let most = match op {
            Op::Discard => self.disk.limits.max_discard_sectors,
            Op::WriteZeroes => self.disk.limits.max_write_zeroes_sectors,
            _ => return Err(Errno::EINVAL),
        };
        // The drivers count in 32 bits; a whole number of logical blocks.
        let block_sectors = u64::from(self.disk.logical()) / SECTOR_SIZE;
        let most = most.min(1 << 31) / block_sectors * block_sectors;
        let most = most.max(block_sectors);
        let mut batch = Batch::new(self);
        for (sector, sectors) in runs {
            let mut at = sector;
            let end = sector.checked_add(sectors).ok_or(Errno::EINVAL)?;
            while at < end {
                let len = self.erased_at_once(op, at, end, most);
                batch.push(op, at, len, None)?;
                at += len;
            }
        }
        Ok(batch)
    }

    /// How many of the sectors from `at` to `end` the next request of `op`
    /// erases, at most `most`.
    fn erased_at_once(&self, op: Op, at: u64, end: u64, most: u64) -> u64 {
        // A disk ignores the part of a discard that does not cover one of
        // its units whole, so requests meet where units do.
        let unit = match op {
            Op::Discard => u64::from(self.disk.discard_granularity()) / SECTOR_SIZE,
            _ => 1,
        };
        let len = (end - at).min(most);
        let past = (self.start + at + len) % unit.max(1);
        match at + len < end && past < len {
            true => len - past,
            false => len,
        }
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
                let len = (stop - at).min(PAGE_SECTORS);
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
    unwanted: IrqSpinLock<Pieces<Arc<Page>>>,
    /// What else hears of the end, any number of requests that wait for the
    /// same pages for one.
    watchers: IrqSpinLock<Row<Arc<dyn Watcher>>>,
}

impl Completion {
    /// A completion that one party holds open: the batch being built, or who
    /// fills the pages.
    pub fn new() -> Arc<Completion> {
        Arc::new(Completion {
            pending: AtomicUsize::new(1),
            failed: AtomicBool::new(false),
            waiters: WaitQueue::new(),
            unwanted: IrqSpinLock::new(Pieces::new()),
            watchers: IrqSpinLock::new(Row::new()),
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
            let mut watchers = self.watchers.lock();
            while let Some(watcher) = watchers.pop_front() {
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
        watchers.push_back(watcher);
        true
    }

    /// Forgets `watcher`, which waits no longer.
    pub fn unwatch(&self, watcher: &Arc<dyn Watcher>) {
        let mut watchers = self.watchers.lock();
        for _ in 0..watchers.len() {
            let Some(other) = watchers.pop_front() else {
                break;
            };
            if !core::ptr::addr_eq(Arc::as_ptr(&other), Arc::as_ptr(watcher)) {
                watchers.push_back(other);
            }
        }
    }

    /// Whether one of its watchers `is` so. One that comes or goes meanwhile
    /// may be missed.
    pub fn any_watcher(&self, is: impl Fn(Arc<dyn Watcher>) -> bool) -> bool {
        let nth = |at| self.watchers.lock().get(at).cloned();
        (0..).map_while(nth).any(is)
    }

    /// Does `work` with whether every request went well once all finished:
    /// at once, or else where the last one completes, which may be an
    /// interrupt handler.
    fn then(self: Arc<Self>, work: impl FnOnce(bool) + Send + 'static) {
        type Work = alloc::boxed::Box<dyn FnOnce(bool) + Send>;
        struct Then {
            done: Arc<Completion>,
            work: IrqSpinLock<Option<Work>>,
        }
        impl Watcher for Then {
            fn wake(self: Arc<Self>, _: PollEvents) {
                let work = self.work.lock().take();
                if let Some(work) = work {
                    work(self.done.succeeded());
                }
            }
        }
        let then = Arc::new(Then {
            done: self.clone(),
            work: IrqSpinLock::new(Some(alloc::boxed::Box::new(work))),
        });
        if !self.watch(then.clone()) {
            then.wake(PollEvents::default());
        }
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
        sched::io_wait(|| self.waiters.wait_until(|| self.is_done().then_some(())));
        self.result()
    }

    /// [`Completion::wait`] until `deadline`: `None` if a request is still
    /// under way then.
    fn wait_until(&self, deadline: Instant) -> Option<Result<(), Errno>> {
        let is_done = || self.is_done().then_some(());
        sched::io_wait(|| self.waiters.wait_until_deadline(Some(deadline), is_done))?;
        Some(self.result())
    }

    /// How the finished requests went.
    fn result(&self) -> Result<(), Errno> {
        match self.failed.load(Ordering::Relaxed) {
            true => Err(Errno::EIO),
            false => Ok(()),
        }
    }
}

/// The memory of one segment for a disk that copies. Segments can merge
/// while the pages stay separate.
enum Piece {
    /// A part of a page.
    Page {
        page: Arc<Page>,
        start: usize,
        len: usize,
    },
    /// A part of the direct I/O buffer that the batch was submitted with.
    Buffer { start: usize, len: usize },
    /// Memory that only its address is known of.
    Raw(Segment),
}

impl Piece {
    fn len(&self) -> usize {
        match self {
            Piece::Page { len, .. } | Piece::Buffer { len, .. } => *len,
            Piece::Raw(segment) => segment.len as usize,
        }
    }
}

impl Segment {
    /// Where the kernel finds the memory.
    fn memory(&self) -> *mut u8 {
        crate::mm::PhysAddr::new(self.phys).to_virt().as_ptr()
    }

    /// Whether `next` goes on where this ends, and both are one segment that
    /// the disk takes.
    fn takes(&self, next: Segment, limits: &Limits) -> bool {
        self.phys + u64::from(self.len) == next.phys
            && self.len + next.len <= limits.max_segment_bytes
    }

    /// How many of its first bytes, at most `most`, make a request of whole
    /// blocks of `block` bytes. They end with a page if they can, so that the
    /// rest may join them in one request. 0 if a block is larger than `most`.
    fn first_part(&self, most: u32, block: u32) -> u32 {
        let past = (self.phys + u64::from(most)) % PAGE_SIZE as u64;
        let to_page = most.saturating_sub(past as u32);
        match to_page / block {
            0 => most / block * block,
            blocks => blocks * block,
        }
    }

    /// Zeroes the memory, for a read that has yet to complete.
    fn zero(&self) {
        // SAFETY: as in `put`.
        unsafe { core::ptr::write_bytes(self.memory(), 0, self.len as usize) }
    }

    /// Copies `data` to the memory from its byte `at` on, for a request that
    /// has yet to complete.
    fn put(&self, at: usize, data: &[u8]) {
        assert!(at <= self.len as usize && data.len() <= self.len as usize - at);
        // SAFETY: the range is in the segment, whose memory is the disk's to
        // write from when a read is submitted until it completes.
        unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), self.memory().add(at), data.len()) }
    }

    /// Copies from the memory, as [`Segment::put`] copies to it.
    fn take(&self, at: usize, data: &mut [u8]) {
        assert!(at <= self.len as usize && data.len() <= self.len as usize - at);
        // SAFETY: as in `put`. A program may store to a page that is written
        // out, and either the old or the new bytes go to the disk then.
        unsafe {
            core::ptr::copy_nonoverlapping(self.memory().add(at), data.as_mut_ptr(), data.len());
        }
    }
}

/// The control group that requests count for, 0 for none.
#[derive(Clone, Copy)]
enum Payer {
    /// That of the thread that sends them.
    Caller,
    Group(Id),
    /// See [`Batch::paid_by_pages`].
    Pages,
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
    /// Whether the requests carry out those of a disk above, which already
    /// count for the machine and for the task.
    below: bool,
    payer: Payer,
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
            below: false,
            payer: Payer::Caller,
            submitted: false,
        }
    }

    /// A batch that carries out requests of a disk that `device` is a part
    /// of.
    fn below(device: &'a BlockDevice) -> Batch<'a> {
        let mut batch = Batch::new(device);
        batch.below = true;
        batch
    }

    /// Has the requests count for the control group `payer`, or for none if that
    /// is 0, whoever sends them.
    pub fn paid_by(mut self, payer: Id) -> Batch<'a> {
        self.payer = Payer::Group(payer);
        self
    }

    /// Has each request count for the control group that its first page is
    /// charged to, for pages that some thread writes out for whoever changed
    /// them.
    pub fn paid_by_pages(mut self) -> Batch<'a> {
        self.payer = Payer::Pages;
        self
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
        self.copied(|| Piece::Page {
            page: page.clone(),
            start,
            len,
        });
        Ok(())
    }

    /// Adds the part of a direct I/O buffer beginning at `pos`.
    fn buffer(&mut self, op: Op, sector: u64, segment: Segment, pos: usize) -> Result<(), Errno> {
        let sectors = u64::from(segment.len) / SECTOR_SIZE;
        self.push(op, sector, sectors, Some(segment))?;
        self.copied(|| Piece::Buffer {
            start: pos,
            len: segment.len as usize,
        });
        Ok(())
    }

    /// Keeps the memory of the last segment for a disk that cannot do DMA.
    fn copied(&mut self, piece: impl FnOnce() -> Piece) {
        if self.device.disk.loop_device().is_some() {
            self.pieces.push(piece());
        }
    }

    /// Adds a read or a write of `segment`, whose memory the caller keeps
    /// until the batch is done.
    fn raw(&mut self, op: Op, sector: u64, segment: Segment) -> Result<(), Errno> {
        let sectors = u64::from(segment.len) / SECTOR_SIZE;
        self.push(op, sector, sectors, Some(segment))?;
        self.copied(|| Piece::Raw(segment));
        Ok(())
    }

    /// Adds a read of `segment` into memory from `sector` of the device.
    pub fn read(&mut self, sector: u64, segment: Segment) -> Result<(), Errno> {
        self.raw(Op::Read, sector, segment)
    }

    /// Adds a write of `segment` to `sector` of the device.
    pub fn write(&mut self, sector: u64, segment: Segment) -> Result<(), Errno> {
        self.raw(Op::Write, sector, segment)
    }

    /// Adds a request, merged into the last one when it continues it on the
    /// disk and the limits allow. A read or a write that is larger than the
    /// disk takes becomes several. `sector` counts from the start of the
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
        let read_only = !self.device.takes_writes();
        let allowed = match op {
            Op::Read => true,
            Op::Write => !read_only,
            Op::Flush => disk.features().flush,
            Op::Discard => disk.discards() && !read_only,
            Op::WriteZeroes => disk.features().write_zeroes && !read_only,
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
        let mut sector = self.device.start + sector;
        let Some(mut segment) = segment else {
            self.add(op, sector, sectors, None);
            return Ok(());
        };
        let most = disk.limits.most_bytes();
        while segment.len > most {
            let len = segment.first_part(most, disk.logical());
            if len == 0 {
                return Err(Errno::EIO);
            }
            let part = Segment { len, ..segment };
            let sectors = u64::from(len) / SECTOR_SIZE;
            self.add(op, sector, sectors, Some(part));
            sector += sectors;
            segment.phys += u64::from(len);
            segment.len -= len;
        }
        let sectors = u64::from(segment.len) / SECTOR_SIZE;
        self.add(op, sector, sectors, Some(segment));
        Ok(())
    }

    /// Adds a request from `sector` of the disk on, which is no larger than
    /// the disk takes, or merges it into the last one.
    fn add(&mut self, op: Op, sector: u64, sectors: u64, segment: Option<Segment>) {
        let limits = &self.device.disk.limits;
        if let (Some(last), Some(segment)) = (self.requests.last_mut(), segment) {
            if merges(last, op, sector, sectors, segment, limits) {
                last.sectors += sectors;
                last.done.merges += 1;
                match last.segments.last_mut() {
                    Some(tail) if tail.takes(segment, limits) => tail.len += segment.len,
                    _ => last.segments.push(segment),
                }
                return;
            }
        }
        self.done.pending.fetch_add(1, Ordering::AcqRel);
        let mut done = stats::Ticket::new(self.done.clone(), self.device, op, sector);
        if let (Payer::Pages, Some(segment)) = (self.payer, segment) {
            done.payer = crate::cgroup::memory::io_group_of(PhysAddr::new(segment.phys));
        }
        self.requests.push(Request {
            op,
            sector,
            sectors,
            segments: segment.into_iter().collect(),
            fua: self.fua && op == Op::Write,
            done,
        });
    }

    /// The fault tests need a separate result for each request in one
    /// submission, so a bad sector cannot hide the failure of a good one.
    #[cfg(feature = "ktest")]
    pub fn submit_together(batches: Vec<Self>) -> Vec<Arc<Completion>> {
        let device = batches[0].device;
        let Backend::Hardware(driver) = &device.disk.driver else {
            panic!("the test needs a hardware disk");
        };
        let mut requests = Vec::new();
        let mut results = Vec::new();
        for mut batch in batches {
            assert!(core::ptr::eq(batch.device, device));
            assert_eq!(batch.requests.len(), 1);
            let mut request = batch.requests.pop().unwrap();
            request.done.submit(request.sectors, true);
            requests.push(request);
            results.push(batch.submit());
        }
        driver.submit(requests);
        results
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
        self.send(None);
        self.done.clone()
    }

    /// Sends a direct transfer and retains its buffer until the disk has
    /// returned every byte. Hardware only needs its bus addresses.
    pub fn submit_buffer(mut self, buffer: Bounce) -> (Arc<Completion>, Submitted) {
        if self.device.disk.loop_device().is_some() {
            let shared = Arc::new(Mutex::new(buffer));
            self.send(Some(shared.clone()));
            (self.done.clone(), Submitted::Shared(shared))
        } else {
            (self.submit(), Submitted::Dma(buffer))
        }
    }

    /// Hands every request to the driver.
    ///
    /// This is on the stack once for each mapped disk that a request goes
    /// through, so what comes before and after the driver is not inlined.
    fn send(&mut self, buffer: Option<Arc<Mutex<Bounce>>>) {
        let requests = self.begin();
        if !requests.is_empty() {
            match &self.device.disk.driver {
                Backend::Hardware(driver) => driver.submit(requests),
                Backend::File(driver) => {
                    driver.submit(requests, core::mem::take(&mut self.pieces), buffer)
                }
                Backend::Mapped(driver) => driver.submit(requests),
                Backend::Memory(driver) => driver.submit(requests),
            }
        }
        self.finish();
    }

    /// Counts the requests as sent, and takes them out of the batch.
    #[inline(never)]
    fn begin(&mut self) -> Vec<Request> {
        let mut requests = core::mem::take(&mut self.requests);
        let all = match self.payer {
            Payer::Caller => Some(crate::process::io_group()),
            Payer::Group(id) => Some(id),
            Payer::Pages => None,
        };
        let stats = &self.device.disk.stats;
        let mut read = 0;
        // What `payer` sent. The table of the groups is asked for once for all
        // that one of them sends in a row.
        let mut sent = Counts::default();
        let mut payer = all.unwrap_or(0);
        for request in &mut requests {
            let pays = all.unwrap_or(request.done.payer);
            request.done.payer = pays;
            if pays != payer {
                stats.count(payer, core::mem::take(&mut sent));
                payer = pays;
            }
            let way = match request.op {
                Op::Read => 0,
                Op::Write | Op::WriteZeroes | Op::Flush => 1,
                Op::Discard => 2,
            };
            sent.requests[way] += 1;
            sent.bytes[way] += request.sectors * SECTOR_SIZE;
            if request.op == Op::Read {
                read += request.sectors * SECTOR_SIZE;
            }
            request.done.submit(request.sectors, !self.below);
        }
        stats.count(payer, sent);
        if read != 0 && !self.below {
            crate::process::count_disk_read(read);
        }
        requests
    }

    /// Lets go of the completion once all requests are with the driver.
    #[inline(never)]
    fn finish(&mut self) {
        self.submitted = true;
        self.done.complete(true);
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
    let tail = last.segments.last();
    let joins = tail.is_some_and(|tail| tail.takes(segment, limits));
    let tail_end = tail.map_or(0, |tail| tail.phys + u64::from(tail.len));
    let on_pages = (tail_end | segment.phys).is_multiple_of(PAGE_SIZE as u64);
    matches!(op, Op::Read | Op::Write)
        && last.op == op
        && last.sector + last.sectors == sector
        && last.sectors + sectors <= limits.max_sectors
        && (joins || last.segments.len() < limits.max_segments && (on_pages || !limits.whole_pages))
}

struct Published {
    device: Arc<BlockDevice>,
    links: crate::fs::disk::Links,
}

static DEVICES: IrqSpinLock<BTreeMap<Dev, Published>> = IrqSpinLock::new(BTreeMap::new());
static HOSTS: AtomicU32 = AtomicU32::new(0);

pub(crate) fn next_host() -> u32 {
    HOSTS.fetch_add(1, Ordering::Relaxed)
}

/// The sequence number last given to a disk.
static SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// One that no disk ever had.
fn next_sequence() -> u64 {
    SEQUENCE.fetch_add(1, Ordering::Relaxed) + 1
}

/// Has no disk from here on get a number that one in `record` keeps.
#[cfg(not(feature = "ktest"))]
pub(crate) fn number_past(record: &handover::Record) {
    let loops = record.loop_disks.iter().map(|disk| disk.sequence);
    let mapped = record.mapped_disks.iter().map(|disk| disk.sequence);
    let in_memory = record.memory_disks.iter().map(|disk| disk.sequence);
    let last = loops.chain(mapped).chain(in_memory).max().unwrap_or(0);
    SEQUENCE.fetch_max(last, Ordering::Relaxed);
}

/// Makes `disk`, which is on the device `on`, and the partitions of its GPT
/// available as block devices, named as Linux names disks of its `kind`, in
/// the order they arrive, unless the last kernel had it.
pub fn add_disk(on: &Arc<Device>, kind: Kind, disk: Disk) {
    if let Some((found, named)) = known::name(on, kind, disk) {
        introduce(found, named);
    }
}

fn introduce(found: known::Found, mut named: known::Named) {
    let known::Found {
        on,
        kind,
        mut disk,
        is_probed,
    } = found;
    if let Some(left) = settings::take(&on, &disk) {
        disk.set_read_ahead(left.read_ahead / PAGE_SECTORS);
        named.protect(&left);
    }
    let Identity {
        name,
        mut numbers,
        index,
    } = named.identity;
    disk.name = name;
    disk.index = index;
    disk.origin = Some(Origin { kind, is_probed });
    disk.sequence = next_sequence();
    let whole = whole_disk(disk, numbers.of(0));
    whole.protect(named.is_protected);
    let disk = &whole.disk;
    kprintln!(
        "Epitaph disk {} sectors={} sector_size={} read_only={} flush={} fua={} discard={} write_zeroes={}",
        disk.name,
        disk.sectors,
        disk.sector_size,
        disk.features().read_only,
        disk.features().flush,
        disk.features().fua,
        disk.features().discard,
        disk.features().write_zeroes,
    );
    let partitions = if kind == Kind::Optical {
        Vec::new()
    } else {
        partitions(&whole, &mut numbers)
    };
    let on = publish(Some(&on), whole);
    for partition in partitions {
        let number = partition.partition.as_ref().map(|at| at.number);
        let is_protected = number.is_some_and(|it| named.protected_partitions.contains(&it));
        partition.protect(is_protected);
        publish(Some(&on), partition);
    }
    known::arrived();
}

pub(crate) fn whole_disk(disk: Disk, number: impl Into<Number>) -> Arc<BlockDevice> {
    let Number { dev, minor } = number.into();
    let disk = Arc::new(disk);
    Arc::new(BlockDevice {
        disk: disk.clone(),
        name: disk.name.clone(),
        dev,
        minor,
        start: 0,
        sectors: disk.sectors.into(),
        partition: None,
        removed: AtomicBool::new(false),
        swap: AtomicBool::new(false),
        protection: Protection::default(),
        cache: Cache::new(),
        lost: WriteErrors::default(),
        stats: None,
    })
}

/// Publishes the node before announcing it, so udev can open it at once.
pub(crate) fn publish(on: Option<&Arc<Device>>, block: Arc<BlockDevice>) -> Arc<Device> {
    DEVICES.lock().insert(
        block.dev,
        Published {
            device: block.clone(),
            links: Default::default(),
        },
    );
    crate::fs::add_block(&block);
    device::add(on, block.name.clone(), What::Block(block))
}

/// Publication and loop media changes are serialized by the caller.
/// Do the probe and all devtmpfs work outside the device registry lock.
pub(crate) fn refresh_links(device: &BlockDevice) {
    let old = {
        let mut devices = DEVICES.lock();
        let Some(entry) = devices.get_mut(&device.dev) else {
            return;
        };
        core::mem::take(&mut entry.links)
    };
    old.remove(device);
    let links = crate::fs::disk::Links::create(device);
    let mut devices = DEVICES.lock();
    match devices.get_mut(&device.dev) {
        Some(entry) => entry.links = links,
        // Withdrawn meanwhile: its links must not outlive it.
        None => {
            drop(devices);
            links.remove(device);
        }
    }
}

/// Has `device` own the links that lead to it, unless it has some: an earlier
/// kernel may have made them, and they go with the device.
pub(crate) fn find_links(device: &BlockDevice) {
    let links = crate::fs::disk::Links::found(device);
    let mut devices = DEVICES.lock();
    let entry = devices.get_mut(&device.dev);
    if let Some(entry) = entry.filter(|entry| entry.links.is_empty()) {
        entry.links = links;
    }
}

/// Serialize unplug with partition edits. An edit can have published new
/// partitions since the transport took its snapshot of the device tree.
pub(crate) fn remove_disk(disk: &Arc<Disk>) {
    let _users = disk.users.lock();
    for entry in device::all().iter().rev() {
        if matches!(&entry.what, What::Block(b) if Arc::ptr_eq(&b.disk, disk)) {
            withdraw(entry);
        }
    }
}

/// The caller holds the disk's opens while replacing its partitions.
pub(crate) fn withdraw(entry: &Arc<Device>) {
    // Nobody can do anything about an event that is too long.
    let _ = withdraw_with(entry, &[]);
}

/// [`withdraw`] with the keys `first` before the device's own in the last
/// event. Reports whether it was sent.
fn withdraw_with(entry: &Arc<Device>, first: &[String]) -> Result<(), Errno> {
    if let What::Block(block) = &entry.what {
        block.removed.store(true, Ordering::Release);
        let removed = DEVICES.lock().remove(&block.dev);
        if let Some(old) = removed {
            old.links.remove(block);
        }
        crate::fs::remove_block(block);
        crate::cgroup::io::forget(block);
    }
    device::remove_with(entry, first)
}

/// Has every disk empty its own cache, all of them at once, before the machine
/// is powered off or reset. What filesystems still hold in memory is lost, as
/// on Linux. Says which of them answered within `limit`.
pub fn flush_all(limit: Duration) -> Flushed {
    let mut disks = devices();
    // A disk made of others has no cache of its own, and one that is
    // suspended would never answer.
    disks.retain(|device| device.is_whole() && device.disk.mapped().is_none());
    flush_within(limit, disks)
}

/// The disks that answered a flush, whether or not it went well, and those
/// that did not.
#[derive(Default)]
pub struct Flushed {
    pub answered: Vec<Arc<BlockDevice>>,
    pub silent: Vec<Arc<BlockDevice>>,
}

pub(crate) fn flush_within(limit: Duration, disks: Vec<Arc<BlockDevice>>) -> Flushed {
    let deadline = time::now() + limit;
    let flushes: Vec<_> = disks
        .into_iter()
        .map(|disk| (disk.start_flush(), disk))
        .collect();
    let mut flushed = Flushed::default();
    for (flush, disk) in flushes {
        let result = match flush {
            Ok(Some(done)) => done.wait_until(deadline),
            Ok(None) => Some(Ok(())),
            Err(err) => Some(Err(err)),
        };
        match result {
            Some(Err(err)) => log!(
                Error,
                "Epitaph disk {}: the last flush failed: {err:?}",
                disk.name
            ),
            None => log!(
                Error,
                "Epitaph disk {}: gave no answer to the last flush in {} s",
                disk.name,
                limit.as_secs()
            ),
            Some(Ok(())) => {}
        }
        match result {
            Some(_) => flushed.answered.push(disk),
            None => flushed.silent.push(disk),
        }
    }
    flushed
}

/// The block device numbered `dev`.
pub fn device(dev: Dev) -> Option<Arc<BlockDevice>> {
    DEVICES.lock().get(&dev).map(|entry| entry.device.clone())
}

/// Has `look` see each disk, as a whole. All of them are locked meanwhile.
pub(crate) fn for_each_disk(look: &mut dyn FnMut(&Arc<BlockDevice>)) {
    let devices = DEVICES.lock();
    let disks = devices.values().map(|entry| &entry.device);
    disks.filter(|device| device.is_whole()).for_each(look);
}

/// The disk that `device` is a partition of, or is itself.
pub(crate) fn whole_of(device: &BlockDevice) -> Option<Arc<BlockDevice>> {
    let is_it =
        |other: &Arc<BlockDevice>| other.is_whole() && Arc::ptr_eq(&other.disk, &device.disk);
    devices().into_iter().find(is_it)
}

/// Empties the caches of `disk` and its partitions, also of what is still
/// being read, which would be old if the disk changed meanwhile. Writes go
/// through a cache, so nothing gets lost.
fn forget_pages(disk: &Arc<Disk>) {
    for device in devices() {
        if Arc::ptr_eq(&device.disk, disk) {
            device.cache.invalidate();
        }
    }
}

/// How many reads and writes the disks of the machine are done with, without
/// those that are made of others. Nothing needs to be there for this.
pub fn finished() -> [u64; 2] {
    let devices = DEVICES.lock();
    let disks = devices.values().map(|entry| &entry.device);
    let disks = disks.filter(|device| device.is_whole() && device.hardware().is_some());
    disks.fold([0; 2], |[reads, writes], disk| {
        let [read, written] = disk.stats().finished();
        [reads + read, writes + written]
    })
}

/// Whether `dev` is a whole disk that is there.
pub fn has_disk(dev: Dev) -> bool {
    let devices = DEVICES.lock();
    let entry = devices.get(&dev);
    entry.is_some_and(|entry| entry.device.is_whole())
}

/// Every block device, disks before their partitions.
pub fn devices() -> Vec<Arc<BlockDevice>> {
    DEVICES
        .lock()
        .values()
        .map(|entry| entry.device.clone())
        .collect()
}
