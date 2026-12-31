//! The page cache of a block device.
//!
//! Pages are keyed by their index on the device. A missing page is read
//! with the few after it that are missing too, in one batch the block layer
//! merges into one request. The map is split in shards by page index, so
//! readers of different places rarely meet on a lock. A shard takes pages in
//! rows of neighbours, as its map keeps them.

use alloc::{sync::Arc, vec::Vec};
use core::{
    mem,
    ops::Range,
    sync::atomic::{AtomicUsize, Ordering},
};

use abi::Errno;
use vfs::{ahead::SharedReads, Page, PAGES_PER_NODE, PAGE_SIZE};

use super::{
    pages::{Lookup, Pages},
    Batch, BlockDevice, Op, SECTOR_SIZE,
};
use crate::{
    cgroup::memory::Choice,
    mm::{self, PhysAddr, Row},
    sched,
};

const SHARDS: usize = 32;
/// Neighbouring pages that share a shard. They share a node of its map too,
/// which would take as much memory for one of them.
const ROW: u64 = PAGES_PER_NODE as u64;
/// The most pages of a filesystem's metadata read after a missing one, when
/// they are missing too.
const READAHEAD: u64 = 8;
const PAGE: u64 = PAGE_SIZE as u64;
const SECTORS_PER_PAGE: u64 = PAGE / SECTOR_SIZE;
/// Pages that the writes of one batch may take from the memory kept for the
/// kernel.
const KEPT_PAGES: usize = 32;

/// A page that a write takes its bytes from.
struct Written {
    index: u64,
    page: Arc<Page>,
    /// The cache does not hold the page, and gets it once the disk has it.
    comes: bool,
}

pub struct Cache {
    shards: [Pages; SHARDS],
    /// The shard where the next sweep goes on.
    hand: AtomicUsize,
}

impl Default for Cache {
    fn default() -> Self {
        Self::new()
    }
}

/// The physical address of the byte at `offset` in `page`.
pub fn page_address(page: &Page, offset: usize) -> u64 {
    PhysAddr::from_direct(page.as_ptr() as u64 + offset as u64).as_u64()
}

/// Sends the writes of `batch` and waits for them. The next `fsync` of the
/// disk itself hears of data that it did not take.
fn finish(device: &BlockDevice, batch: Batch<'_>) -> Result<(), Errno> {
    let written = batch.submit().wait();
    if written.is_err() {
        device.lost.record(Errno::EIO);
    }
    written
}

impl Cache {
    pub fn new() -> Cache {
        Cache {
            shards: core::array::from_fn(|_| Pages::new()),
            hand: AtomicUsize::new(0),
        }
    }

    fn shard(&self, index: u64) -> &Pages {
        &self.shards[(index / ROW) as usize % SHARDS]
    }

    /// The page at `index` of `device`, read from the disk if the cache
    /// does not hold it. Fails with `EIO` past the end of the device or
    /// when the disk fails the read of the page: one that failed together
    /// with other pages is read once more on its own.
    pub fn page(&self, device: &BlockDevice, index: u64) -> Result<Arc<Page>, Errno> {
        let ahead = device.disk.read_ahead().min(READAHEAD);
        self.page_among(device, index, index..index + 1 + ahead)
    }

    /// [`Cache::page`], which if it has to read reads the missing pages
    /// around it as well that are in `among`.
    fn page_among(
        &self,
        device: &BlockDevice,
        index: u64,
        mut among: Range<u64>,
    ) -> Result<Arc<Page>, Errno> {
        let pages = device.sectors().div_ceil(SECTORS_PER_PAGE);
        if index >= pages {
            return Err(Errno::EIO);
        }
        // Whether the last read that this one started was of its page only.
        // Only then is a failure surely this page's, so the loop goes on
        // until it is. Each reader of a bad sector may so wait for the tries
        // of the others, one after another, but none reports the failure of
        // a page beside its own.
        let mut alone = false;
        loop {
            let slot = match self.shard(index).get(index) {
                Lookup::Absent => {
                    let is_missing = |at: &u64| matches!(self.shard(*at).get(*at), Lookup::Absent);
                    let before = (among.start..index).rev().take_while(is_missing).count();
                    let around = index - before as u64..among.end.clamp(index + 1, pages);
                    alone = around.end - around.start == 1;
                    self.load(device, index, around)?
                }
                slot => slot,
            };
            let (page, done) = match slot {
                Lookup::Ready(page) => return Ok(page),
                Lookup::Loading(page, done) => (page, done),
                // Somebody else reads one of those before it.
                Lookup::Absent => {
                    among = index..index + 1;
                    continue;
                }
            };
            match self.shard(index).wait(index, page, &done) {
                Err(Errno::EIO) if !alone => among = index..index + 1,
                result => return result,
            }
        }
    }

    /// [`Cache::page`] of a filesystem that would soon read the rest of
    /// `among` too. That stays within the disk's window.
    pub fn page_with(
        &self,
        device: &BlockDevice,
        index: u64,
        among: Range<u64>,
    ) -> Result<Arc<Page>, Errno> {
        if let Lookup::Ready(page) = self.shard(index).get(index) {
            return Ok(page);
        }
        let window = 1 << device.disk.read_ahead().max(1).ilog2();
        let start = index & !(window - 1);
        let among = among.start.max(start)..among.end.min(start + window);
        self.page_among(device, index, among)
    }

    /// Whether the page at `index` is in memory.
    pub fn has(&self, index: u64) -> bool {
        matches!(self.shard(index).get(index), Lookup::Ready(_))
    }

    /// Starts reading the pages of `range` up to the first that is not
    /// missing. Returns what the slot of the one at `index` holds then, or
    /// `Absent` if it was not reached.
    ///
    /// A filesystem reads its metadata here, also to delete the files of a
    /// program that ends for want of memory. The page at `index` therefore
    /// comes from what is kept for the kernel when nothing else is left.
    fn load(&self, device: &BlockDevice, index: u64, range: Range<u64>) -> Result<Lookup, Errno> {
        // A lookup after the read could find the slot empty, as a read that
        // failed leaves it.
        let mut first = Lookup::Absent;
        let mut batch = Batch::new(device);
        let done = batch.completion();
        let mut row = Row::default();
        for next in range.clone() {
            let sector = next * SECTORS_PER_PAGE;
            let sectors = SECTORS_PER_PAGE.min(device.sectors().saturating_sub(sector));
            if sectors == 0 {
                if next == index {
                    return Err(Errno::EIO);
                }
                break;
            }
            // The disk fills the page but past the device's end.
            let page = match sectors {
                SECTORS_PER_PAGE => row.page(next, range.end),
                _ => Page::new(),
            };
            let page = match page {
                Ok(page) => page,
                Err(_) if next == index => mm::kept_page()?,
                Err(_) => break,
            };
            let page = Arc::new(page);
            if let Err(taken) = self.shard(next).begin(next, &page, &done) {
                if next == index {
                    first = taken;
                }
                break;
            }
            // It has a page more, or more of this one, since the look above:
            // what comes of that is not for others to find.
            if sectors < SECTORS_PER_PAGE && sector + sectors != device.sectors() {
                self.shard(next).abandon(next, &done);
                break;
            }
            #[cfg(feature = "handover")]
            mm::taken::give_to_cache();
            if let Err(err) =
                batch.page(Op::Read, sector, &page, 0, (sectors * SECTOR_SIZE) as usize)
            {
                self.shard(next).abandon(next, &done);
                if next == index {
                    return Err(err);
                }
                break;
            }
            if next == index {
                first = Lookup::Loading(page, done.clone());
            }
        }
        batch.submit();
        Ok(first)
    }

    /// Copies device bytes from `offset` into `buf`.
    pub fn read(&self, device: &BlockDevice, offset: u64, buf: &mut [u8]) -> Result<(), Errno> {
        self.copy(offset, buf, |index| self.page(device, index))
    }

    /// [`Cache::read`] for a program that has read as `reads` says, which
    /// may be going through the device in order.
    pub fn read_on(
        &self,
        device: &BlockDevice,
        offset: u64,
        buf: &mut [u8],
        reads: &SharedReads,
    ) -> Result<(), Errno> {
        if buf.is_empty() {
            return Ok(());
        }
        let (first, last) = (offset / PAGE, (offset + buf.len() as u64 - 1) / PAGE);
        let most = device.disk.read_ahead();
        let (wanted, ahead) = reads.plan(first, last, most);
        if let Some(ahead) = ahead {
            let end = ahead.end.min(device.sectors().div_ceil(SECTORS_PER_PAGE));
            // Without its first page missing there is nothing to read.
            if ahead.start < end && !self.has(ahead.start) {
                // A page read ahead that fails fails its own reader later.
                let _ = self.load(device, ahead.start, ahead.start..end);
            }
        }
        self.copy(offset, buf, |index| {
            self.page_among(device, index, index..wanted.end)
        })
    }

    fn copy(
        &self,
        offset: u64,
        buf: &mut [u8],
        page: impl Fn(u64) -> Result<Arc<Page>, Errno>,
    ) -> Result<(), Errno> {
        let mut done = 0;
        while done < buf.len() {
            let at = offset + done as u64;
            let (index, within) = (at / PAGE, (at % PAGE) as usize);
            let len = (PAGE_SIZE - within).min(buf.len() - done);
            let page = page(index)?;
            page.read(within, &mut buf[done..done + len]);
            done += len;
        }
        Ok(())
    }

    /// Writes `data` to the device at `offset` through the cache, and
    /// returns once the disk has every logical block it touched.
    pub fn write(&self, device: &BlockDevice, offset: u64, data: &[u8]) -> Result<(), Errno> {
        if !device.takes_writes() {
            return Err(Errno::EROFS);
        }
        offset
            .checked_add(data.len() as u64)
            .filter(|&end| end <= device.bytes())
            .ok_or(Errno::ENOSPC)?;
        let mut pages = Vec::new();
        let result = self.write_range(device, offset, data, &mut pages);
        self.settle(&mut pages, &result);
        result
    }

    /// Does [`Cache::write`], for bytes that lie on the device, and adds each
    /// page it writes from to `pages`.
    fn write_range(
        &self,
        device: &BlockDevice,
        offset: u64,
        data: &[u8],
        pages: &mut Vec<Written>,
    ) -> Result<(), Errno> {
        let end = offset + data.len() as u64;
        let block = u64::from(device.disk.logical());
        let mut batch = Batch::new(device);
        let mut at = offset;
        while at < end {
            let (index, within) = (at / PAGE, (at % PAGE) as usize);
            let len = (PAGE_SIZE - within).min((end - at) as usize);
            let page = self.page(device, index)?;
            pages.push(Written {
                index,
                page: page.clone(),
                comes: false,
            });
            let from = (at - offset) as usize;
            store(&page, within, &data[from..from + len]);
            // The whole logical blocks the bytes fall in.
            let first = within as u64 / block * block;
            let last = ((within + len) as u64).div_ceil(block) * block;
            batch.page(
                Op::Write,
                (index * PAGE + first) / SECTOR_SIZE,
                &page,
                first as usize,
                (last - first) as usize,
            )?;
            at += len as u64;
        }
        finish(device, batch)
    }

    /// Writes each `(offset, bytes)` of `writes`, whole pages or whole
    /// logical blocks of one, and returns once the disk has them all. A page
    /// the cache holds takes the new bytes and is written from; any other is
    /// written from a page of its own and stays out of the cache, so a
    /// journal written once and never read costs no cache.
    ///
    /// It is for what a filesystem keeps for everybody, so it counts for no
    /// control group.
    pub fn write_many(&self, device: &BlockDevice, writes: &[(u64, &[u8])]) -> Result<(), Errno> {
        self.write_batches(|| Batch::new(device).paid_by(0), device, writes, false)
    }

    /// Writes as [`Cache::write_many`] does, and leaves the whole pages that
    /// it writes in the cache, for writes that are read again. They are the
    /// first to go when memory is short, as nobody has used them yet. A page
    /// written while memory is short stays out.
    pub fn write_kept(&self, device: &BlockDevice, writes: &[(u64, &[u8])]) -> Result<(), Errno> {
        self.write_batches(|| Batch::new(device).paid_by(0), device, writes, true)
    }

    /// Writes as [`Cache::write_many`] does, and returns once these writes,
    /// and no others, are on stable storage.
    pub fn write_durable(
        &self,
        device: &BlockDevice,
        writes: &[(u64, &[u8])],
    ) -> Result<(), Errno> {
        if device.disk.features().fua {
            let batch = || Batch::new(device).paid_by(0).write_through();
            return self.write_batches(batch, device, writes, false);
        }
        self.write_many(device, writes)?;
        device.flush()
    }

    /// Leaves in the cache only what the disk has, once the writes from
    /// `pages` are over with `result`.
    ///
    /// A page that was written from while the cache did not hold it may be
    /// there by now, read by somebody who wanted it or one before it, with what
    /// the disk had before the write. The same goes for a page that the cache
    /// held and lost to such a write of another part of it. After a write that
    /// failed, nobody knows what the disk has. A read that is still on its way
    /// is dropped too: who waits for it began before the write was over, and
    /// who comes now starts another.
    fn settle(&self, pages: &mut Vec<Written>, result: &Result<(), Errno>) {
        for Written { index, page, comes } in pages.drain(..) {
            match result {
                Ok(()) if comes => self.shard(index).offer(index, &page),
                Ok(()) => self.shard(index).keep_only(index, Some(&page)),
                Err(_) => self.shard(index).keep_only(index, None),
            }
        }
    }

    /// Does `writes` in batches of `batch`, for [`Cache::write_many`], or if
    /// `keeps` for [`Cache::write_kept`].
    fn write_batches<'a>(
        &self,
        batch: impl Fn() -> Batch<'a>,
        device: &BlockDevice,
        writes: &[(u64, &[u8])],
        keeps: bool,
    ) -> Result<(), Errno> {
        if !device.takes_writes() {
            return Err(Errno::EROFS);
        }
        let mut pages = Vec::with_capacity(writes.len());
        let result = self.write_all(batch, device, writes, keeps, &mut pages);
        self.settle(&mut pages, &result);
        result
    }

    /// Does `writes` in one batch of `batch`, or in more of them when memory
    /// is short: [`KEPT_PAGES`] serve one batch after the other then. `pages`
    /// has those that the last batch wrote from. No write is on its way any
    /// more when it returns.
    fn write_all<'a>(
        &self,
        batch: impl Fn() -> Batch<'a>,
        device: &BlockDevice,
        writes: &[(u64, &[u8])],
        keeps: bool,
        pages: &mut Vec<Written>,
    ) -> Result<(), Errno> {
        let block = u64::from(device.disk.logical());
        let mut writing = batch();
        let mut kept = 0;
        for &(offset, data) in writes {
            // A checkpoint may bring a whole journal.
            sched::reschedule_if_needed();
            let (index, within) = (offset / PAGE, (offset % PAGE) as usize);
            if within + data.len() > PAGE_SIZE
                || !(offset | data.len() as u64).is_multiple_of(block)
                || offset + data.len() as u64 > device.bytes()
            {
                return Err(Errno::EINVAL);
            }
            let mut comes = false;
            let page = match self.shard(index).get(index) {
                Lookup::Ready(page) => page,
                Lookup::Loading(page, done) => self.shard(index).wait(index, page, &done)?,
                Lookup::Absent => {
                    let page = Page::uninit();
                    // The memory kept for the kernel goes back at once.
                    comes = keeps && page.is_ok() && data.len() == PAGE_SIZE;
                    let page = match page {
                        Err(_) if kept < KEPT_PAGES => {
                            kept += 1;
                            mm::kept_page()
                        }
                        page => page,
                    };
                    Arc::new(match page {
                        Ok(page) => page,
                        // The pages of the writes so far serve again.
                        Err(_) => {
                            finish(device, mem::replace(&mut writing, batch()))?;
                            self.settle(pages, &Ok(()));
                            kept = 1;
                            mm::kept_page()?
                        }
                    })
                }
            };
            store(&page, within, data);
            pages.push(Written {
                index,
                page: page.clone(),
                comes,
            });
            writing.page(Op::Write, offset / SECTOR_SIZE, &page, within, data.len())?;
        }
        finish(device, writing)
    }

    /// Sweeps the cache for pages to drop under memory pressure; see
    /// [`Pages::reclaim`]. Returns how many it dropped. `choice` is one for
    /// the machine: nobody pays for these pages.
    pub fn reclaim(&self, choice: &Choice, want: usize) -> usize {
        let mut dropped = 0;
        for shard in &self.shards {
            if dropped >= want {
                break;
            }
            dropped += shard.reclaim(choice, want - dropped, &|_| false);
        }
        dropped
    }

    /// Drops up to `want` pages that no one holds or maps and that were not
    /// used since the last sweep came by, from where that ended, for as long as
    /// `visits` are left, each of which is one page looked at. Waits for no
    /// lock. `choice` is one for the machine.
    pub fn sweep_on(&self, choice: &Choice, want: usize, visits: &mut usize) -> usize {
        let mut dropped = 0;
        let mut at = self.hand.load(Ordering::Relaxed);
        for _ in 0..=SHARDS {
            let mut is_over = false;
            while !is_over && dropped < want && *visits > 0 {
                let gone;
                (gone, is_over) =
                    self.shards[at].sweep_on(choice, want - dropped, visits, &|_| false);
                dropped += gone;
            }
            if !is_over {
                break;
            }
            at = (at + 1) % SHARDS;
        }
        self.hand.store(at, Ordering::Relaxed);
        dropped
    }

    /// Discards even pages held by readers when the medium changes.
    pub(super) fn invalidate(&self) {
        self.forget(0..u64::MAX);
    }

    /// Drops the pages nobody else holds, as `BLKFLSBUF` and
    /// `drop_caches` do. Returns how many it dropped.
    pub fn drop_unused(&self) -> usize {
        self.shards.iter().map(Pages::drop_unused).sum()
    }

    /// Drops cached pages in `range`, so the next read goes to the disk.
    pub fn forget(&self, range: Range<u64>) {
        let rows = range.start / ROW..range.end.div_ceil(ROW);
        for row in rows.take(SHARDS) {
            self.shard(row * ROW).forget(range.clone());
        }
    }

    /// Pages the cache holds.
    pub fn len(&self) -> usize {
        self.shards.iter().map(Pages::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Copies data into a range of a cache page.
pub(crate) fn store(page: &Page, within: usize, data: &[u8]) {
    assert!(within <= PAGE_SIZE && data.len() <= PAGE_SIZE - within);
    // SAFETY: the range lies inside the page. Readers of a cached
    // page see the old bytes or the new; the filesystem keeps its
    // own readers out while it writes.
    unsafe {
        core::ptr::copy_nonoverlapping(data.as_ptr(), page.as_ptr().add(within), data.len());
    }
}
