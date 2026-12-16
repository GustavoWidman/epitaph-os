//! The page cache of a block device.
//!
//! Pages are keyed by their index on the device. A missing page is read
//! with the few after it that are missing too, in one batch the block layer
//! merges into one request. The map is split in shards by page index, so
//! readers of different pages rarely meet on a lock.

use alloc::{sync::Arc, vec::Vec};
use core::{mem, ops::Range};

use abi::Errno;
use vfs::{Page, PAGE_SIZE};

use super::{
    pages::{Lookup, Pages},
    Batch, BlockDevice, Segment, SECTOR_SIZE,
};
use crate::mm::{self, PhysAddr, Row};

const SHARDS: usize = 32;
/// Pages read after a missing page, when they are missing too.
pub const READAHEAD: u64 = 8;
const PAGE: u64 = PAGE_SIZE as u64;
const SECTORS_PER_PAGE: u64 = PAGE / SECTOR_SIZE;
/// Pages that the writes of one batch may take from the memory kept for the
/// kernel.
const KEPT_PAGES: usize = 32;

pub struct Cache {
    shards: [Pages; SHARDS],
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

impl Cache {
    pub fn new() -> Cache {
        Cache {
            shards: core::array::from_fn(|_| Pages::new()),
        }
    }

    fn shard(&self, index: u64) -> &Pages {
        &self.shards[index as usize % SHARDS]
    }

    /// The page at `index` of `device`, read from the disk if the cache
    /// does not hold it. Fails with `EIO` past the end of the device or
    /// when the disk fails the read of the page: one that failed together
    /// with other pages is read once more on its own.
    pub fn page(&self, device: &BlockDevice, index: u64) -> Result<Arc<Page>, Errno> {
        let pages = device.sectors.div_ceil(SECTORS_PER_PAGE);
        if index >= pages {
            return Err(Errno::EIO);
        }
        let mut ahead = READAHEAD;
        loop {
            let (page, done) = match self.shard(index).get(index) {
                Lookup::Ready(page) => return Ok(page),
                Lookup::Loading(page, done) => (page, done),
                Lookup::Absent => {
                    // Either this reader starts the read, or another one
                    // did meanwhile: the next look finds it loading.
                    self.load(device, index, pages.min(index + 1 + ahead))?;
                    continue;
                }
            };
            match self.shard(index).wait(index, page, &done) {
                Err(Errno::EIO) if ahead != 0 => ahead = 0,
                result => return result,
            }
        }
    }

    /// Starts reading the page at `index`, unless another reader did
    /// first, and the missing ones after it up to `end`.
    ///
    /// A filesystem reads its metadata here, also to delete the files of a
    /// program that ends for want of memory. The page at `index` therefore
    /// comes from what is kept for the kernel when nothing else is left.
    fn load(&self, device: &BlockDevice, index: u64, end: u64) -> Result<(), Errno> {
        let mut batch = Batch::new(device);
        let done = batch.completion();
        let mut row = Row::default();
        for next in index..end {
            let sector = next * SECTORS_PER_PAGE;
            let sectors = SECTORS_PER_PAGE.min(device.sectors - sector);
            // The disk fills the page but past the device's end.
            let page = match sectors {
                SECTORS_PER_PAGE => row.page(next, end),
                _ => Page::new(),
            };
            let page = match page {
                Ok(page) => page,
                Err(_) if next == index => mm::kept_page()?,
                Err(_) => break,
            };
            let page = Arc::new(page);
            if !self.shard(next).begin(next, &page, &done) {
                break;
            }
            let segment = Segment {
                phys: page_address(&page, 0),
                len: (sectors * SECTOR_SIZE) as u32,
            };
            if let Err(err) = batch.read(sector, segment) {
                self.shard(next).abandon(next, &done);
                if next == index {
                    return Err(err);
                }
                break;
            }
        }
        batch.submit();
        Ok(())
    }

    /// Copies device bytes from `offset` into `buf`.
    pub fn read(&self, device: &BlockDevice, offset: u64, buf: &mut [u8]) -> Result<(), Errno> {
        let mut done = 0;
        while done < buf.len() {
            let at = offset + done as u64;
            let (index, within) = (at / PAGE, (at % PAGE) as usize);
            let len = (PAGE_SIZE - within).min(buf.len() - done);
            let page = self.page(device, index)?;
            // SAFETY: the range lies inside the page, which the Arc keeps alive.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    page.as_ptr().add(within),
                    buf[done..].as_mut_ptr(),
                    len,
                );
            }
            done += len;
        }
        Ok(())
    }

    /// Writes `data` to the device at `offset` through the cache, and
    /// returns once the disk has every logical block it touched.
    pub fn write(&self, device: &BlockDevice, offset: u64, data: &[u8]) -> Result<(), Errno> {
        if device.read_only() {
            return Err(Errno::EROFS);
        }
        let end = offset
            .checked_add(data.len() as u64)
            .filter(|&end| end <= device.bytes())
            .ok_or(Errno::ENOSPC)?;
        let block = u64::from(device.disk.sector_size);
        let mut batch = Batch::new(device);
        let mut pages = Vec::new();
        let mut at = offset;
        while at < end {
            let (index, within) = (at / PAGE, (at % PAGE) as usize);
            let len = (PAGE_SIZE - within).min((end - at) as usize);
            let page = self.page(device, index)?;
            let from = (at - offset) as usize;
            // SAFETY: the range lies inside the page. Writers of the same
            // bytes race as they do on Linux; readers see one or the other.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    data[from..].as_ptr(),
                    page.as_ptr().add(within),
                    len,
                );
            }
            // The whole logical blocks the bytes fall in.
            let first = within as u64 / block * block;
            let last = ((within + len) as u64).div_ceil(block) * block;
            let segment = Segment {
                phys: page_address(&page, first as usize),
                len: (last - first) as u32,
            };
            batch.write((index * PAGE + first) / SECTOR_SIZE, segment)?;
            pages.push(page);
            at += len as u64;
        }
        let result = batch.submit().wait();
        drop(pages);
        result
    }

    /// Writes each `(offset, bytes)` of `writes`, whole pages or whole
    /// logical blocks of one, and returns once the disk has them all. A page
    /// the cache holds takes the new bytes and is written from; any other is
    /// written from a page of its own and stays out of the cache, so a
    /// journal written once and never read costs no cache.
    pub fn write_many(&self, device: &BlockDevice, writes: &[(u64, &[u8])]) -> Result<(), Errno> {
        self.write_batches(|| Batch::new(device), device, writes)
    }

    /// Writes as [`Cache::write_many`] does, and returns once these writes,
    /// and no others, are on stable storage.
    pub fn write_durable(
        &self,
        device: &BlockDevice,
        writes: &[(u64, &[u8])],
    ) -> Result<(), Errno> {
        if device.disk.features.fua {
            return self.write_batches(|| Batch::new(device).write_through(), device, writes);
        }
        self.write_many(device, writes)?;
        device.flush()
    }

    /// Does `writes` in one batch of `batch`, or in more of them when memory
    /// is short: [`KEPT_PAGES`] serve one batch after the other then.
    fn write_batches<'a>(
        &self,
        batch: impl Fn() -> Batch<'a>,
        device: &BlockDevice,
        writes: &[(u64, &[u8])],
    ) -> Result<(), Errno> {
        if device.read_only() {
            return Err(Errno::EROFS);
        }
        let block = u64::from(device.disk.sector_size);
        let mut writing = batch();
        let mut pages = Vec::with_capacity(writes.len());
        let mut kept = 0;
        for &(offset, data) in writes {
            let (index, within) = (offset / PAGE, (offset % PAGE) as usize);
            if within + data.len() > PAGE_SIZE
                || !(offset | data.len() as u64).is_multiple_of(block)
                || offset + data.len() as u64 > device.bytes()
            {
                return Err(Errno::EINVAL);
            }
            let page = match self.shard(index).get(index) {
                Lookup::Ready(page) => page,
                Lookup::Loading(page, done) => self.shard(index).wait(index, page, &done)?,
                Lookup::Absent => {
                    let page = match Page::uninit() {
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
                            mem::replace(&mut writing, batch()).submit().wait()?;
                            pages.clear();
                            kept = 1;
                            mm::kept_page()?
                        }
                    })
                }
            };
            // SAFETY: the range lies inside the page. Readers of a cached
            // page see the old bytes or the new; the filesystem keeps its
            // own readers out while it writes.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    data.as_ptr(),
                    page.as_ptr().add(within),
                    data.len(),
                );
            }
            let segment = Segment {
                phys: page_address(&page, within),
                len: data.len() as u32,
            };
            writing.write(offset / SECTOR_SIZE, segment)?;
            pages.push(page);
        }
        let result = writing.submit().wait();
        drop(pages);
        result
    }

    /// Sweeps the cache for pages to drop under memory pressure; see
    /// [`Pages::reclaim`]. Returns how many it dropped.
    pub fn reclaim(&self, want: usize) -> usize {
        let mut dropped = 0;
        for shard in &self.shards {
            if dropped >= want {
                break;
            }
            dropped += shard.reclaim(want - dropped, &|_| false);
        }
        dropped
    }

    /// Drops the pages nobody else holds, as `BLKFLSBUF` and
    /// `drop_caches` do. Returns how many it dropped.
    pub fn drop_unused(&self) -> usize {
        self.shards.iter().map(Pages::drop_unused).sum()
    }

    /// Drops the ready pages in `range` of page indexes, so the next read
    /// goes to the disk. Pages being read stay.
    pub fn forget(&self, range: Range<u64>) {
        for shard in &self.shards {
            shard.forget(range.clone());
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
