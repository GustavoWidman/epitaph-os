//! The disk under a volume, as the `cairn` crate uses one.
//!
//! The crate says where the order of writes matters by flushes only. So a
//! write goes to the disk from pages that nobody changes any more, nobody
//! waits for it, and a flush waits for all writes before it first. A write or flush that fails
//! makes everything after it fail: only a fresh mount can tell what the disk
//! has.

use alloc::{collections::VecDeque, sync::Arc, vec::Vec};
use core::{
    ops::Range,
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    time::Duration,
};

use abi::Errno;
use cairn::{Device, Error, SECTOR};
use vfs::{Page, PAGE_SIZE};

use crate::{
    block::{cache, Batch, BlockDevice, Completion, Op},
    log,
    mm::{
        self, asked, contents,
        frame::{self, Purpose},
        Row,
    },
    sched::{self, WaitQueue},
    sync::SpinLock,
};

const SECTORS_PER_BLOCK: u64 = (cairn::BLOCK / SECTOR) as u64;
const _: () = assert!(cairn::BLOCK == PAGE_SIZE);

/// The most that goes to the disk in one batch.
const PIECE: usize = 1 << 20;
/// How many bytes may be on their way to the disk before a writer of data
/// waits, which does not hold the volume.
const UNDER_WAY: usize = 24 << 20;
/// How many before a write waits whoever holds the volume, and with it
/// everybody who needs the volume.
const MOST_UNDER_WAY: usize = 32 << 20;
/// How many while data goes to the places it has, in many small writes. A
/// flush waits for all of them, and a slow disk does some hundred a second.
const SCATTERED_UNDER_WAY: usize = 1 << 20;
/// How many bytes the disk gets from who writes for nobody that waits before
/// it has to make them durable. A flush covers everything that the disk has
/// taken, whoever wrote it, so an `fsync` waits for up to this much of what
/// the flusher and a checkpoint write beside it.
const UNFLUSHED: usize = 8 << 20;

/// How long to wait between two looks for the last page while another thread
/// has it.
const LOOK: Duration = Duration::from_millis(1);

/// Has every checkpoint find no memory.
#[cfg(feature = "ktest")]
pub(crate) static CHECKPOINTS_LACK_MEMORY: AtomicBool = AtomicBool::new(false);

/// The least pages that [`Writes::blocks`] gives when memory is short, unless
/// nobody wants as many. The volume takes no fewer at a time.
const LEAST: u64 = cairn::LEAST_STORED as u64;

/// A page with a block of data. The volume holds it until its place on the
/// disk has the data, which comes from this very page.
#[derive(Clone)]
pub(super) struct Block(Arc<Page>);

impl Block {
    fn with(page: Arc<Page>, data: &[u8]) -> Block {
        cache::store(&page, 0, data);
        contents::fill(&page, data.len()..PAGE_SIZE, |rest| rest.fill(0));
        Block(page)
    }
}

impl cairn::Block for Block {
    fn bytes(&self) -> &[u8] {
        contents::bytes(&self.0, 0..PAGE_SIZE)
    }

    fn copy(data: &[u8]) -> cairn::Result<Block> {
        let page = Page::uninit().map_err(|_| Error::Io)?;
        Ok(Block::with(Arc::new(page), data))
    }
}

/// A write whose pages have to stay until the disk has them.
struct Write {
    number: u64,
    done: Arc<Completion>,
    sectors: Vec<Range<u64>>,
    pages: Vec<Arc<Page>>,
}

/// The writes on their way in the order of their numbers, with some that are
/// over behind one that is not.
#[derive(Default)]
struct UnderWay {
    writes: VecDeque<Write>,
    bytes: usize,
}

/// The writes on their way to a disk.
pub(super) struct Writes {
    device: Arc<BlockDevice>,
    under_way: SpinLock<UnderWay>,
    /// How many there have been.
    sent: AtomicU64,
    /// About how many bytes went out since the last flush began.
    unflushed: AtomicUsize,
    /// The discards that a trim started last.
    discards: SpinLock<Option<Arc<Completion>>>,
    /// Where a thread with the volume waits for the one that writes a
    /// checkpoint without it.
    saving: WaitQueue,
    failed: AtomicBool,
    /// A page for a write when there is no other. It is free while nobody else
    /// refers to it.
    last: SpinLock<Arc<Page>>,
}

impl Writes {
    pub(super) fn new(device: Arc<BlockDevice>) -> Result<Arc<Writes>, Errno> {
        let last = Page::uninit().map_err(|_| Errno::ENOMEM)?;
        Ok(Arc::new(Writes {
            device,
            under_way: SpinLock::new(UnderWay::default()),
            sent: AtomicU64::new(0),
            unflushed: AtomicUsize::new(0),
            discards: SpinLock::new(None),
            saving: WaitQueue::new(),
            failed: AtomicBool::new(false),
            last: SpinLock::new(Arc::new(last)),
        }))
    }

    /// How many writes have gone out so far.
    pub(super) fn sent(&self) -> u64 {
        self.sent.load(Ordering::Acquire)
    }

    /// Whether a write or a flush ever failed.
    pub(super) fn failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    fn fail(&self) {
        if !self.failed.swap(true, Ordering::AcqRel) {
            log!(
                Error,
                "Epitaph cairn: writing to {} failed, so nothing more is written until it is mounted anew",
                self.device.name
            );
        }
    }

    /// Has every later write fail, as after one that failed, and waits for
    /// those under way. The caller holds the lock of the volume.
    pub(super) fn end(&self) {
        self.failed.store(true, Ordering::Release);
        let _ = self.wait_for(self.sent());
    }

    fn result(&self) -> Result<(), Errno> {
        match self.failed() {
            true => Err(Errno::EIO),
            false => Ok(()),
        }
    }

    /// Waits until the disk has taken the first `sent` writes. They are
    /// durable only after a flush.
    pub(super) fn wait_for(&self, sent: u64) -> Result<(), Errno> {
        let mine: Vec<Arc<Completion>> = {
            let under_way = self.under_way.lock();
            let mine = under_way.writes.iter();
            let mine = mine.take_while(|write| write.number <= sent);
            mine.map(|write| write.done.clone()).collect()
        };
        self.wait(mine)
    }

    /// Waits until the disk has taken every write to one of `places`.
    fn wait_for_sectors(&self, places: &[Range<u64>]) -> Result<(), Errno> {
        let meets = |write: &&Write| {
            let mut sectors = write.sectors.iter();
            sectors.any(|sectors| {
                let is_met =
                    |place: &Range<u64>| sectors.start < place.end && place.start < sectors.end;
                places.iter().any(is_met)
            })
        };
        let theirs: Vec<Arc<Completion>> = {
            let under_way = self.under_way.lock();
            let theirs = under_way.writes.iter().filter(meets);
            theirs.map(|write| write.done.clone()).collect()
        };
        self.wait(theirs)
    }

    fn wait(&self, writes: Vec<Arc<Completion>>) -> Result<(), Errno> {
        for done in writes {
            if done.wait().is_err() {
                self.fail();
            }
        }
        self.forget_finished();
        self.result()
    }

    /// Lets the pages go of the writes that are over, up to the first that is
    /// not.
    fn forget_finished(&self) {
        let mut finished = Vec::new();
        let mut under_way = self.under_way.lock();
        while let Some(write) = under_way.writes.pop_front_if(|write| write.done.is_done()) {
            under_way.bytes -= write.pages.len() * PAGE_SIZE;
            // Under the lock, so that who does not find a write here knows
            // what became of it.
            if !write.done.succeeded() {
                self.fail();
            }
            finished.push(write);
        }
        drop(under_way);
        drop(finished);
    }

    /// Makes all writes durable that went out before the call.
    pub(super) fn flush(&self) -> Result<(), Errno> {
        self.unflushed.store(0, Ordering::Relaxed);
        self.wait_for(self.sent())?;
        if self.device.flush().is_err() {
            self.fail();
        }
        self.result()
    }

    /// Waits for the discards that a trim has started, and says whether they
    /// went well. One that fails does no harm to the volume.
    fn finish_discards(&self) -> Result<(), Errno> {
        let done = self.discards.lock().clone();
        done.map_or(Ok(()), |done| done.wait())
    }

    /// [`finish_discards`](Self::finish_discards) for the trim itself, after
    /// which there are none.
    pub(super) fn end_discards(&self) -> Result<(), Errno> {
        let result = self.finish_discards();
        self.discards.lock().take();
        result
    }

    /// Waits for the oldest writes while many are under way. Who writes data
    /// calls it before it takes the lock of the volume, so that nobody waits
    /// for the disk because of that lock.
    pub(super) fn throttle(&self) {
        self.wait_below(UNDER_WAY);
    }

    /// [`throttle`](Self::throttle) for who sends data to the places it has,
    /// which nobody waits for.
    pub(super) fn throttle_scattered(&self) {
        self.flush_piece();
        self.wait_below(SCATTERED_UNDER_WAY);
    }

    /// Flushes the disk if it has [`UNFLUSHED`] bytes or more that it may keep
    /// in its cache. Who writes data that nobody waits for calls it on the
    /// way, without the lock of the volume.
    pub(super) fn flush_piece(&self) {
        if self.unflushed.load(Ordering::Relaxed) >= UNFLUSHED {
            // A failure shows in every write after it.
            let _ = self.flush();
        }
    }

    /// Waits for the oldest writes while more than `most` bytes are under way.
    fn wait_below(&self, most: usize) {
        loop {
            self.forget_finished();
            let oldest = {
                let under_way = self.under_way.lock();
                match under_way.writes.front() {
                    Some(first) if under_way.bytes > most => first.done.clone(),
                    _ => return,
                }
            };
            // Whether it went well is seen above.
            let _ = oldest.wait();
        }
    }

    /// A page for a transfer, the one of `count` at `index`. When memory is
    /// short, those of the writes under way serve again, and at last comes
    /// what is kept for the kernel: a volume that cannot write is lost to its
    /// programs.
    fn page(&self, row: &mut Row, index: u64, count: u64) -> Result<Arc<Page>, Errno> {
        let page = row.page(index, count).or_else(|_| {
            // Whether they went well is seen later.
            let _ = self.wait_for(self.sent());
            row.page(index, count).or_else(|_| mm::kept_page())
        })?;
        Ok(Arc::new(page))
    }

    /// [`page`](Self::page) for a write, which a volume does not survive
    /// without: when there is none at all, the one that is kept for that.
    ///
    /// Who has that one needs no memory for another page until its write is
    /// with the disk, as [`send`](Self::send) hands in what it has before it
    /// comes here. So it comes back once the disk is done, whatever becomes of
    /// that write, and nobody here waits for memory that somebody else is to
    /// give back.
    fn page_to_send(&self, row: &mut Row, index: u64, count: u64) -> Arc<Page> {
        if let Ok(page) = self.page(row, index, count) {
            return page;
        }
        loop {
            // Whether they went well is seen later.
            let _ = self.wait_for(self.sent());
            let mut last = self.last.lock();
            if Arc::get_mut(&mut last).is_some() {
                return last.clone();
            }
            drop(last);
            sched::sleep(LOOK);
        }
    }

    /// Pages for the volume to store, `count` of them, of which `fill` writes
    /// each as a whole. When memory is short they are fewer, but at least
    /// [`LEAST`] as long as what is kept for the kernel lasts.
    pub(super) fn blocks(
        &self,
        count: u64,
        mut fill: impl FnMut(u64, &Page) -> Result<(), Errno>,
    ) -> Result<Vec<Block>, Errno> {
        let mut row = Row::default();
        let mut blocks = Vec::with_capacity(count as usize);
        for index in 0..count {
            let page = match row.page(index, count) {
                Ok(page) => Arc::new(page),
                Err(_) if index >= LEAST => break,
                Err(_) => match self.page(&mut row, index, count) {
                    Ok(page) => page,
                    Err(err) if index == 0 => return Err(err),
                    Err(_) => break,
                },
            };
            fill(index, &page)?;
            blocks.push(Block(page));
        }
        Ok(blocks)
    }

    /// Sends `parts`, whole sectors together, to the disk from `sector` on.
    /// When memory is short, some of it goes out first and gives its pages to
    /// the next.
    fn send(&self, sector: u64, parts: &[&[u8]]) -> Result<(), Errno> {
        let len: usize = parts.iter().map(|part| part.len()).sum();
        let count = len.div_ceil(PAGE_SIZE) as u64;
        let mut parts = parts.iter();
        let mut part: &[u8] = &[];
        let mut row = Row::default();
        // What the volume writes of its own is for everybody.
        let batch_of_none = || Batch::new(&self.device).paid_by(0);
        let mut batch = batch_of_none();
        let mut pages = Vec::with_capacity(count as usize);
        // Where the pages of the batch start.
        let mut start = sector;
        for index in 0..count {
            let at = sector + index * (PAGE_SIZE / SECTOR) as u64;
            let page = match row.page(index, count) {
                Ok(page) => Arc::new(page),
                Err(_) => {
                    if !pages.is_empty() {
                        let part = core::mem::replace(&mut batch, batch_of_none());
                        self.submit(part, Some(start..at), core::mem::take(&mut pages));
                        start = at;
                    }
                    self.page_to_send(&mut row, index, count)
                }
            };
            let size = PAGE_SIZE.min(len - index as usize * PAGE_SIZE);
            let mut done = 0;
            while done < size {
                if part.is_empty() {
                    part = parts.next().expect("they have `len` bytes");
                }
                let (bytes, rest) = part.split_at(part.len().min(size - done));
                cache::store(&page, done, bytes);
                done += bytes.len();
                part = rest;
            }
            batch.page(Op::Write, at, &page, 0, size)?;
            pages.push(page);
        }
        let end = sector + (len / SECTOR) as u64;
        self.submit(batch, Some(start..end), pages);
        Ok(())
    }

    /// Sends `batch`, which writes `pages` to `sectors`, to the disk.
    fn submit(
        &self,
        batch: Batch<'_>,
        sectors: impl IntoIterator<Item = Range<u64>>,
        pages: Vec<Arc<Page>>,
    ) {
        let mut under_way = self.under_way.lock();
        let number = self.sent.fetch_add(1, Ordering::AcqRel) + 1;
        let bytes = pages.len() * PAGE_SIZE;
        under_way.bytes += bytes;
        self.unflushed.fetch_add(bytes, Ordering::Relaxed);
        under_way.writes.push_back(Write {
            number,
            done: batch.completion(),
            sectors: sectors.into_iter().collect(),
            pages,
        });
        drop(under_way);
        batch.submit();
    }
}

/// The disk as the volume has it, behind the lock of the volume.
pub(super) struct Disk(pub(super) Arc<Writes>);

impl Disk {
    /// Reads `places`, each from the sector that comes with it, in one batch.
    fn fetch(&self, places: &mut [(u64, &mut [u8])]) -> Result<(), Errno> {
        let sectors: Vec<Range<u64>> = places
            .iter()
            .map(|(sector, data)| *sector..sector + data.len().div_ceil(SECTOR) as u64)
            .collect();
        // If a write went wrong, so does the checksum of what is read here,
        // and one elsewhere is no reason to read nothing any more.
        let _ = self.0.wait_for_sectors(&sectors);
        let pages_of = |data: &[u8]| data.len().div_ceil(PAGE_SIZE);
        let count = places.iter().map(|(_, data)| pages_of(data)).sum();
        let mut row = Row::default();
        let mut batch = Batch::new(&self.0.device);
        let mut pages = Vec::with_capacity(count);
        for (sector, data) in places.iter() {
            for (index, bytes) in data.chunks(PAGE_SIZE).enumerate() {
                let page = self.0.page(&mut row, pages.len() as u64, count as u64)?;
                let at = sector + (index * (PAGE_SIZE / SECTOR)) as u64;
                batch.page(Op::Read, at, &page, 0, bytes.len())?;
                pages.push(page);
            }
        }
        // The disk is done with the pages after this, whatever it says.
        batch.submit().wait()?;
        let data = places
            .iter_mut()
            .flat_map(|(_, data)| data.chunks_mut(PAGE_SIZE));
        for (page, bytes) in pages.iter().zip(data) {
            page.read(0, bytes);
        }
        Ok(())
    }
}

impl Disk {
    /// Writes blocks, each to the place that comes with it, for the control group
    /// `payer`, or for none if that is 0.
    fn write_for(&self, places: Vec<(u32, Block)>, payer: u64) -> cairn::Result<()> {
        self.before_write()?;
        let mut batch = Batch::new(&self.0.device).paid_by(payer);
        let mut sectors: Vec<Range<u64>> = Vec::new();
        for (block, data) in &places {
            let at = u64::from(*block) * SECTORS_PER_BLOCK;
            let added = batch.page(Op::Write, at, &data.0, 0, PAGE_SIZE);
            added.map_err(|_| Error::Io)?;
            match sectors.last_mut() {
                Some(last) if last.end == at => last.end += SECTORS_PER_BLOCK,
                _ => sectors.push(at..at + SECTORS_PER_BLOCK),
            }
        }
        let pages = places.into_iter().map(|(_, data)| data.0).collect();
        self.0.submit(batch, sectors, pages);
        Ok(())
    }

    /// Waits while too much is under way, and fails if a write did before.
    fn before_write(&self) -> cairn::Result<()> {
        self.0.wait_below(MOST_UNDER_WAY);
        self.0.result().map_err(|_| Error::Io)
    }
}

impl Device for Disk {
    type Block = Block;

    fn blocks(&self) -> u32 {
        u32::try_from(self.0.device.bytes() / cairn::BLOCK as u64).unwrap_or(u32::MAX)
    }

    /// A large checkpoint leaves some pages for the small things that nobody
    /// can do without, its writes among them.
    fn has_memory(&mut self, bytes: usize) -> bool {
        #[cfg(feature = "ktest")]
        if CHECKPOINTS_LACK_MEMORY.load(Ordering::Relaxed) {
            return false;
        }
        bytes <= asked::PROMISED || frame::has_frames(bytes.div_ceil(PAGE_SIZE), Purpose::Contents)
    }

    fn read_sectors(&mut self, sector: u64, data: &mut [u8]) -> cairn::Result<()> {
        let pieces = data.chunks_mut(PIECE).enumerate();
        for (index, piece) in pieces {
            let at = sector + (index * (PIECE / SECTOR)) as u64;
            self.fetch(&mut [(at, piece)]).map_err(|_| Error::Io)?;
        }
        Ok(())
    }

    fn read_each(&mut self, places: &mut [(u32, &mut [u8])]) -> cairn::Result<()> {
        let most = places.iter().map(|(_, data)| data.len()).max();
        for places in places.chunks_mut(PIECE / most.unwrap_or(PIECE).clamp(1, PIECE)) {
            let sector = |block: u32| u64::from(block) * SECTORS_PER_BLOCK;
            let mut places: Vec<_> = places
                .iter_mut()
                .map(|(block, data)| (sector(*block), &mut **data))
                .collect();
            self.fetch(&mut places).map_err(|_| Error::Io)?;
        }
        Ok(())
    }

    fn write_sectors(&mut self, sector: u64, data: &[u8]) -> cairn::Result<()> {
        for (index, piece) in data.chunks(PIECE).enumerate() {
            let at = sector + (index * (PIECE / SECTOR)) as u64;
            self.write_parts(at, &[piece])?;
        }
        Ok(())
    }

    fn write_parts(&mut self, sector: u64, parts: &[&[u8]]) -> cairn::Result<()> {
        self.before_write()?;
        self.0.send(sector, parts).map_err(|_| Error::Io)
    }

    fn block(&mut self, data: &[u8]) -> cairn::Result<Block> {
        let page = self.0.page(&mut Row::default(), 0, 1);
        Ok(Block::with(page.map_err(|_| Error::Io)?, data))
    }

    fn write_blocks(&mut self, block: u32, blocks: Vec<Block>) -> cairn::Result<()> {
        self.write_each((block..).zip(blocks).collect())
    }

    fn write_each(&mut self, places: Vec<(u32, Block)>) -> cairn::Result<()> {
        self.write_for(places, 0)
    }

    fn write_data(&mut self, block: u32, blocks: Vec<Block>, payer: u64) -> cairn::Result<()> {
        self.write_for((block..).zip(blocks).collect(), payer)
    }

    fn shares(&mut self, payer: u64, bytes: usize) {
        let bytes = bytes.next_multiple_of(SECTOR) as u64;
        self.0.device.count_share(payer, bytes);
    }

    fn flush(&mut self) -> cairn::Result<()> {
        self.0.flush().map_err(|_| Error::Io)
    }

    fn discard(&mut self, runs: &[(u32, u32)]) -> cairn::Result<()> {
        self.0.result().map_err(|_| Error::Io)?;
        let sectors = |blocks: u32| u64::from(blocks) * SECTORS_PER_BLOCK;
        let runs = runs
            .iter()
            .map(|&(block, count)| (sectors(block), sectors(count)));
        let done = self.0.device.discard(runs).map_err(|_| Error::Io)?;
        *self.0.discards.lock() = Some(done);
        Ok(())
    }

    fn finish_discards(&mut self) {
        // The trim hears whether they went well.
        let _ = self.0.finish_discards();
    }

    /// The caller has the volume, so the thread it waits for must get through
    /// without that and all else that the caller may hold. It only needs the
    /// disk and memory. An allocation that finds none runs
    /// `caches::reclaim_at_once`, which passes over whatever is locked and
    /// writes nothing back.
    fn wait_until(&mut self, is_over: &dyn Fn() -> bool) {
        self.0.saving.wait_until(|| is_over().then_some(()));
    }

    fn wake(&mut self) {
        self.0.saving.wake_all();
    }
}
