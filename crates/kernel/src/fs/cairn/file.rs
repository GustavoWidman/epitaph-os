//! The content of files: the pages in memory, and their way from the disk
//! and back.

use alloc::{boxed::Box, sync::Arc};
use core::{ops::Range, sync::atomic::Ordering};

use abi::Errno;
use cairn::{Absent, Error, Kind, Place, Promise, Volume, SECTOR};
use vfs::{Inode, Page, PageSet, RunSink, Told, WriteAt, PAGE_SIZE};

use super::{
    super::caches::{make_room, may_be_dirty, DIRTY, WRITING},
    disk::Disk,
    node::{Node, Stamps},
    report,
    volume::Rounds,
    PAGE,
};
use crate::{
    block::{
        cache,
        pages::{self, Look, Lookup, PageList},
        Batch, Op,
    },
    cgroup::memory::{self, Choice},
    mm::{contents, PhysAddr, Row},
    process, sched,
    sync::MutexGuard,
};

const SECTORS_PER_PAGE: u64 = (PAGE_SIZE / SECTOR) as u64;
/// The most pages of a file that go to the volume together, an extent.
const RUN: u64 = cairn::MOST_STORED as u64;
/// The longest write that `statx` calls atomic.
pub(super) const UNIT: u64 = 16;
const _: () = assert!(UNIT <= RUN);
/// The most when memory is short. Still no part of the log.
const SHORT_RUN: u64 = cairn::LEAST_STORED as u64;

/// A page, and the leaves of the tree without which nobody knows where it is.
type Missing = (u64, Box<Absent>);

/// The cached pages of a file that differ from the disk.
#[derive(Default)]
pub(super) struct Unsaved {
    /// Changed since a writeback last took them.
    pub(super) dirty: PageSet,
    /// On their way to the disk, in the writeback that holds the file's
    /// writeback lock. They stay in the cache until the disk has them.
    pub(super) writing: PageSet,
    /// [`Inode::start_writing`] was asked for some of the dirty pages, and no
    /// writeback has taken them since.
    pub(super) is_asked: bool,
}

impl Unsaved {
    pub(super) fn contains(&self, index: u64) -> bool {
        self.dirty.contains(index) || self.writing.contains(index)
    }
}

/// Pages, and how many rows of consecutive ones they are.
#[derive(Default)]
pub(super) struct Rows {
    pages: PageSet,
    count: usize,
}

impl Rows {
    fn of(pages: PageSet) -> Rows {
        let count = pages.runs(0..u64::MAX).count();
        Rows { pages, count }
    }

    fn promise(&self) -> Promise {
        Promise {
            blocks: self.pages.len(),
            rows: self.count,
        }
    }

    /// How many ends of the row `run` have a page of the set beside them.
    fn neighbours(&self, run: &Range<u64>) -> usize {
        let before = run.start.checked_sub(1);
        usize::from(before.is_some_and(|index| self.pages.contains(index)))
            + usize::from(self.pages.contains(run.end))
    }

    /// Adds the pages of `other`, none of which it has.
    fn add(&mut self, other: &Rows) {
        for run in other.pages.runs(0..u64::MAX) {
            self.count = self.count + 1 - self.neighbours(&run);
            self.pages.insert(run);
        }
    }

    fn remove(&mut self, range: Range<u64>) {
        loop {
            let next = self.pages.runs(range.clone()).next();
            let Some(run) = next else {
                break;
            };
            self.count = self.count + self.neighbours(&run) - 1;
            self.pages.remove(run);
        }
    }
}

/// The dirty pages of a file that have no blocks, each with one promised.
#[derive(Default)]
pub(super) struct Promised {
    /// Of the pages in [`Unsaved::dirty`].
    dirty: Rows,
    /// Of those in [`Unsaved::writing`]. What comes beside them meanwhile is a
    /// row of its own.
    writing: Rows,
    /// Whether a write is on its way that found a promise for the first page.
    /// It marks the page dirty without another one.
    is_relied_on: bool,
}

impl Promised {
    /// Keeps the promise of the first page of a file that is an item, once a
    /// writeback has stored the page, if it is dirty again or about to be: it
    /// has no block then.
    fn keep_first(&mut self, is_dirty: bool) {
        if is_dirty || self.is_relied_on {
            let mut first = PageSet::new();
            first.insert(0..1);
            self.dirty.add(&Rows::of(first));
        }
    }

    fn has(&self, index: u64) -> bool {
        self.dirty.pages.contains(index) || self.writing.pages.contains(index)
    }

    pub(super) fn len(&self) -> usize {
        self.dirty.pages.len() + self.writing.pages.len()
    }

    fn promise(&self) -> Promise {
        self.dirty.promise().and(self.writing.promise())
    }
}

/// A file's writeback on its way to the disk, from
/// [`Node::start_write_back`]; [`Writeback::finish`] waits for it.
pub(super) struct Writeback<'a> {
    node: &'a Node,
    /// The file's writeback lock, held until the disk has the data.
    _one: MutexGuard<'a, ()>,
    /// The number of the last write of its data, if any goes out by itself.
    sent: Option<u64>,
    /// What handing the pages to the volume came to.
    result: Result<(), Errno>,
}

impl Writeback<'_> {
    /// Waits for the data. The pages of a write the disk failed count as
    /// clean, as on Linux: the file's next `fsync` says so.
    pub(super) fn finish(self) -> Result<(), Errno> {
        let written = match self.sent {
            Some(sent) => self.node.shared.writes.wait_for(sent),
            None => Ok(()),
        };
        self.node.settle(self.result.and(written))
    }
}

impl Node {
    pub(super) fn file_pages(&self) -> u64 {
        self.size().div_ceil(PAGE)
    }

    /// Marks pages dirty, of which those of `rows` were promised blocks.
    fn mark_dirty(&self, pages: Range<u64>, rows: &Rows) {
        let added = {
            let mut unsaved = self.unsaved.lock();
            if pages.start == 0 || rows.count != 0 {
                let mut promised = self.promised.lock();
                promised.is_relied_on = false;
                let old = promised.dirty.promise().and(rows.promise());
                promised.dirty.add(rows);
                let new = promised.dirty.promise();
                self.shared.volume.promise_instead(old, new);
            }
            let added = unsaved.dirty.insert(pages);
            // Before a writeback can find them and take them off again.
            DIRTY.fetch_add(added, Ordering::Relaxed);
            added
        };
        process::count_disk_write(added as u64 * PAGE, false);
        self.listed();
    }

    /// Puts the file on the filesystem's list of files to write back.
    fn listed(&self) {
        if let Some(me) = self.me.upgrade() {
            self.shared.dirty.lock().entry(self.id).or_insert(me);
        }
    }

    /// Whether the volume has the length of the file, and the time of its last
    /// write. What a write added at the end may have become a hole before a
    /// writeback, and a program may have set the time since.
    fn is_stored(&self) -> bool {
        self.times.lock().written.is_none() && self.raw.lock().size as u64 == self.size()
    }

    /// Takes the file off the list of files to write back, unless it
    /// changed meanwhile.
    fn unlisted(&self) {
        let mut listed = self.shared.dirty.lock();
        if self.unsaved.lock().dirty.is_empty() && self.is_stored() {
            listed.remove(&self.id);
        }
    }

    /// Drops the dirty marks and promises of pages cut by a truncate or hole.
    pub(super) fn forget_dirty(&self, pages: Range<u64>) {
        let gone = {
            let mut unsaved = self.unsaved.lock();
            self.change_promised(|promised| promised.dirty.remove(pages.clone()));
            unsaved.dirty.remove(pages)
        };
        DIRTY.fetch_sub(gone, Ordering::Relaxed);
        process::count_disk_write(gone as u64 * PAGE, true);
    }

    /// Ends a write that [`Node::promise`] readied and that marked nothing
    /// dirty.
    fn gave_up(&self) {
        let unsaved = self.unsaved.lock();
        self.change_promised(|promised| {
            promised.is_relied_on = false;
            if !unsaved.dirty.contains(0) {
                promised.dirty.remove(0..1);
            }
        });
    }

    /// Makes a `change` to the promised pages, and to what the volume knows of
    /// them.
    fn change_promised(&self, change: impl FnOnce(&mut Promised)) {
        let mut promised = self.promised.lock();
        let old = promised.promise();
        change(&mut promised);
        let new = promised.promise();
        self.shared.volume.promise_instead(old, new);
    }

    /// Writes the file's dirty pages and its time to the volume, and waits
    /// for a writeback another caller has in flight.
    pub(super) fn write_back(&self) -> Result<(), Errno> {
        self.start_write_back(false)
            .map_or(Ok(()), Writeback::finish)
    }

    /// Starts writing the file back as [`Node::write_back`] does: hands the
    /// dirty pages to the volume, without waiting for the disk. `None` when
    /// the file had nothing to write. With `in_pieces` the disk is flushed
    /// after each piece, as whoever else has it flushed waits for all of it.
    pub(super) fn start_write_back(&self, in_pieces: bool) -> Option<Writeback<'_>> {
        let one = self.writeback.lock();
        let pages = {
            let mut unsaved = self.unsaved.lock();
            unsaved.is_asked = false;
            if !unsaved.dirty.is_empty() {
                unsaved.writing = core::mem::take(&mut unsaved.dirty);
                let mut promised = self.promised.lock();
                promised.writing = core::mem::take(&mut promised.dirty);
            }
            unsaved.writing.clone()
        };
        if pages.is_empty() && self.is_stored() {
            self.unlisted();
            return None;
        }
        DIRTY.fetch_sub(pages.len(), Ordering::Relaxed);
        WRITING.fetch_add(pages.len(), Ordering::Relaxed);
        self.write_protect(&pages);
        let mut sent = None;
        let result = self.store(&pages, in_pieces, &mut sent);
        Some(Writeback {
            node: self,
            _one: one,
            sent,
            result,
        })
    }

    /// Hands `pages` to the volume, whose file has the size of this one and
    /// its modification time then. Says in `sent` which write to the disk is
    /// the last with data of them.
    fn store(&self, pages: &PageSet, in_pieces: bool, sent: &mut Option<u64>) -> Result<(), Errno> {
        self.shared.is_up()?;
        // What a write adds from here on is dirty again.
        let size = self.size();
        // The copies come from what is kept for the kernel when memory is
        // short. A few pages at a time get out with little of it, and then
        // the cache can let go of them.
        let mut most = match Page::uninit() {
            Ok(_) => RUN,
            Err(_) => SHORT_RUN,
        };
        let end = size.div_ceil(PAGE);
        let mut start = 0;
        while let Some(all) = pages.runs(start..end).next() {
            // What was promised blocks goes apart from the rest.
            let (all, is_promised) = {
                let promised = self.promised.lock();
                let next = promised.writing.pages.runs(all.clone()).next();
                match next {
                    Some(next) if next.start == all.start => (next, true),
                    Some(next) => (all.start..next.start, false),
                    None => (all, false),
                }
            };
            start = all.start;
            while start < all.end {
                sched::reschedule_if_needed();
                // The volume takes the checksums of this copy, as programs
                // may store to the pages meanwhile.
                let count = most.min(all.end - start);
                // As a run goes out in one piece, the first page says for whom.
                let mut payer = 0;
                let blocks = self.shared.writes.blocks(count, |index, copy| {
                    let index = start + index;
                    let Lookup::Ready(page) = self.pages.get(index) else {
                        return Err(Errno::EIO);
                    };
                    if index == start {
                        let frame = PhysAddr::new(cache::page_address(&page, 0));
                        payer = memory::io_group_of(frame);
                    }
                    let len = PAGE.min(size - index * PAGE) as usize;
                    cache::store(copy, 0, contents::bytes(&page, 0..len));
                    contents::fill(copy, len..PAGE_SIZE, |rest| rest.fill(0));
                    Ok(())
                });
                // An unlink drops the pages too.
                if blocks.is_err() && self.is_gone() {
                    return Ok(());
                }
                let blocks = blocks?;
                let run = start..start + blocks.len() as u64;
                if run.end - run.start < count {
                    most = SHORT_RUN;
                }
                start = run.end;
                let len = (size.min(run.end * PAGE) - run.start * PAGE) as usize;
                if in_pieces {
                    self.shared.writes.flush_piece();
                }
                self.shared.writes.throttle();
                // A large file alone may fill the log.
                self.shared.after_data();
                // The leaves that the volume needs for it come before the
                // lock, and so does the checkpoint. If one does not, the
                // volume says so or takes it.
                let needs_checkpoint = || {
                    let offset = (run.start * PAGE) as usize;
                    let volume = &self.shared.volume;
                    let looked =
                        volume.look(|volume| volume.needs_checkpoint(self.id, offset, len));
                    looked.unwrap_or(false)
                };
                if sched::may_wait() {
                    let _ = self.shared.save_if(needs_checkpoint);
                }
                let mut volume = self.shared.volume.write_anyway();
                if self.is_gone() {
                    return Ok(());
                }
                // Whoever sets another time holds the volume too.
                let mtime = self.times.lock().written;
                let before = self.shared.writes.sent();
                self.change_data(&mut volume, |volume| {
                    let first = run.start as usize;
                    volume.paid_by(payer, |volume| {
                        volume.store_blocks(self.id, first, &blocks, len, mtime, is_promised)
                    })
                })?;
                let after = self.shared.writes.sent();
                if after != before {
                    *sent = Some(after);
                }
                let is_item = is_promised
                    && run.start == 0
                    && matches!(volume.place(self.id, 0), Ok(Place::Inline(_)));
                drop(volume);
                if is_promised {
                    let unsaved = self.unsaved.lock();
                    let is_first_dirty = unsaved.dirty.contains(0);
                    self.change_promised(|promised| {
                        promised.writing.remove(run.clone());
                        if is_item {
                            promised.keep_first(is_first_dirty);
                        }
                    });
                }
            }
        }
        let mut volume = self.shared.volume.write_anyway();
        if self.is_gone() {
            return Ok(());
        }
        let old = volume
            .look(|volume| volume.inode(self.id))
            .map_err(report)?;
        let mtime = self.times.lock().written;
        let is_other = old.size as u64 != size;
        let lacks = |mtime| old.mtime != mtime || old.ctime < mtime;
        if is_other || mtime.is_some_and(lacks) {
            // Whole pages at the end may have left the file for a hole, or a
            // truncate failed.
            self.change_data(&mut volume, |volume| {
                if is_other {
                    volume.truncate(self.id, size as usize)?;
                }
                volume.update(self.id, |inode| {
                    inode.mtime = mtime.unwrap_or(old.mtime);
                    inode.ctime = old.ctime.max(inode.mtime);
                })
            })?;
        }
        // A write may have set a later one meanwhile.
        self.times.lock().stored(mtime);
        Ok(())
    }

    /// Whether the inode went with its last name after a writeback took the
    /// file from the list. Such a file has nothing left to write. The caller
    /// holds the volume to change it.
    fn is_gone(&self) -> bool {
        let nodes = self.shared.nodes.lock();
        let listed = nodes.get(&self.id);
        !listed.is_some_and(|node| core::ptr::eq(&**node, self))
    }

    /// Makes a `change` to the content that the volume has of the file.
    pub(super) fn change_data(
        &self,
        volume: &mut Volume<Disk>,
        change: impl FnOnce(&mut Volume<Disk>) -> cairn::Result<()>,
    ) -> Result<(), Errno> {
        let before = volume.given();
        let changed = change(volume);
        let more = volume.given().wrapping_sub(before);
        self.blocks.fetch_add(more, Ordering::Relaxed);
        self.changed(volume, true);
        changed.map_err(report)
    }

    /// Ends a writeback that came to `result`, and returns it. What it took
    /// is clean, or, when there was no room or no memory for it, dirty again
    /// for a later try. Any other failure is the next `fsync`'s to tell too.
    fn settle(&self, result: Result<(), Errno>) -> Result<(), Errno> {
        let again = matches!(result, Err(Errno::ENOSPC | Errno::ENOMEM));
        {
            let mut unsaved = self.unsaved.lock();
            let taken = core::mem::take(&mut unsaved.writing);
            let is_first_dirty = unsaved.dirty.contains(0);
            self.change_promised(|promised| {
                let left = core::mem::take(&mut promised.writing);
                if again {
                    promised.dirty.add(&left);
                } else if left.pages.contains(0) {
                    promised.keep_first(is_first_dirty);
                }
            });
            WRITING.fetch_sub(taken.len(), Ordering::Relaxed);
            if again {
                let before = unsaved.dirty.len();
                unsaved.dirty.union(&taken);
                DIRTY.fetch_add(unsaved.dirty.len() - before, Ordering::Relaxed);
            }
        }
        if result.is_err() && !again {
            self.times.lock().written = None;
            self.lost.record(Errno::EIO);
            self.shared.lost.record(Errno::EIO);
        }
        self.unlisted();
        result
    }

    /// Writes the file back and makes durable what `fsync`, or `fdatasync`
    /// with `datasync`, needs of it, for [`Inode::fsync_told`].
    pub(super) fn sync_to_disk(&self, datasync: bool, told: &Told) -> Result<(), Errno> {
        self.shared.is_up()?;
        if self.kind != Kind::File {
            // The changes of all other files, too: the NFS server relies on it.
            return self.shared.commit(None);
        }
        let written = self.write_back();
        self.lost.tell(told)?;
        written?;
        let changed = match datasync {
            true => &self.data_changed,
            false => &self.changed,
        };
        self.shared.commit(Some(changed.load(Ordering::Acquire)))
    }

    /// Maps the pages of `indexes` read-only in every shared mapping, so
    /// a store after writeback cleaned them faults and marks them dirty
    /// again.
    fn write_protect(&self, indexes: &PageSet) {
        if self.writable_maps.load(Ordering::Acquire) == 0 {
            return;
        }
        let Some(me) = self.me.upgrade() else {
            return;
        };
        let inode: Arc<dyn Inode> = me;
        process::for_each_mm(|mm| mm.with(|space| space.write_protect_file(&inode, indexes)));
    }

    /// Unmaps the pages of `range`, which have left the cache, if a program may
    /// store to them. The caller holds `io`: whoever changes the file next and
    /// then stores to it finds a page that the file has.
    fn unmap_stores(&self, range: Range<u64>) {
        if self.writable_maps.load(Ordering::Acquire) == 0 {
            return;
        }
        if let Some(me) = self.me.upgrade() {
            let inode: Arc<dyn Inode> = me;
            process::for_each_mm(|mm| {
                mm.with(|space| space.file_punched(&inode, range.clone()));
            });
        }
    }

    /// Drops up to `want` clean pages no one holds or maps. Takes no lock it
    /// would wait for.
    pub(super) fn reclaim(&self, choice: &Choice, want: usize) -> usize {
        self.pages.reclaim(choice, want, &|index| {
            self.unsaved
                .try_lock()
                .is_none_or(|unsaved| unsaved.contains(index))
        })
    }

    /// Drops up to `want` clean pages of `choice` that no one holds or maps.
    pub(super) fn reclaim_of(&self, choice: &Choice, want: usize) -> usize {
        let keep = |index| self.unsaved.lock().contains(index);
        self.pages.reclaim_of(choice, want, &keep)
    }

    /// Unmaps up to `want` clean pages of `choice` wherever they are mapped,
    /// and returns how many.
    pub(super) fn unmap_of(&self, choice: &Choice, want: usize) -> usize {
        let Some(me) = self.me.upgrade() else {
            return 0;
        };
        let unsaved = |index| self.unsaved.lock().contains(index);
        if self
            .pages
            .mapped_of(&choice.ahead(), 1, &unsaved)
            .is_empty()
        {
            return 0;
        }
        let inode: Arc<dyn Inode> = me;
        let mut locked = PageSet::new();
        process::for_each_mm(|mm| mm.with(|space| space.locked_of(&inode, &mut locked)));
        let keep = |index| locked.contains(index) || unsaved(index);
        // Holding them, no other page comes to be at their addresses.
        let pages = self.pages.mapped_of(choice, want, &keep);
        if pages.is_empty() {
            return 0;
        }
        process::for_each_mm(|mm| mm.with(|space| space.unmap_file(&inode, &pages)));
        pages.len()
    }

    /// Starts reading the pages of `range` the cache does not hold, and
    /// returns without waiting. Holes stay zero. A page whose blocks cannot
    /// be found or that there is no memory for ends the range there; that is
    /// an error only for the first page. Returns what the slot of the first
    /// page holds then, which a lookup after the read could find empty: the
    /// cache forgets a page that is not good.
    pub(super) fn load(&self, range: Range<u64>) -> Result<Lookup, Errno> {
        let range = range.start..range.end.min(self.file_pages());
        if range.is_empty() {
            return Ok(Lookup::Absent);
        }
        make_room((range.end - range.start) as usize);
        let mut first = Lookup::Absent;
        let (mut rounds, mut is_last) = (Rounds::default(), false);
        let loaded = loop {
            let mut batch = Batch::new(&self.shared.device);
            let loaded = if is_last {
                let mut volume = self.shared.volume.write_at_last();
                loop {
                    let loaded = self.load_with(&volume, &mut batch, range.clone(), &mut first);
                    let Ok(Some((index, absent))) = loaded else {
                        break loaded;
                    };
                    if let Err(err) = sched::patiently(|| volume.fetch(&absent)) {
                        break Err((index, report(err)));
                    }
                }
            } else {
                // The blocks a file loses are not used again before a
                // checkpoint, and a page that is read from one that is does
                // not have its checksum. So the lock is not held while the
                // disk reads.
                let volume = self.shared.volume.read();
                self.load_with(&volume, &mut batch, range.clone(), &mut first)
            };
            batch.submit();
            let (index, absent) = match loaded {
                Ok(Some(missing)) => missing,
                Ok(None) => break Ok(()),
                Err(err) => break Err(err),
            };
            is_last = !rounds.go_on(&absent);
            if is_last {
                continue;
            }
            // The pages before it are there or on their way. Who must not wait
            // for a page waits for this: if it only failed, nobody would have
            // the disk read the leaf, and it would fail each time.
            if let Err(err) = sched::patiently(|| self.shared.volume.fetch(&absent)) {
                break Err((index, err));
            }
        };
        match loaded {
            Err((index, err)) if index == range.start => Err(err),
            // No read stands behind a page that came from memory.
            _ if matches!(first, Lookup::Absent) => Ok(self.pages.get(range.start)),
            _ => Ok(first),
        }
    }

    /// Adds the reads for [`Node::load`] to `batch`, and puts what the slot
    /// of the first page holds in `first`. An error comes with the page it is
    /// about, and so do leaves of the tree that are not in memory.
    fn load_with(
        &self,
        volume: &Volume<Disk>,
        batch: &mut Batch<'_>,
        range: Range<u64>,
        first: &mut Lookup,
    ) -> Result<Option<Missing>, (u64, Errno)> {
        let done = batch.completion();
        let mut row = Row::default();
        let mut index = range.start;
        while index < range.end {
            // Only the first was asked for. Another that is about to go is not
            // kept for this.
            let is_there = if index != range.start {
                self.pages.holds(index)
            } else {
                match self.pages.get(index) {
                    Lookup::Absent => false,
                    held => {
                        *first = held;
                        true
                    }
                }
            };
            if is_there {
                index += 1;
                continue;
            }
            let (block, sums) = match volume.place(self.id, index as usize) {
                Err(Error::Absent(absent)) => return Ok(Some((index, absent))),
                Err(err) => return Err((index, report(err))),
                Ok(Place::Disk(block, sums)) => (block, sums),
                Ok(Place::Memory(bytes)) => {
                    self.put(index, bytes, &mut row, range.end)?;
                    index += 1;
                    continue;
                }
                Ok(Place::Inline(bytes)) => {
                    let bytes = if index == 0 { bytes } else { &[] };
                    self.put(index, bytes, &mut row, range.end)?;
                    index += 1;
                    continue;
                }
                Ok(Place::Hole(count)) => {
                    let end = range.end.min(index.saturating_add(count as u64));
                    for index in index..end {
                        self.put(index, &[], &mut row, range.end)?;
                    }
                    index = end;
                    continue;
                }
            };
            for (at, sum) in sums.iter().enumerate() {
                if index == range.end {
                    break;
                }
                let page = row.page(index, range.end).map_err(|err| (index, err))?;
                let page = Arc::new(page);
                let sum = u32::from_le_bytes(*sum);
                let begun = self.pages.begin_checked(index, &page, &done, sum);
                let is_ours = begun.is_ok();
                if index == range.start {
                    let ours = || Lookup::Loading(page.clone(), done.clone());
                    *first = begun.err().unwrap_or_else(ours);
                }
                if is_ours {
                    let sector = (u64::from(block) + at as u64) * SECTORS_PER_PAGE;
                    let added = batch.page(Op::Read, sector, &page, 0, PAGE_SIZE);
                    if let Err(err) = added {
                        self.pages.abandon(index, &done);
                        return Err((index, err));
                    }
                }
                index += 1;
            }
        }
        Ok(None)
    }

    /// Puts a page with `bytes`, and zeros after them, in the empty slot at
    /// `index`. A page that is there stays.
    fn put(&self, index: u64, bytes: &[u8], row: &mut Row, end: u64) -> Result<(), (u64, Errno)> {
        let page = row.page(index, end).map_err(|err| (index, err))?;
        contents::fill(&page, 0..PAGE_SIZE, |page| {
            page[..bytes.len()].copy_from_slice(bytes);
            page[bytes.len()..].fill(0);
        });
        self.pages.insert(index, Arc::new(page));
        Ok(())
    }

    /// The page at `index`, read with the pages of `ahead` the cache does
    /// not hold if it is missing. `ENXIO` past the end of the file. A page
    /// whose read failed together with others', or that did not have its
    /// checksum, is read again on its own, so a bad sector costs only the
    /// page it is in.
    pub(super) fn page(&self, index: u64, ahead: Range<u64>) -> Result<Arc<Page>, Errno> {
        /// The page may leave the file for a hole while it is read.
        const TRIES: usize = 4;
        let mut end = ahead.end.max(index + 1);
        let mut failed = 0;
        let mut held = self.pages.get(index);
        loop {
            held = match held {
                Lookup::Ready(page) => return Ok(page),
                Lookup::Loading(page, done) => match self.pages.wait(index, page, &done) {
                    Err(Errno::EIO) if failed < TRIES => {
                        (end, failed) = (index + 1, failed + 1);
                        self.pages.get(index)
                    }
                    Err(Errno::EIO) => {
                        log_bad_page(self, index);
                        return Err(Errno::EIO);
                    }
                    result => return result,
                },
                Lookup::Absent if index >= self.file_pages() => return Err(Errno::ENXIO),
                Lookup::Absent => memory::patiently(|| self.load(index..end))?,
            };
        }
    }

    /// What a read of `len` bytes at `offset` finds before the end of the
    /// file, once what it reads ahead is on its way: the bytes, the pages
    /// that a miss reads, and the end of its own pages.
    #[inline]
    fn start_read(&self, offset: u64, len: usize) -> Result<(usize, Range<u64>, u64), Errno> {
        self.data()?;
        let size = self.size();
        if offset >= size || len == 0 {
            return Ok((0, 0..0, 0));
        }
        let len = (len as u64).min(size - offset) as usize;
        let (first, last) = (offset / PAGE, (offset + len as u64 - 1) / PAGE);
        let most = self.shared.device.disk.read_ahead();
        let (wanted, ahead) = self.reads.lock().plan(first, last, most);
        if let Some(ahead) = ahead {
            // A page read ahead that fails fails its own reader later.
            let _ = self.load(ahead);
        }
        Ok((len, wanted, last + 1))
    }

    /// Reads up to `len` bytes at `offset`, handing `sink` each page's
    /// piece straight from the page, with no lock held.
    pub(super) fn read_pieces(
        &self,
        offset: u64,
        len: usize,
        sink: &mut dyn FnMut(&[u8]) -> Result<usize, Errno>,
    ) -> Result<usize, Errno> {
        let (len, wanted, end) = self.start_read(offset, len)?;
        let mut found = Look::default();
        let mut done = 0;
        while done < len {
            let at = offset + done as u64;
            let (index, within) = (at / PAGE, (at % PAGE) as usize);
            let chunk = (PAGE_SIZE - within).min(len - done);
            let page = match found.ready(&self.pages, index, end) {
                Some(page) => Ok(page),
                None => {
                    found = Look::default();
                    self.page(index, wanted.clone())
                }
            };
            let piece = page.and_then(|page| sink(contents::bytes(&page, within..within + chunk)));
            match piece {
                Ok(taken) => {
                    done += taken;
                    if taken < chunk {
                        break;
                    }
                }
                Err(Errno::ENXIO) if done > 0 => break,
                Err(err) if done == 0 => return Err(err),
                Err(_) => break,
            }
        }
        Ok(done)
    }

    /// Reads as [`Node::read_pieces`] does, handing `sink` the pieces of
    /// several pages at a time.
    pub(super) fn read_page_runs(
        &self,
        offset: u64,
        len: usize,
        sink: &mut RunSink<'_>,
    ) -> Result<usize, Errno> {
        let (len, wanted, end) = self.start_read(offset, len)?;
        let mut found = Look::default();
        let page = |index| match found.ready(&self.pages, index, end) {
            Some(page) => Ok(page),
            None => {
                found = Look::default();
                self.page(index, wanted.clone())
            }
        };
        pages::hand_out(offset, len, page, sink)
    }

    /// Promises a block to each page of `range` that has none and no promise
    /// yet, or fails with `ENOSPC`; writeback gives them blocks. Returns the
    /// pages it promised one, for [`Node::mark_dirty`]. The caller holds
    /// `io`.
    fn promise(&self, range: Range<u64>) -> Result<Rows, Errno> {
        // A dirty page has a block or the promise of one.
        if range.end - range.start == 1 {
            let unsaved = self.unsaved.lock();
            if unsaved.dirty.contains(range.start) {
                self.promised.lock().is_relied_on = range.start == 0;
                return Ok(Rows::default());
            }
        }
        let promised = self.shared.with_room(|volume| {
            let mut pages = self.holes(volume, range.clone())?;
            if pages.is_empty() {
                return Ok(Ok(Rows::default()));
            }
            {
                let mut promised = self.promised.lock();
                promised.is_relied_on = range.start == 0 && promised.has(0);
                for rows in [&promised.dirty, &promised.writing] {
                    for run in rows.pages.runs(range.clone()) {
                        pages.remove(run);
                    }
                }
            }
            let rows = Rows::of(pages);
            let more = rows.promise();
            Ok(match self.shared.volume.promise(volume, more) {
                true => Ok(rows),
                false => Err(more),
            })
        });
        if promised.is_err() {
            self.gave_up();
        }
        promised
    }

    /// The pages of `range` that have no blocks in the volume.
    fn holes(&self, volume: &Volume<Disk>, range: Range<u64>) -> cairn::Result<PageSet> {
        let mut holes = PageSet::new();
        let (mut index, end) = (range.start as usize, range.end as usize);
        while let Some(hole) = volume.next_hole(self.id, index, end)? {
            index = hole.end;
            holes.insert(hole.start as u64..hole.end as u64);
        }
        Ok(holes)
    }

    /// The first bytes of the file from `from` on that no hole has. More may
    /// follow them without a hole: the search looks at a limited number of
    /// places in data, so that writers get the volume in between.
    pub(super) fn data_from(&self, from: u64) -> Result<Option<Range<u64>>, Errno> {
        const PLACES: usize = 256;

        let size = self.size();
        if from >= size {
            return Ok(None);
        }
        let pages = size.div_ceil(PAGE);
        let found = self.shared.volume.look(|volume| {
            let mut index = from / PAGE;
            let mut found: Option<Range<u64>> = None;
            let mut places = 0;
            while index < pages && places < PLACES {
                let place = volume.place(self.id, index as usize)?;
                let (is_data, count) = match place {
                    Place::Inline(bytes) => (index == 0 && !bytes.is_empty(), 1),
                    Place::Hole(count) => (false, count as u64),
                    Place::Memory(_) => (true, 1),
                    Place::Disk(_, sums) => (true, sums.len() as u64),
                };
                let run = index..pages.min(index.saturating_add(count));
                index = run.end;
                let data = match is_data {
                    true => Some(run),
                    // Dirty pages count as data in holes.
                    false => {
                        let unsaved = self.unsaved.lock();
                        let sets = [&unsaved.dirty, &unsaved.writing];
                        let first = |set: &PageSet| set.runs(run.clone()).next();
                        sets.into_iter()
                            .filter_map(first)
                            .min_by_key(|range| range.start)
                    }
                };
                let Some(data) = data else {
                    match found {
                        Some(_) => break,
                        None => continue,
                    }
                };
                let start = match &found {
                    Some(found) if found.end != data.start => break,
                    Some(found) => found.start,
                    None => data.start,
                };
                found = Some(start..data.end);
                places += 1;
                if data.end < index {
                    break;
                }
            }
            Ok(found)
        })?;
        Ok(found.map(|found| from.max(found.start * PAGE)..size.min(found.end * PAGE)))
    }

    /// The page at `index` for a writer that overwrites it, or past the end:
    /// the one that is there or a new one of zeros. It does not matter
    /// whether the disk still has the old one.
    fn blank(&self, index: u64) -> Result<Arc<Page>, Errno> {
        match self.pages.get_or_zero(index) {
            Err(Errno::EIO) => self.pages.get_or_zero(index),
            page => page,
        }
    }

    /// The page with the file bytes `start..end`, which lie in one, read if
    /// it is not in the cache. `None` if there are none.
    fn page_of(&self, start: u64, end: u64) -> Result<Option<Arc<Page>>, Errno> {
        let index = start / PAGE;
        if start >= end || index >= self.file_pages() {
            return Ok(None);
        }
        self.page(index, index..index + 1).map(Some)
    }

    /// Zeroes what a mapping stored past the end of the file, at `size`, in
    /// its last page, before the file grows over it. The volume has zeros
    /// there.
    fn zero_tail(&self, size: u64) -> Result<(), Errno> {
        let end = size.next_multiple_of(PAGE);
        match size == end || !self.pages.holds_any(size / PAGE..end / PAGE) {
            true => Ok(()),
            false => {
                let page = self.page_of(size, end)?;
                zero(&page, size, end);
                Ok(())
            }
        }
    }

    /// Changes the size: the pages past a smaller one leave the cache and
    /// their blocks are freed, and the bytes of the last page past the
    /// size are zeroed, so they read as zeros if the file grows again. The
    /// caller holds `io`.
    pub(super) fn truncate(&self, size: u64) -> Result<(), Errno> {
        if size > cairn::MAX_SIZE as u64 {
            return Err(Errno::EFBIG);
        }
        let old = self.size();
        if size > old {
            self.zero_tail(old)?;
        }
        let becomes_item = 0 < size && size < PAGE && old >= PAGE;
        if size > old || becomes_item {
            self.shared.room_for_names()?;
        }
        if becomes_item && self.unsaved.lock().dirty.contains(0) {
            // The page had a block, so none was promised to it.
            self.write_back()?;
        }
        // One in flight may have the pages this cuts.
        let _writeback = self.writeback.lock();
        let end = size.next_multiple_of(PAGE);
        // Kept, so that nobody has to read it while the volume has zeros at
        // the end of it and the cache does not.
        let last = match size < old {
            true => self.page_of(size, end)?,
            false => None,
        };
        let shared = &self.shared;
        shared.truncating.fetch_add(1, Ordering::AcqRel);
        let truncated = self.truncate_parts(size, &last);
        shared.truncating.fetch_sub(1, Ordering::AcqRel);
        truncated?;
        if size < old {
            let cut = end / PAGE..u64::MAX;
            self.pages.remove(cut.clone());
            self.unmap_stores(cut.clone());
            self.forget_dirty(cut);
        }
        Ok(())
    }

    /// Has the volume give the file its `size`, of which `last` is the last
    /// page if that is cut. Others can have the volume between the parts of a
    /// large file and while the disk reads the leaves for one.
    fn truncate_parts(&self, size: u64, last: &Option<Arc<Page>>) -> Result<(), Errno> {
        let shared = &self.shared;
        let part = |is_first: bool| {
            // If the disk does not have them, the volume says so, and gives a
            // truncation up that has begun.
            let _ = shared
                .volume
                .look(|volume| volume.need_to_truncate(self.id, size as usize));
            let mut volume = match is_first {
                true => shared.to_change()?,
                false => shared.to_go_on()?,
            };
            let now = volume.now;
            let mut is_done = false;
            self.change_data(&mut volume, |volume| {
                is_done = volume.truncate_part(self.id, size as usize)?;
                if is_done {
                    volume.update(self.id, |inode| (inode.mtime, inode.ctime) = (now, now))?;
                }
                Ok(())
            })?;
            if is_done {
                zero(last, size, size.next_multiple_of(PAGE));
                self.size.store(size, Ordering::Release);
                self.stamped(&mut volume, true, Stamps::Both);
                self.times.lock().written = None;
            }
            Ok(is_done)
        };
        // The pages stay as they are if the volume cannot do it.
        let mut is_done = part(true)?;
        while !is_done {
            is_done = part(false).inspect_err(|_| self.follow_size())?;
        }
        Ok(())
    }

    /// Takes the size that the volume has for the file, which is smaller, and
    /// lets go of the pages after it, also where programs have them mapped: a
    /// system call does that only for a truncation that went well. The caller
    /// holds `io`, or nobody writes to the file.
    pub(super) fn follow_size(&self) {
        let mut volume = self.shared.volume.write_anyway();
        let id = self.id;
        let Ok((size, blocks)) =
            volume.look(|volume| Ok((volume.inode(id)?.size, volume.blocks(id)?)))
        else {
            return;
        };
        let cut = size as u64 / PAGE..u64::MAX;
        self.size.store(size as u64, Ordering::Release);
        self.blocks.store(blocks as u64, Ordering::Relaxed);
        self.changed(&mut volume, true);
        drop(volume);
        self.pages.remove(cut.clone());
        self.forget_dirty(cut);
        if let Some(me) = self.me.upgrade() {
            let inode: Arc<dyn Inode> = me;
            let pages = self.file_pages();
            process::for_each_mm(|mm| mm.with(|space| space.file_truncated(&inode, pages)));
        }
    }

    /// Makes file bytes `offset..end` a hole. The caller holds `io`.
    pub(super) fn punch(&self, offset: u64, end: u64) -> Result<(), Errno> {
        let end = end.min(self.size());
        if offset >= end {
            return Ok(());
        }
        // The hole can make two rows of promised pages out of one.
        let spare = Promise { blocks: 0, rows: 1 };
        self.shared.hold_room(spare)?;
        let punched = self.punch_with_room(offset, end);
        let nothing = Promise::default();
        self.shared.volume.promise_instead(spare, nothing);
        punched
    }

    fn punch_with_room(&self, offset: u64, end: u64) -> Result<(), Errno> {
        // One in flight may have the pages this cuts.
        let _writeback = self.writeback.lock();
        let first = offset.next_multiple_of(PAGE);
        let last = end - end % PAGE;
        let head = (offset, first.min(end));
        let tail = (last.max(first), end);
        // Kept, so that nobody has to read them while the volume has zeros
        // there and the cache does not.
        let edges = [
            (self.page_of(head.0, head.1)?, head),
            (self.page_of(tail.0, tail.1)?, tail),
        ];
        let mut volume = self.shared.to_change()?;
        // The pages stay as they are if the volume cannot do it.
        self.change_data(&mut volume, |volume| {
            volume.punch(self.id, offset as usize, (end - offset) as usize)
        })?;
        for (page, (start, end)) in &edges {
            zero(page, *start, *end);
        }
        let whole = first / PAGE..last.max(first) / PAGE;
        drop(volume);
        self.pages.remove(whole.clone());
        self.unmap_stores(whole.clone());
        self.forget_dirty(whole);
        self.modified();
        self.listed();
        Ok(())
    }

    /// Writes `len` bytes that `fill` copies in; see [`Inode::write_from`].
    /// The caller holds `io`.
    pub(super) fn write_pages(
        &self,
        at: WriteAt,
        len: usize,
        fill: &mut dyn FnMut(usize, &mut [u8]) -> vfs::Result<usize>,
    ) -> Result<(usize, u64), Errno> {
        let offset = match at {
            WriteAt::Offset(offset) => offset,
            WriteAt::End => self.size(),
        };
        if len == 0 {
            return Ok((0, offset));
        }
        let end = offset
            .checked_add(len as u64)
            .filter(|&end| end <= cairn::MAX_SIZE as u64)
            .ok_or(Errno::EFBIG)?;
        let old_size = self.size();
        if offset > old_size {
            self.zero_tail(old_size)?;
        }
        let (first, last) = (offset / PAGE, (end - 1) / PAGE);
        let mut promised = self.promise(first..last + 1)?;
        // The pages are held until they are dirty, so reclaim cannot drop
        // them in between, and filled before the size covers them, so a
        // reader never sees a page this write has not reached.
        let mut pages = PageList::with_capacity((last + 1 - first) as usize);
        let mut found = Look::default();
        let mut written = 0;
        let mut row = Row::default();
        let result = (|| {
            for index in first..=last {
                let start = index * PAGE;
                let from = offset.max(start);
                let to = end.min(start + PAGE);
                let (at, want) = ((from - offset) as usize, (to - from) as usize);
                let within = (from - start) as usize;
                let is_whole = want == PAGE_SIZE;
                let ready = found.ready(&self.pages, index, last + 1);
                if is_whole && found.is_empty(index) {
                    // A page the write covers whole is filled before it
                    // enters the cache, with no zeroes first.
                    let fresh = memory::patiently(|| row.page(index, last + 1))?;
                    let fresh = Arc::new(fresh);
                    let filled = contents::fill(&fresh, 0..PAGE_SIZE, |bytes| fill(at, bytes))?;
                    if filled < PAGE_SIZE {
                        return Ok(());
                    }
                    let page = if self.pages.insert(index, fresh.clone()) {
                        fresh
                    } else {
                        let cached = self.blank(index)?;
                        cache::store(&cached, 0, contents::bytes(&fresh, 0..PAGE_SIZE));
                        cached
                    };
                    pages.push(page);
                    written = at + want;
                    continue;
                }
                let page = if let Some(page) = ready {
                    page
                } else if is_whole || start >= old_size {
                    memory::patiently(|| self.blank(index))?
                } else {
                    self.page(index, index..last + 1)?
                };
                let range = within..within + want;
                let filled = contents::fill(&page, range, |bytes| fill(at, bytes))?.min(want);
                pages.push(page);
                written = at + filled;
                if filled < want {
                    return Ok(());
                }
            }
            Ok(())
        })();
        let end = offset + written as u64;
        // Pages past what the write reached keep no promise it made.
        let reached = if written == 0 {
            first
        } else {
            end.div_ceil(PAGE)
        };
        let old = promised.promise();
        promised.remove(reached..u64::MAX);
        let new = promised.promise();
        self.shared.volume.promise_instead(old, new);
        if written == 0 {
            self.gave_up();
            result?;
            return Err(Errno::EFAULT);
        }
        // The size first: a writeback leaves out dirty pages past it.
        self.size.fetch_max(end, Ordering::AcqRel);
        self.modified();
        self.mark_dirty(first..reached, &promised);
        Ok((written, end))
    }

    /// Writes `data`, whole pages, straight to the volume, and to the pages of
    /// it that are in the cache. Up to [`RUN`] of them make one change of the
    /// volume, so a power cut leaves all of them as they were or as they are
    /// after this. The caller holds `io`.
    ///
    /// Dirty pages go to the volume first, and no others come while the caller
    /// has `io`.
    pub(super) fn write_through(&self, offset: u64, data: &[u8]) -> Result<usize, Errno> {
        debug_assert!(offset.is_multiple_of(PAGE) && data.len().is_multiple_of(PAGE_SIZE));
        let end = offset.checked_add(data.len() as u64);
        end.filter(|&end| end <= cairn::MAX_SIZE as u64)
            .ok_or(Errno::EFBIG)?;
        self.write_back()?;
        let old_size = self.size();
        if offset > old_size {
            self.zero_tail(old_size)?;
        }
        // One in flight may have found the size before this write.
        let _writeback = self.writeback.lock();
        let mut done = 0;
        while done < data.len() {
            match self.store_through(offset + done as u64, &data[done..]) {
                Ok(stored) => done += stored,
                Err(err) if done == 0 => return Err(err),
                Err(_) => break,
            }
        }
        Ok(done)
    }

    /// Has the volume store the first part of `data` for
    /// [`Node::write_through`], and waits until the disk has what goes there
    /// by itself. Returns how many bytes that is, which are fewer than
    /// [`RUN`] pages at the end or when memory is short, but no fewer than
    /// [`UNIT`] then.
    fn store_through(&self, offset: u64, data: &[u8]) -> Result<usize, Errno> {
        let count = RUN.min(data.len() as u64 / PAGE);
        let blocks = self.shared.writes.blocks(count, |index, page| {
            let bytes = &data[index as usize * PAGE_SIZE..][..PAGE_SIZE];
            cache::store(page, 0, bytes);
            Ok(())
        })?;
        if (blocks.len() as u64) < UNIT.min(count) {
            return Err(Errno::ENOMEM);
        }
        let data = &data[..blocks.len() * PAGE_SIZE];
        let end = offset + data.len() as u64;
        let pages = offset / PAGE..end / PAGE;
        self.shared.writes.throttle();
        self.shared.after_data();
        let promised = self.promise(pages.clone())?;
        // The caller waits for the disk anyway. If this fails, the volume says
        // so or takes the checkpoint.
        let _ = self.shared.save_if(|| {
            let needs = |volume: &Volume<Disk>| {
                volume.needs_checkpoint(self.id, offset as usize, data.len())
            };
            self.shared.volume.look(needs).unwrap_or(false)
        });
        let stored = {
            let mut volume = self.shared.volume.write_anyway();
            let now = volume.now;
            let before = self.shared.writes.sent();
            let is_promised = promised.count != 0;
            let stored = self.change_data(&mut volume, |volume| {
                let first = pages.start as usize;
                volume.paid_by(process::io_group(), |volume| {
                    let time = Some(now);
                    volume.store_blocks(self.id, first, &blocks, data.len(), time, is_promised)
                })
            });
            if stored.is_ok() {
                self.stamped(&mut volume, true, Stamps::Both);
            }
            let old = promised.promise();
            self.shared.volume.promise_instead(old, Promise::default());
            self.gave_up();
            let after = self.shared.writes.sent();
            stored.map(|()| (after != before).then_some(after))
        };
        let sent = stored?;
        for (index, bytes) in pages.zip(data.chunks(PAGE_SIZE)) {
            match self.pages.get(index) {
                Lookup::Ready(page) => cache::store(&page, 0, bytes),
                // It reads what was there before.
                Lookup::Loading(..) => self.pages.remove(index..index + 1),
                // Who reads it finds what the volume has by now.
                Lookup::Absent => {}
            }
        }
        self.size.fetch_max(end, Ordering::AcqRel);
        process::count_disk_write(data.len() as u64, false);
        let written = sent.map_or(Ok(()), |sent| self.shared.writes.wait_for(sent));
        written.inspect_err(|_| {
            self.lost.record(Errno::EIO);
            self.shared.lost.record(Errno::EIO);
        })?;
        Ok(data.len())
    }

    /// Readies the page `index` for stores of a mapping.
    pub(super) fn dirty_mapped(&self, index: u64) -> Result<(), Errno> {
        let _io = self.io.write();
        if index >= self.file_pages() {
            return Err(Errno::ENXIO);
        }
        let page = self.page(index, index..index + 1)?;
        let promised = self.promise(index..index + 1)?;
        self.modified();
        self.mark_dirty(index..index + 1, &promised);
        drop(page);
        Ok(())
    }

    /// [`Inode::ready_ahead`]. A page that has a block needs no promise of
    /// one, so the first without ends the run, promised or not.
    pub(super) fn ready_stores(&self, pages: Range<u64>) -> Result<(), Errno> {
        if !may_be_dirty((pages.end - pages.start) as usize) {
            return Ok(());
        }
        let _io = self.io.write();
        let whole = self.size() / PAGE;
        let held = self.pages.ready_run(pages.start..pages.end.min(whole));
        let mut end = pages.start + held.len() as u64;
        if let Some(run) = self.unsaved.lock().writing.runs(pages.start..end).next() {
            end = run.start;
        }
        let hole = self
            .shared
            .volume
            .look(|volume| volume.next_hole(self.id, pages.start as usize, end as usize))?;
        end = hole.map_or(end, |hole| hole.start as u64);
        if pages.start < end {
            self.mark_dirty(pages.start..end, &Rows::default());
        }
        Ok(())
    }
}

/// Zeroes the file bytes `start..end` in `page`, which has them, if there is
/// one.
fn zero(page: &Option<Arc<Page>>, start: u64, end: u64) {
    if let Some(page) = page {
        let within = (start % PAGE) as usize;
        let range = within..within + (end - start) as usize;
        contents::fill(page, range, |bytes| bytes.fill(0));
    }
}

/// Says which page of which file the disk does not have as it was written.
fn log_bad_page(node: &Node, index: u64) {
    crate::log!(
        Error,
        "Epitaph cairn: cannot read page {index} of inode {} on {}",
        node.id,
        node.shared.device.name
    );
}
