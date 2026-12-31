//! What of a volume's files is in memory: the pages that programs map and that
//! reads come from.
//!
//! A write goes to the disk before it returns, and into the pages of the file
//! that are in memory. So only a store through a shared mapping leaves a page
//! that the disk does not have. It goes there with the next `fsync`, `msync` or
//! `sync`, soon after a `munmap` or a close, and after [`WRITE_INTERVAL`] in any
//! case.
//!
//! Every read of the disk into pages, every write and every change of a size is
//! one step under the mutex of the volume. So a page that is in memory has what
//! the disk has, but for what was stored to it, and one that comes from the disk
//! meanwhile has it once the mutex is free.

use alloc::{
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    ops::{Bound, Range},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use abi::Errno;
use vfs::{Page, WriteErrors, PAGE_SIZE};

use super::{errno, now, Node, Shared, Volume, MOUNTED};
use crate::{
    cgroup::memory::{Account, Choice},
    fs::{
        clock::{Clocked, Files},
        served::{pages_of, parts, Arriving, Data, OpenFile, Served, Span, Unsaved, PAGE},
    },
    mm::contents,
    sched::{self, WaitQueue},
    sync::Mutex,
    time,
};

type Result<T> = core::result::Result<T, Errno>;

/// How many bytes one request reads or writes at most.
const AT_ONCE: usize = 128 << 10;

/// How long a store to a mapping stays in memory at most before it is on its
/// way to the disk.
const WRITE_INTERVAL: Duration = Duration::from_secs(5);

/// A file whose pages come from its volume.
pub(super) struct Through(pub Arc<Node>);

impl OpenFile for Through {
    type File = Node;

    fn file(&self) -> &Arc<Node> {
        &self.0
    }

    fn read_limit(&self) -> Result<usize> {
        Ok(AT_ONCE)
    }

    fn readahead(&self) -> Result<u64> {
        Ok(AT_ONCE as u64)
    }

    fn is_congested(&self) -> bool {
        false
    }

    const LETS_GO: bool = false;

    fn read(self: &Arc<Self>, pages: Arriving, _waits: bool) -> Result<()> {
        let node = &self.0;
        let len = pages.pages.len() * PAGE_SIZE;
        let mut bytes = Vec::new();
        // Without room for all of them, one after the other.
        let piece = match bytes.try_reserve_exact(len) {
            Ok(()) => len,
            Err(_) => {
                bytes
                    .try_reserve_exact(PAGE_SIZE)
                    .map_err(|_| Errno::ENOMEM)?;
                PAGE_SIZE
            }
        };
        bytes.resize(piece, 0);
        let state = node.shared.state.lock();
        let file = node.file()?.lock();
        let mut at = pages.first * PAGE;
        for some in pages.pages.chunks(piece / PAGE_SIZE) {
            let some_bytes = &mut bytes[..some.len() * PAGE_SIZE];
            let read = match at < file.size() {
                true => state.fs.read(&file, at, some_bytes).map_err(errno)?,
                false => 0,
            };
            some_bytes[read..].fill(0);
            for (page, bytes) in some.iter().zip(some_bytes.as_chunks::<PAGE_SIZE>().0) {
                contents::fill(page, 0..PAGE_SIZE, |to| to.copy_from_slice(bytes));
            }
            at += some_bytes.len() as u64;
        }
        // Before the volume can change.
        pages.are_there();
        Ok(())
    }

    /// Waits for the disk, as nobody calls it who may not.
    fn write_pages(self: &Arc<Self>, first: u64, pages: Vec<Arc<Page>>, span: Span<Node>) {
        span.end(self.0.store(first, &pages));
    }
}

impl Served for Node {
    type Open = Through;

    fn contents(&self) -> Option<&Arc<Data>> {
        self.data.as_ref()
    }

    fn data(&self) -> Result<&Arc<Data>> {
        self.data.as_ref().ok_or(Errno::EISDIR)
    }

    fn size(&self) -> u64 {
        self.meta.lock().size
    }

    /// No write leaves anything for later that is past the end.
    fn grows_to(&self, _end: u64) {}

    fn touched(&self) {
        // The disk counts in steps of two seconds.
        let now = now() & !1;
        *self.stored.lock() = Some(now);
        let mut meta = self.meta.lock();
        meta.mtime.tv_sec = now;
        meta.ctime = meta.mtime;
    }

    fn unsaved(&self) -> &Unsaved<Node> {
        &self.shared.unsaved
    }

    fn lost_by_mount(&self) -> &WriteErrors {
        &self.shared.lost
    }

    fn write_limit(&self) -> Option<usize> {
        Some(AT_ONCE)
    }
}

impl Node {
    pub(super) fn arc(&self) -> Result<Arc<Node>> {
        self.this.upgrade().ok_or(Errno::EIO)
    }

    pub(super) fn through(&self) -> Result<Arc<Through>> {
        Ok(Arc::new(Through(self.arc()?)))
    }

    /// Writes `pages`, the first of which is page `first`, to the disk as far as
    /// the file goes, and when somebody stored to them.
    fn store(&self, first: u64, pages: &[Arc<Page>]) -> Result<()> {
        let whole = |page| contents::bytes(page, 0..PAGE_SIZE);
        let mut bytes = Vec::new();
        let has_room = bytes.try_reserve_exact(pages.len() * PAGE_SIZE).is_ok();
        let mut state = self.shared.state.lock();
        let mut file = self.file()?.lock();
        let at = first * PAGE;
        if has_room {
            pages
                .iter()
                .for_each(|page| bytes.extend_from_slice(whole(page)));
            state.fs.overwrite(&file, at, &bytes).map_err(errno)?;
        } else {
            for (page, at) in pages.iter().zip((at..).step_by(PAGE_SIZE)) {
                state.fs.overwrite(&file, at, whole(page)).map_err(errno)?;
            }
        }
        let stored = self.stored.lock().take();
        if stored.is_some() {
            let set = state.fs.setattr(&mut file, None, stored, None);
            set.map_err(errno)?;
        }
        if self.shared.opts.flush {
            state.fs.sync().map_err(errno)?;
        }
        Ok(())
    }

    /// The disk has `bytes` at `offset` of the file, which ended at `old`
    /// before. Called under the mutex of the volume, as the next two.
    pub(super) fn wrote(&self, old: u64, offset: u64, bytes: &[u8]) {
        let Some(data) = &self.data else { return };
        if offset > old {
            self.zero_rest(old);
        }
        let mut left = bytes;
        for part in parts(offset..offset + bytes.len() as u64) {
            let (new, rest) = left.split_at(part.len());
            left = rest;
            data.pages.with_ready(part.index, |page| {
                if let Some(page) = page {
                    contents::fill(page, part.within.clone(), |to| to.copy_from_slice(new));
                }
            });
        }
    }

    /// Nobody knows what the disk has of `range` after a write failed. What
    /// comes next asks it.
    pub(super) fn wrote_some(&self, range: Range<u64>) {
        if let Some(own) = self.this.upgrade() {
            own.drop_pages(pages_of(range));
        }
    }

    /// The file ends at `size` instead of `old`.
    pub(super) fn resized(&self, old: u64, size: u64) {
        match self.this.upgrade() {
            Some(own) if size < old => own.cut(size),
            _ => self.zero_rest(old),
        }
    }
}

impl Shared {
    /// The first regular file in memory after number `last`.
    fn next_node(&self, last: u64) -> Option<(u64, Arc<Node>)> {
        let files = self.files.lock();
        let mut later = files.range((Bound::Excluded(last), Bound::Unbounded));
        later.find_map(|(&number, node)| Some((number, node.upgrade()?)))
    }

    /// Calls `visit` with every regular file in memory, with no lock held, until
    /// it returns `false`.
    fn each_node(&self, mut visit: impl FnMut(&Arc<Node>) -> bool) {
        let mut last = 0;
        while let Some((number, node)) = self.next_node(last) {
            if !visit(&node) {
                return;
            }
            last = number;
        }
    }

    /// Writes what programs stored to mappings to the disk. Whoever loses
    /// something hears of it from the file.
    pub(super) fn save(&self) -> Result<()> {
        self.unsaved.sync(|node| node.write_back(), || false)
    }

    /// Whether data of a file was lost of which nobody has heard.
    pub(super) fn has_untold_loss(&self) -> bool {
        let mut is_one = false;
        self.each_node(|node| {
            let data = node.contents();
            is_one = data.is_some_and(|data| data.lost.is_untold());
            !is_one
        });
        is_one
    }
}

impl Files for Shared {
    type File = Node;

    fn next(&self, from: &mut u64, most: usize) -> (usize, Option<Arc<Node>>) {
        let mut last = from.saturating_sub(1);
        for seen in 0..most {
            // Each goes away once the lock is free, if nobody else has it.
            let Some((number, node)) = self.next_node(last) else {
                return (seen, None);
            };
            (*from, last) = (number, number);
            if node.has_pages_of(None) {
                return (seen + 1, Some(node));
            }
        }
        (most, None)
    }
}

impl Clocked for Shared {
    fn drop_mapped(
        &self,
        choice: &Choice,
        want: usize,
        visits: &mut usize,
        any: bool,
    ) -> (usize, bool) {
        self.clock.drop_mapped(self, choice, want, visits, any)
    }
}

fn volumes() -> impl Iterator<Item = Arc<Volume>> {
    let mounted: Vec<_> = {
        let mounted = MOUNTED.lock();
        mounted.iter().filter_map(Weak::upgrade).collect()
    };
    mounted.into_iter()
}

/// What the volumes have for the clock of mapped pages.
pub(in crate::fs) fn clocked() -> impl Iterator<Item = Arc<dyn Clocked>> {
    volumes().map(|volume| volume.root.shared.clone() as Arc<dyn Clocked>)
}

/// Unmaps up to about `want` pages of `choice` that the disk has, and returns
/// how many.
pub(in crate::fs) fn unmap_of(choice: &Choice, want: usize) -> usize {
    let mut unmapped = 0;
    for volume in volumes() {
        volume.root.shared.each_node(|node| {
            if node.has_pages_of(choice.account()) {
                unmapped += node.unmap_of(choice, want.saturating_sub(unmapped));
            }
            unmapped < want
        });
        if unmapped >= want {
            break;
        }
    }
    unmapped
}

/// Has every file written back that has pages charged to `account` or below it,
/// or any. Waits for no disk, as whoever has the mutex of the volume may wait for
/// memory.
pub(in crate::fs) fn write_back_of(account: Option<&Account>) {
    for volume in volumes() {
        volume.root.shared.unsaved.each(|node| {
            if node.has_pages_of(account) {
                node.write_back_soon();
            }
        });
    }
}

/// Whether the thread is there that writes what programs stored to mappings.
static IS_THERE: Mutex<bool> = Mutex::new(false);
static WAITS: WaitQueue = WaitQueue::new();
static HAS_WORK: AtomicBool = AtomicBool::new(false);

/// Has the thread there, which the first shared mapping needs.
pub(super) fn start_writer() -> Result<()> {
    let mut is_there = IS_THERE.lock();
    if !*is_there {
        sched::spawn("vfat-write", work).map_err(|_| Errno::ENOMEM)?;
        *is_there = true;
    }
    Ok(())
}

/// Has the thread look at every volume.
pub(super) fn wake_writer() {
    HAS_WORK.store(true, Ordering::Release);
    WAITS.wake_all();
}

fn work() {
    let mut write_at = None;
    loop {
        let is_time = write_at.is_some_and(|at| time::now() >= at);
        let mut is_unsaved = false;
        for volume in volumes() {
            let unsaved = &volume.root.shared.unsaved;
            if unsaved.takes_urgent() || is_time {
                unsaved.each(|node| _ = node.start_write_back());
            }
            is_unsaved |= !unsaved.is_empty();
        }
        if is_time || !is_unsaved {
            write_at = None;
        }
        if is_unsaved && write_at.is_none() {
            write_at = Some(time::now() + WRITE_INTERVAL);
        }
        let has_work = || HAS_WORK.swap(false, Ordering::AcqRel).then_some(());
        WAITS.wait_until_deadline(write_at, has_work);
    }
}
