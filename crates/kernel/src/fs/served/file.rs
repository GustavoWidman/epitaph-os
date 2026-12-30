//! Files whose contents a server has, and changes of them that are on their
//! way there.
//!
//! What a server may still do though nobody waits for the answer is a
//! [`Span`], which others who touch the same bytes wait for.

use alloc::{sync::Arc, vec::Vec};
use core::{
    mem,
    ops::Range,
    sync::atomic::{AtomicUsize, Ordering},
};

use abi::Errno;
use vfs::{spans, Inode, Page, PageSet, WriteErrors, PAGE_SIZE};

use super::{
    data::{Data, State, DIRTY, PAGE, WRITING},
    open::OpenFile,
    part::pages_of,
    turns::wait_for_changes,
    unsaved::{Entry, Unsaved},
    WRITABLE,
};
use crate::{
    block::pages::{Lookup, Pages},
    cgroup::memory::{Account, Choice},
    fs::clock::HasPages,
    process,
};

type Result<T> = core::result::Result<T, Errno>;

/// How many requests of one file go out at a time. There can be very many, so
/// that a list of all takes memory that may be short. One of so many takes
/// less than a page.
const SPANS_AT_ONCE: usize = 64;

/// A file whose contents a server has.
pub trait Served: Inode + Sized + 'static {
    type Open: OpenFile<File = Self>;

    /// What of it is in memory, for a regular file.
    fn contents(&self) -> Option<&Arc<Data>>;

    /// [`Served::contents`], for who reads or changes them: an error if there
    /// is nobody to ask, or if it is no regular file.
    fn data(&self) -> Result<&Arc<Data>>;

    /// How many bytes the file has, those that its server does not know of
    /// yet among them.
    fn size(&self) -> u64;

    /// Bytes up to `end` were written that the server does not have.
    fn grows_to(&self, end: u64);

    /// The caller changed the contents.
    fn touched(&self);

    /// The files of its mount that have changes to be saved.
    fn unsaved(&self) -> &Unsaved<Self>;

    /// Failed writes of its mount.
    fn lost_by_mount(&self) -> &WriteErrors;

    /// The server never took the changed `pages`. Whoever waits for them does
    /// so until this returns.
    fn lost_pages(self: &Arc<Self>, _pages: Range<u64>) {}

    /// How many bytes one request may write. `None` if there is no server.
    fn write_limit(&self) -> Option<usize>;

    /// Announces a change of `range`, in bytes, to the server.
    fn begin(self: &Arc<Self>, range: Range<u64>) -> Option<Span<Self>> {
        let data = self.contents()?;
        let number = {
            let mut state = data.state.lock();
            data.asked.fetch_add(1, Ordering::Relaxed);
            state.spans.begin(range)
        };
        Some(Span {
            file: self.clone(),
            number,
            pages: 0..0,
            outcome: Err(Errno::EIO),
        })
    }

    /// Has nothing written back until the result goes. What was on its way
    /// before is the caller's to wait for.
    fn hold(&self) -> Option<Hold<'_>> {
        let data = self.contents()?;
        data.state.lock().holds += 1;
        Some(Hold(data))
    }

    /// Counts page `index` as changed, which goes to the server `through` an
    /// open file. `false` if it is not in memory, or is another than `written`.
    fn mark(
        self: &Arc<Self>,
        data: &Data,
        through: &Arc<Self::Open>,
        index: u64,
        written: Option<&Arc<Page>>,
    ) -> bool {
        let mut is_first = false;
        let is_there = data.pages.with_ready(index, |page| {
            let Some(page) = page else { return false };
            if written.is_some_and(|written| written.as_ptr() != page.as_ptr()) {
                return false;
            }
            if !data.state.lock().dirty.contains(index) {
                is_first = add_dirty(self, data, through, index);
            }
            true
        });
        if is_first {
            (self.unsaved().wake)();
        }
        is_there
    }

    /// Sends the pages that changed to the server, and does not wait for it.
    /// `false` if there was nothing to send, or not all may go now. Allocates
    /// memory.
    fn start_write_back(self: &Arc<Self>) -> bool {
        start_write_back_of(self, &(0..u64::MAX))
    }

    /// Writes the pages that changed back, and waits for the server.
    fn write_back(self: &Arc<Self>) -> Result<()> {
        self.write_back_range(0..u64::MAX)
    }

    /// [`Served::write_back`] of those that have some of the bytes of `range`,
    /// and maybe others. `ENOMEM` if some have to go again: they are not lost.
    fn write_back_range(self: &Arc<Self>, range: Range<u64>) -> Result<()> {
        let Some(data) = self.contents() else {
            return Ok(());
        };
        let pages = pages_of(range.clone());
        let went_again = || {
            let count = |count: &AtomicUsize| count.load(Ordering::Acquire);
            (count(&data.unstored), count(&data.forgotten))
        };
        // Started first, for a caller that ends and does not wait.
        self.start_write_back();
        let mut may_be_older = true;
        loop {
            let before = went_again();
            // Whether all that the caller changed and the server does not have
            // is on its way, whoever sent it. What changes again from here on
            // is not the caller's.
            let is_all = match data.has_dirty(pages.clone()) {
                true => !may_be_older && start_write_back_of(self, &pages),
                false => true,
            };
            if !is_all {
                // A page that was on its way as it was before goes once it got
                // there, and those of a file that changes its size after that.
                // One of which the server has yet to change other bytes than
                // these goes after those, so all of its bytes count here.
                data.wait_for_spans(pages.start * PAGE..pages.end.saturating_mul(PAGE))?;
                wait_for_changes(&data.calm, || (data.state.lock().holds == 0).then_some(()))?;
                may_be_older = false;
                continue;
            }
            data.wait_for_spans(range.clone())?;
            let after = went_again();
            if after == before {
                return Ok(());
            }
            // What the server had and lost again is still the caller's.
            let is_out_of_memory = after.0 != before.0 && data.has_dirty(pages.clone());
            if is_out_of_memory && !may_be_older {
                return Err(Errno::ENOMEM);
            }
        }
    }

    /// Has all changes that are not on their way yet count as lost for `error`.
    /// `false` if there are none. Waits for no server.
    fn lose_changes(self: &Arc<Self>, error: Errno) -> bool {
        let Some(data) = self.contents() else {
            return false;
        };
        if data.state.lock().dirty.is_empty() {
            return false;
        }
        drop_changed(self, data, 0..u64::MAX);
        if data.is_mapped() {
            let inode: Arc<dyn Inode> = self.clone();
            process::for_each_mm(|mm| mm.with(|space| space.file_punched(&inode, 0..u64::MAX)));
        }
        count_loss(self, data, 0..u64::MAX, error);
        true
    }

    /// Drops the pages of `range` that the server has, as it has others by
    /// now, also where they are mapped.
    fn drop_pages(self: &Arc<Self>, range: Range<u64>) {
        let Some(data) = self.contents() else {
            return;
        };
        if !data.pages.holds_any(range.clone()) {
            return;
        }
        data.pages
            .forget_unless(range.clone(), &|index| data.state.lock().keeps(index));
        if data.is_mapped() {
            let inode: Arc<dyn Inode> = self.clone();
            process::for_each_mm(|mm| mm.with(|space| space.file_punched(&inode, range.clone())));
        }
    }

    /// Drops what the pages have past `size`, where the file ends.
    fn cut(self: &Arc<Self>, size: u64) {
        let Some(data) = self.contents() else {
            return;
        };
        let gone = size.div_ceil(PAGE)..u64::MAX;
        drop_changed(self, data, gone.clone());
        self.zero_rest(size);
        if data.is_mapped() {
            let inode: Arc<dyn Inode> = self.clone();
            process::for_each_mm(|mm| mm.with(|space| space.file_truncated(&inode, gone.start)));
        }
    }

    /// Zeroes the page that `at` is in from there on.
    fn zero_rest(&self, at: u64) {
        if let Some(data) = self.contents() {
            data.zero(at..at.next_multiple_of(PAGE));
        }
    }

    /// The server zeroed `range`, in bytes, or took it away.
    fn punch(self: &Arc<Self>, range: Range<u64>) {
        let Some(data) = self.contents() else {
            return;
        };
        let whole = range.start.div_ceil(PAGE)..range.end / PAGE;
        if whole.start > whole.end {
            return data.zero(range);
        }
        data.zero(range.start..whole.start * PAGE);
        data.zero(whole.end * PAGE..range.end);
        if whole.is_empty() {
            return;
        }
        drop_changed(self, data, whole.clone());
        if data.is_mapped() {
            let inode: Arc<dyn Inode> = self.clone();
            process::for_each_mm(|mm| mm.with(|space| space.file_punched(&inode, whole.clone())));
        }
    }

    /// Has what changed written back soon, by somebody else.
    fn write_back_soon(&self) {
        if self.contents().is_some_and(|data| !data.is_clean()) {
            self.unsaved().write_soon();
        }
    }

    /// Unmaps up to `want` pages of `choice` that the server has, and returns
    /// how many.
    fn unmap_of(self: &Arc<Self>, choice: &Choice, want: usize) -> usize {
        let Some(data) = self.contents() else {
            return 0;
        };
        let unsaved = |index| data.state.lock().keeps(index);
        let first = data.pages.mapped_of(&choice.ahead(), 1, &unsaved);
        if first.is_empty() {
            return 0;
        }
        let inode: Arc<dyn Inode> = self.clone();
        let mut locked = PageSet::new();
        process::for_each_mm(|mm| mm.with(|space| space.locked_of(&inode, &mut locked)));
        let keep = |index| locked.contains(index) || unsaved(index);
        // Holding them, no other page comes to be at their addresses.
        let pages = data.pages.mapped_of(choice, want, &keep);
        if !pages.is_empty() {
            process::for_each_mm(|mm| mm.with(|space| space.unmap_file(&inode, &pages)));
        }
        pages.len()
    }

    /// Whether some page may be charged to `account` or below it; with `None`,
    /// whether there is one.
    fn has_pages_of(&self, account: Option<&Account>) -> bool {
        let data = self.contents();
        data.is_some_and(|data| data.pages.has_of(account))
    }
}

impl<F: Served> HasPages for F {
    fn pages(&self) -> &Pages {
        let data = self.contents();
        &data.expect("a file with pages is a regular one").pages
    }

    fn is_unsaved(&self, index: u64) -> bool {
        let data = self.contents();
        data.is_some_and(|data| data.state.lock().keeps(index))
    }

    fn may_be_unsaved(&self, index: u64) -> bool {
        let state = self.contents().map(|data| data.state.try_lock());
        state.is_some_and(|state| state.is_none_or(|state| state.keeps(index)))
    }
}

fn address<F>(file: &Arc<F>) -> usize {
    Arc::as_ptr(file).addr()
}

/// Takes `count` pages off those that the server does not have.
fn count_saved<F: Served>(file: &F, count: usize) {
    let unsaved = file.unsaved();
    unsaved.pages.fetch_sub(count, Ordering::Relaxed);
    if unsaved.room.is_watched() {
        unsaved.room.notify_all(WRITABLE);
    }
}

/// Counts page `index` as changed, and the file as one with changed pages.
/// Returns whether it is the first of the mount. All of it is one step for
/// who takes the page to the server or finds the file clean.
fn add_dirty<F: Served>(file: &Arc<F>, data: &Data, through: &Arc<F::Open>, index: u64) -> bool {
    let unsaved = file.unsaved();
    let mut files = unsaved.files.lock();
    let mut state = data.state.lock();
    if state.dirty.insert(index..index + 1) == 0 {
        return false;
    }
    DIRTY.fetch_add(1, Ordering::Relaxed);
    unsaved.pages.fetch_add(1, Ordering::Relaxed);
    unsaved.fresh.fetch_add(1, Ordering::Relaxed);
    let is_first = files.is_empty();
    let entry = files.entry(address(file)).or_insert_with(|| Entry {
        through: None,
        file: file.clone(),
    });
    entry.through.get_or_insert_with(|| through.clone());
    is_first
}

/// Takes `count` pages off those that changed.
fn unmark<F: Served>(file: &Arc<F>, count: usize) {
    if count > 0 {
        DIRTY.fetch_sub(count, Ordering::Relaxed);
        count_saved(&**file, count);
        let_go_if_clean(file);
    }
}

/// Lets go of the open file that changed pages go through, once there are
/// none.
pub(super) fn let_go_if_clean<F: Served>(file: &Arc<F>) {
    let Some(data) = file.contents() else { return };
    let unsaved = file.unsaved();
    // Both may be the last of their kind, and go once the locks are free.
    let _left = {
        let mut files = unsaved.files.lock();
        if !data.state.lock().is_clean() {
            return;
        }
        match unsaved.syncs.load(Ordering::Relaxed) > 0 {
            true => {
                let entry = files.get_mut(&address(file));
                (entry.and_then(|entry| entry.through.take()), None)
            }
            false => (None, files.remove(&address(file))),
        }
    };
}

/// Pieces of changed pages, each for a request, and the open file that they go
/// through.
type Taken<F> = (Arc<<F as Served>::Open>, Vec<Span<F>>);

/// Takes the changed pages from `from` on that are not on their way yet, as
/// on their way: a few pieces of up to `most`, each for a request. Leaves
/// out what the server has yet to change otherwise, as it may do so in any
/// order; the result says whether that has some of `wanted`. `None` if no
/// page changed, or if nothing is to be written back now.
fn take_dirty<F: Served>(
    file: &Arc<F>,
    data: &Data,
    from: u64,
    most: u64,
    wanted: &Range<u64>,
) -> Option<(Taken<F>, bool)> {
    let is_idle = |state: &State| state.holds > 0 || state.dirty.is_empty();
    // Most files have nothing to write, and the lock below is one for all.
    if is_idle(&data.state.lock()) {
        return None;
    }
    let through = {
        let files = file.unsaved().files.lock();
        files.get(&address(file))?.through.clone()?
    };
    let mut state = data.state.lock();
    if is_idle(&state) {
        return None;
    }
    let runs = state.dirty.runs(from..u64::MAX);
    let left = runs.flat_map(|run| spans::gaps(run.clone(), state.writing.runs(run)));
    let late = match data.asked.load(Ordering::Relaxed) {
        0 => Vec::new(),
        _ => state.spans.blocks(PAGE),
    };
    let (mut is_behind, mut is_late) = (false, false);
    let free = left.flat_map(|run| {
        for late in spans::parts_in(&late, run.clone()) {
            is_behind = true;
            is_late |= late.start < wanted.end && wanted.start < late.end;
        }
        spans::gaps(run.clone(), spans::parts_in(&late, run))
    });
    let pieces = free.flat_map(|run| spans::pieces(run, most));
    let pieces: Vec<_> = pieces.take(SPANS_AT_ONCE).collect();
    state.is_behind |= is_behind;
    let spans: Vec<Span<F>> = pieces
        .into_iter()
        .map(|pages| {
            state.dirty.remove(pages.clone());
            state.writing.insert(pages.clone());
            let bytes = pages.start * PAGE..pages.end.saturating_mul(PAGE);
            Span {
                file: file.clone(),
                number: state.spans.begin(bytes),
                pages,
                outcome: Err(Errno::EIO),
            }
        })
        .collect();
    Some(((through, spans), is_late))
}

/// [`Served::start_write_back`], whose result is about the pages of `wanted`
/// alone.
fn start_write_back_of<F: Served>(file: &Arc<F>, wanted: &Range<u64>) -> bool {
    let Some((data, limit)) = file.contents().zip(file.write_limit()) else {
        return false;
    };
    let most = (limit / PAGE_SIZE).max(1) as u64;
    let mut from = 0;
    let mut is_late = false;
    loop {
        let taken = take_dirty(file, data, from, most, wanted);
        let Some(((through, spans), has_late)) = taken else {
            return false;
        };
        is_late |= has_late;
        let is_all = spans.len() < SPANS_AT_ONCE;
        from = spans.last().map_or(from, |last| last.pages.end);
        send_spans(file, data, &through, spans);
        if is_all {
            return !is_late;
        }
    }
}

/// Sends the pages of `spans` to the server `through` an open file.
fn send_spans<F: Served>(file: &Arc<F>, data: &Data, through: &Arc<F::Open>, spans: Vec<Span<F>>) {
    let mut taken = PageSet::new();
    for span in &spans {
        taken.insert(span.pages.clone());
    }
    let count = taken.len();
    DIRTY.fetch_sub(count, Ordering::Relaxed);
    WRITING.fetch_add(count, Ordering::Relaxed);
    write_protect(file, data, &taken);
    for span in spans {
        let first = span.pages.start;
        let pages = span.pages.clone().map_while(|index| {
            match data.pages.get(index) {
                Lookup::Ready(page) => Some(page),
                // The file was cut short here.
                _ => None,
            }
        });
        through.write_pages(first, pages.collect(), span);
    }
}

/// Maps `pages` read-only in every shared mapping, so that a store to one
/// counts it as changed again.
fn write_protect<F: Served>(file: &Arc<F>, data: &Data, pages: &PageSet) {
    if data.writable_maps.load(Ordering::Acquire) == 0 {
        return;
    }
    let inode: Arc<dyn Inode> = file.clone();
    process::for_each_mm(|mm| mm.with(|space| space.write_protect_file(&inode, pages)));
}

/// Drops the pages of `range`, whether the server has them or not.
fn drop_changed<F: Served>(file: &Arc<F>, data: &Data, range: Range<u64>) {
    // In this order, as only a page that is there can change.
    data.pages.forget(range.clone());
    let count = data.state.lock().dirty.remove(range);
    unmark(file, count);
}

/// The server never gets the changed `pages`, for `error`.
fn count_loss<F: Served>(file: &Arc<F>, data: &Data, pages: Range<u64>, error: Errno) {
    data.lost.record(error);
    file.lost_by_mount().record(error);
    *data.lost_at_close.lock() = Some(error);
    data.losses.fetch_add(1, Ordering::Release);
    file.lost_pages(pages);
}

/// A change of some bytes that is on its way to the server, until this goes.
pub struct Span<F: Served> {
    file: Arc<F>,
    number: u64,
    /// The pages it takes to the server, for one that writes them back.
    pages: Range<u64>,
    outcome: Result<()>,
}

impl<F: Served> Span<F> {
    pub fn file(&self) -> &Arc<F> {
        &self.file
    }

    /// Whether the server took what it was to write.
    pub fn end(mut self, outcome: Result<()>) {
        self.outcome = outcome;
    }

    /// The server took the pages, but nobody knows how much of them, as there
    /// was no memory for its answer. They count as changed again.
    pub fn goes_again(self) {
        self.back_to_changed(|data| &data.unstored);
    }

    /// The server took the pages and lost them again before they were safe. They
    /// count as changed again, and go soon.
    pub fn was_forgotten(self) {
        let file = self.file.clone();
        self.back_to_changed(|data| &data.forgotten);
        file.unsaved().write_soon();
    }

    /// Notes that in `count`, once they do and before they are seen to have
    /// arrived.
    fn back_to_changed(mut self, count: impl FnOnce(&Data) -> &AtomicUsize) {
        self.outcome = Ok(());
        let Some(data) = self.file.contents() else {
            return;
        };
        let (mut back, mut more) = (0, 0);
        for index in self.pages.clone() {
            data.pages.with_ready(index, |page| {
                // The file was cut short here, or lost the page otherwise.
                if page.is_none() {
                    return;
                }
                let mut state = data.state.lock();
                if state.writing.remove(index..index + 1) > 0 {
                    back += 1;
                    more += state.dirty.insert(index..index + 1);
                }
            });
        }
        DIRTY.fetch_add(more, Ordering::Relaxed);
        WRITING.fetch_sub(back, Ordering::Relaxed);
        // Also wakes whoever waits for fewer, to have them written again.
        count_saved(&*self.file, back - more);
        count(data).fetch_add(1, Ordering::Release);
    }
}

impl<F: Served> Drop for Span<F> {
    fn drop(&mut self) {
        let (file, pages) = (&self.file, self.pages.clone());
        let Some(data) = file.contents() else {
            return;
        };
        let count = data.state.lock().writing.remove(pages.clone());
        if let (true, Err(err)) = (count > 0, self.outcome) {
            count_loss(file, data, pages.clone(), err);
        }
        let was_behind = {
            let mut state = data.state.lock();
            state.spans.end(self.number);
            let is_asked = pages.is_empty();
            if is_asked {
                data.asked.fetch_sub(1, Ordering::Release);
            }
            is_asked && mem::take(&mut state.is_behind)
        };
        if was_behind {
            file.unsaved().write_soon();
        }
        if count > 0 {
            WRITING.fetch_sub(count, Ordering::Relaxed);
            count_saved(&**file, count);
            let_go_if_clean(file);
        }
        if data.calm.is_watched() {
            data.calm.notify_all(WRITABLE);
        }
    }
}

/// Keeps a file from being written back while its size changes.
pub struct Hold<'a>(&'a Data);

impl Drop for Hold<'_> {
    fn drop(&mut self) {
        self.0.state.lock().holds -= 1;
        self.0.calm.notify_all(WRITABLE);
    }
}
