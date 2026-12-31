//! What the kernel keeps of the contents of a regular file: its pages, which
//! of them the server does not have yet, and what is on its way there.
//!
//! No page is locked while a server is asked. One that is being read sits in
//! its slot with the end of the read, and whoever waits for it can be killed.

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::{
    ops::Range,
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};

use abi::Errno;
use spin::Once;
use vfs::{
    ahead::{Faults, Marks, Reads},
    spans::Spans,
    Arrival, Cached, Page, PageSet, Watcher, WriteErrors, PAGE_SIZE,
};

use super::turns::{wait_for_changes, Turns};
use crate::{
    block::{
        filled::Filled,
        pages::{Lookup, Pages},
        Completion,
    },
    cgroup::memory::{self, Account, Choice},
    fs::clock::{Clock, HasPages, Table},
    mm::contents,
    poll::Head,
    process::{signal, way},
    sched,
    sync::SpinLock,
};

type Result<T> = core::result::Result<T, Errno>;

pub const PAGE: u64 = PAGE_SIZE as u64;
/// Pages of files that changed since their servers had them, and those on
/// their way there.
pub(super) static DIRTY: AtomicUsize = AtomicUsize::new(0);
pub(super) static WRITING: AtomicUsize = AtomicUsize::new(0);
/// The contents of every file, by their numbers. It is apart from the nodes, as
/// who reclaims memory for the allocator may let go of pages but of no node.
static FILES: SpinLock<BTreeMap<u64, Arc<Data>>> = SpinLock::new(BTreeMap::new());

/// Those that have pages.
fn filled() -> &'static Arc<Filled> {
    static FILLED: Once<Arc<Filled>> = Once::new();
    FILLED.call_once(Arc::default)
}

/// The files, for reclaim.
fn table() -> Table<'static, u64, Data> {
    Table {
        files: &FILES,
        filled: filled(),
    }
}

pub fn dirty_pages() -> usize {
    DIRTY.load(Ordering::Relaxed)
}

pub fn writeback_pages() -> usize {
    WRITING.load(Ordering::Relaxed)
}

/// The contents of one regular file.
pub struct Data {
    /// No other file ever has it.
    number: u64,
    pub pages: Pages,
    pub reads: SpinLock<Reads>,
    pub faults: SpinLock<(Marks, Faults)>,
    /// Held to change the contents or the size.
    pub turns: Turns,
    pub(super) state: SpinLock<State>,
    /// Announces that a span is over.
    pub(super) calm: Head,
    /// Failed writes, for `fsync`, and the last since a descriptor closed.
    pub lost: WriteErrors,
    pub lost_at_close: SpinLock<Option<Errno>>,
    /// How many writes failed.
    pub(super) losses: AtomicUsize,
    /// How often pages have to go to the server again.
    pub(super) unstored: AtomicUsize,
    /// How often the server lost some again that were not safe yet.
    pub(super) forgotten: AtomicUsize,
    /// Shared mappings that may write.
    pub(super) writable_maps: AtomicUsize,
    /// Changes on their way to the server that are no pages written back. One
    /// whose caller was killed is among them for as long as the server takes.
    pub(super) asked: AtomicUsize,
    /// Somebody mapped the file at some time.
    was_mapped: AtomicBool,
    pub runs: AtomicBool,
}

#[derive(Default)]
pub(super) struct State {
    /// Pages that changed since the server had them, all of them in memory.
    pub dirty: PageSet,
    /// Those on their way to the server, which may change again meanwhile.
    pub writing: PageSet,
    pub spans: Spans,
    /// How many callers want nothing written back now.
    pub holds: usize,
    /// Changed pages wait for the end of one of the changes in `asked`.
    pub is_behind: bool,
}

impl State {
    pub fn is_clean(&self) -> bool {
        self.dirty.is_empty() && self.writing.is_empty()
    }

    pub fn keeps(&self, index: u64) -> bool {
        self.dirty.contains(index) || self.writing.contains(index)
    }
}

/// Pages of one request to the server that reads them, or that are only there
/// in part, until this goes.
pub struct Arriving {
    pub first: u64,
    pub pages: Vec<Arc<Page>>,
    done: Arc<Completion>,
    is_there: bool,
}

impl Arriving {
    /// Where others wait for them.
    pub fn end(&self) -> Arc<Completion> {
        self.done.clone()
    }

    /// They have their contents.
    pub fn are_there(mut self) {
        self.is_there = true;
    }
}

impl Drop for Arriving {
    fn drop(&mut self) {
        self.done.complete(self.is_there);
    }
}

/// Waits for the end of a read, whether it went well or not. `ENOMEM` if the
/// caller cannot settle the memory it owes before that. If the server `lets_go`,
/// the caller may [give way](way) to a rest of all programs.
pub fn wait_for(done: &Completion, lets_go: bool) -> Result<()> {
    if done.is_done() {
        return Ok(());
    }
    if !sched::may_wait() {
        return Err(Errno::EAGAIN);
    }
    let task = sched::current();
    let gives_up = || task.user().is_some_and(signal::gives_up);
    memory::settle_holding()?;
    let watcher: Arc<dyn Watcher> = task.clone();
    if !done.watch(watcher.clone()) {
        return Ok(());
    }
    let result = sched::io_wait(|| loop {
        task.take_woken();
        if done.is_done() {
            return Ok(());
        }
        if gives_up() {
            return Err(Errno::EINTR);
        }
        way::sleep(&task, lets_go, || task.is_woken() || gives_up())?;
    });
    if result.is_err() {
        done.unwatch(&watcher);
    }
    result
}

impl Data {
    /// The contents of a new file, which are known here until
    /// [`Data::forget`].
    pub fn new() -> Arc<Data> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let data = Arc::new(Data {
            number,
            pages: Pages::of_file(filled(), number),
            reads: SpinLock::new(Reads::default()),
            faults: SpinLock::new(Default::default()),
            turns: Turns::new(),
            state: SpinLock::new(State::default()),
            calm: Head::new(),
            lost: WriteErrors::default(),
            lost_at_close: SpinLock::new(None),
            losses: AtomicUsize::new(0),
            unstored: AtomicUsize::new(0),
            forgotten: AtomicUsize::new(0),
            writable_maps: AtomicUsize::new(0),
            asked: AtomicUsize::new(0),
            was_mapped: AtomicBool::new(false),
            runs: AtomicBool::new(false),
        });
        FILES.lock().insert(number, data.clone());
        data
    }

    /// The file has no node any more.
    pub fn forget(&self) {
        let known = FILES.lock().remove(&self.number);
        drop(known);
    }

    /// Has the pages of `range` stay, as if the server never answered.
    #[cfg(feature = "ktest")]
    pub fn have_stuck(&self, range: Range<u64>) {
        self.state.lock().writing.insert(range);
    }

    /// Claims the slots of up to `most` pages from the first absent one of
    /// `range` on, up to the next that is there. `None` if there is none.
    pub fn claim(&self, range: Range<u64>, most: usize) -> Result<Option<Arriving>> {
        let is_absent = |&index: &u64| !self.pages.holds(index);
        let Some(first) = range.clone().find(is_absent) else {
            return Ok(None);
        };
        let mut arriving = Arriving {
            first,
            pages: Vec::new(),
            done: Completion::new(),
            is_there: false,
        };
        for index in (first..range.end).take(most) {
            let page = match memory::patiently(Page::uninit) {
                Ok(page) => Arc::new(page),
                Err(err) if arriving.pages.is_empty() => return Err(err),
                Err(_) => break,
            };
            if !self.enter_partly(index, &page, &arriving.done) {
                break;
            }
            arriving.pages.push(page);
        }
        Ok((!arriving.pages.is_empty()).then_some(arriving))
    }

    fn enter_partly(&self, index: u64, page: &Arc<Page>, done: &Arc<Completion>) -> bool {
        self.pages.begin(index, page, done).is_ok()
    }

    /// Puts `page`, of which only a part has its contents, in the slot at
    /// `index`, where others wait for it until the result goes. `None` if the
    /// slot is taken.
    pub fn enter_part(&self, index: u64, page: &Arc<Page>) -> Option<Arriving> {
        let done = Completion::new();
        self.enter_partly(index, page, &done).then(|| Arriving {
            first: index,
            pages: Vec::new(),
            done,
            is_there: false,
        })
    }

    /// Whether a change of `range`, in bytes, is on its way to the server.
    pub fn has_span(&self, range: &Range<u64>) -> bool {
        self.state.lock().spans.has_any(range, u64::MAX)
    }

    /// Waits until the changes of `range`, in bytes, that are on their way
    /// have got there.
    pub fn wait_for_spans(&self, range: Range<u64>) -> Result<()> {
        let before = {
            let state = self.state.lock();
            if state.spans.is_empty() {
                return Ok(());
            }
            state.spans.next()
        };
        let is_over = || !self.state.lock().spans.has_any(&range, before);
        wait_for_changes(&self.calm, || is_over().then_some(()))
    }

    /// Waits until the changes that killed callers asked for are over, for one
    /// who holds the turn to change the file.
    pub fn wait_for_asked(&self) -> Result<()> {
        match self.asked.load(Ordering::Acquire) {
            0 => Ok(()),
            _ => self.wait_for_spans(0..u64::MAX),
        }
    }

    /// Whether a page of `range` waits to be written back.
    pub(super) fn has_dirty(&self, range: Range<u64>) -> bool {
        self.state.lock().dirty.runs(range).next().is_some()
    }

    pub fn is_dirty(&self, index: u64) -> bool {
        self.state.lock().dirty.contains(index)
    }

    pub fn is_clean(&self) -> bool {
        self.state.lock().is_clean()
    }

    /// How many writes failed so far. The error of the last is in
    /// [`Data::lost`] by then.
    pub fn losses(&self) -> usize {
        self.losses.load(Ordering::Acquire)
    }

    /// Writes may have failed under the last kernel, of which not everybody has
    /// heard who has the file open. It counts as one that did.
    pub fn may_have_losses(&self) {
        self.losses.store(1, Ordering::Release);
    }

    pub fn cached(&self, range: Range<u64>) -> Cached {
        let count = |pages: &PageSet| {
            let runs = pages.runs(range.clone());
            runs.map(|run| run.end - run.start).sum::<u64>()
        };
        let (dirty, writing) = {
            let state = self.state.lock();
            (count(&state.dirty), count(&state.writing))
        };
        let mut pages = 0;
        self.pages.each_ready(range.clone(), &mut |_, _| pages += 1);
        Cached {
            pages,
            dirty,
            writing,
        }
    }

    /// Zeroes `range`, in bytes, which is in one page, if that is in memory.
    pub(super) fn zero(&self, range: Range<u64>) {
        if range.is_empty() {
            return;
        }
        self.pages.with_ready(range.start / PAGE, |page| {
            let Some(page) = page else { return };
            let start = (range.start % PAGE) as usize;
            let len = (range.end - range.start) as usize;
            contents::fill(page, start..start + len, |bytes| bytes.fill(0));
        });
    }

    /// See [`vfs::Inode::arrival`].
    pub fn arrival(&self, offset: u64, watcher: &Arc<dyn Watcher>) -> Arrival {
        match self.pages.get(offset / PAGE) {
            Lookup::Ready(_) => Arrival::Here,
            Lookup::Loading(_, done) if done.watch(watcher.clone()) => Arrival::Coming,
            Lookup::Loading(..) => Arrival::Here,
            Lookup::Absent => Arrival::Unknown,
        }
    }

    /// Hands `visit` the page at `index` of the file, which has `size` bytes,
    /// to map it. `EAGAIN` if it is not in memory or about to go.
    pub fn with_page(
        &self,
        size: u64,
        index: u64,
        visit: &mut dyn FnMut(Option<&Page>),
    ) -> Result<()> {
        if index >= size.div_ceil(PAGE) {
            return Err(Errno::ENXIO);
        }
        self.pages.with_mappable(index, |page| match page {
            Some(page) => {
                visit(Some(page));
                Ok(())
            }
            None => Err(Errno::EAGAIN),
        })
    }

    /// Hands `visit` the pages of `range` that are in memory, up to the end of
    /// the file, which has `size` bytes.
    pub fn with_pages(&self, size: u64, range: Range<u64>, visit: &mut dyn FnMut(u64, &Page)) {
        let range = range.start..range.end.min(size.div_ceil(PAGE));
        self.pages.each_ready(range, visit);
    }

    /// Drops the pages of `range` that the server has and nobody uses.
    pub fn drop_unused(&self, range: Range<u64>) {
        self.pages
            .let_go(range, &|index| self.state.lock().keeps(index));
    }

    /// Somebody is about to map the file.
    pub fn will_map(&self) {
        self.was_mapped.store(true, Ordering::Release);
    }

    pub fn map_writable(&self) {
        self.writable_maps.fetch_add(1, Ordering::AcqRel);
    }

    pub fn unmap_writable(&self) {
        self.writable_maps.fetch_sub(1, Ordering::AcqRel);
    }

    /// Whether a mapping of the file may exist.
    pub(super) fn is_mapped(&self) -> bool {
        self.was_mapped.load(Ordering::Acquire)
    }
}

impl HasPages for Data {
    fn pages(&self) -> &Pages {
        &self.pages
    }

    fn is_unsaved(&self, index: u64) -> bool {
        self.state.lock().keeps(index)
    }

    fn may_be_unsaved(&self, index: u64) -> bool {
        let state = self.state.try_lock();
        state.is_none_or(|state| state.keeps(index))
    }
}

/// Drops up to about `want` pages of `choice` that servers have and nobody
/// maps. Waits for no lock and allocates nothing, so it may run where an
/// allocation failed.
pub fn reclaim(choice: &Choice, want: usize) -> usize {
    table().reclaim(choice, want, false)
}

/// Drops up to `want` pages of `choice` that servers have, nobody maps and
/// nobody used since the last sweep, for as long as `visits` are left. Returns
/// how many, and whether it came to the last file. Waits for no lock and
/// allocates nothing.
pub fn sweep(choice: &Choice, want: usize, visits: &mut usize) -> (usize, bool) {
    static CLOCK: Clock = Clock::new();
    CLOCK.sweep(&table(), choice, want, visits)
}

/// [`reclaim`], but waits for spin locks.
pub fn reclaim_of(choice: &Choice, want: usize) -> usize {
    table().reclaim(choice, want, true)
}

/// See [`crate::fs::ext4::unknown`].
#[cfg(feature = "ktest")]
pub fn unknown() -> usize {
    table().unknown()
}

/// Whether a page that is charged to `account` or below it, or any, is on its
/// way to a server, so that memory may come free soon. Waits for spin locks
/// only.
pub fn is_writing_of(account: Option<&Account>) -> bool {
    if writeback_pages() == 0 {
        return false;
    }
    let is_one = |data: &Arc<Data>| {
        let is_idle = data.state.lock().writing.is_empty();
        let is_writing = |index| data.state.lock().writing.contains(index);
        !is_idle && data.pages.any_of(account, &is_writing)
    };
    account.is_none() || FILES.lock().values().any(is_one)
}
