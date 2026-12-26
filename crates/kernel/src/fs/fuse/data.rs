//! What the kernel keeps of the contents of a regular file: its pages, which
//! of them the server does not have yet, and what is on its way there.
//!
//! No page is locked while a server is asked. One that is being read sits in
//! its slot with the end of the read, and whoever waits for it can be killed.
//! What a server may still do though nobody waits for the answer is a
//! [`Span`], which others who touch the same bytes wait for.

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::{
    mem,
    ops::{Bound, Range},
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};

use ::fuse::spans::{self, Spans};
use abi::Errno;
use vfs::{
    ahead::{Faults, Marks, Reads},
    Cached, Inode, Page, PageSet, Watcher, WriteErrors, PAGE_SIZE,
};

use super::{connection::Connection, node::Node, open::View, worker, WRITABLE};
use crate::{
    block::{
        pages::{Lookup, Pages},
        Completion,
    },
    cgroup::memory::{self, Account, Choice},
    fs::{
        caches,
        clock::{self, Clocked, InMemory},
        served::turns::{wait_for_changes, Turns},
    },
    mm::contents,
    poll::Head,
    process::{self, signal},
    sched,
    sync::SpinLock,
};

type Result<T> = core::result::Result<T, Errno>;

pub const PAGE: u64 = PAGE_SIZE as u64;
/// Pages of files that changed since their servers had them, and those on
/// their way there.
static DIRTY: AtomicUsize = AtomicUsize::new(0);
static WRITING: AtomicUsize = AtomicUsize::new(0);
/// The contents of every file, by address. It is apart from the nodes, as who
/// reclaims memory for the allocator may let go of pages but of no node.
static FILES: SpinLock<BTreeMap<u64, Arc<Data>>> = SpinLock::new(BTreeMap::new());

pub fn dirty_pages() -> usize {
    DIRTY.load(Ordering::Relaxed)
}

pub fn writeback_pages() -> usize {
    WRITING.load(Ordering::Relaxed)
}

/// How many files are written back at a time, and how many requests of one go
/// out at a time. There can be very many of both, so that a list of all takes
/// memory that may be short. One of so many takes less than a page.
const FILES_AT_ONCE: usize = 64;
const SPANS_AT_ONCE: usize = 64;

/// The contents of one regular file.
pub struct Data {
    pub pages: Pages,
    pub reads: SpinLock<Reads>,
    pub faults: SpinLock<(Marks, Faults)>,
    /// Held to change the contents or the size.
    pub turns: Turns,
    state: SpinLock<State>,
    /// Announces that a span is over.
    calm: Head,
    /// Failed writes, for `fsync`, and the last since a descriptor closed.
    pub lost: WriteErrors,
    pub lost_at_close: SpinLock<Option<Errno>>,
    /// How often pages have to go to the server again.
    unstored: AtomicUsize,
    /// Shared mappings that may write.
    writable_maps: AtomicUsize,
    /// Changes on their way to the server that are no pages written back. One
    /// whose caller was killed is among them for as long as the server takes.
    asked: AtomicUsize,
    /// Somebody mapped the file at some time.
    was_mapped: AtomicBool,
    pub runs: AtomicBool,
}

#[derive(Default)]
struct State {
    /// Pages that changed since the server had them, all of them in memory.
    dirty: PageSet,
    /// Those on their way to the server, which may change again meanwhile.
    writing: PageSet,
    spans: Spans,
    /// How many callers want nothing written back now.
    holds: usize,
    /// The open file that the changed pages go to the server through.
    view: Option<Arc<View>>,
    /// Changed pages wait for the end of one of the changes in `asked`.
    is_behind: bool,
}

impl State {
    fn is_clean(&self) -> bool {
        self.dirty.is_empty() && self.writing.is_empty()
    }

    fn keeps(&self, index: u64) -> bool {
        self.dirty.contains(index) || self.writing.contains(index)
    }
}

/// What a connection knows of pages that its server does not have.
pub struct Unsaved {
    pages: AtomicUsize,
    /// The files that have some, by the address of the node, and those that had
    /// some while a [`Connection::sync`] is under way.
    files: SpinLock<BTreeMap<usize, Arc<Node>>>,
    /// How many of these there are. Changes with `files` locked.
    syncs: AtomicUsize,
    /// Announces that there are fewer.
    room: Head,
    /// They are to be written soon.
    is_urgent: AtomicBool,
}

impl Unsaved {
    pub fn new() -> Unsaved {
        Unsaved {
            pages: AtomicUsize::new(0),
            files: SpinLock::new(BTreeMap::new()),
            syncs: AtomicUsize::new(0),
            room: Head::new(),
            is_urgent: AtomicBool::new(false),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.files.lock().is_empty()
    }

    /// Has what changed written without the usual wait. Waits for nothing.
    fn write_soon(&self) {
        self.is_urgent.store(true, Ordering::Release);
        worker::wake();
    }

    pub fn takes_urgent(&self) -> bool {
        self.is_urgent.swap(false, Ordering::AcqRel)
    }

    /// The next few files that have some, after the one whose node is at the
    /// address `last`, which goes on. None at the end.
    fn files_after(&self, last: &mut usize) -> Vec<Arc<Node>> {
        let files = self.files.lock();
        let later = files.range((Bound::Excluded(*last), Bound::Unbounded));
        let few = later.take(FILES_AT_ONCE).map(|(&address, node)| {
            *last = address;
            node.clone()
        });
        few.collect()
    }

    /// Calls `visit` with a few files that have some at a time, with no lock
    /// held, until it fails.
    fn each_few(&self, mut visit: impl FnMut(&[Arc<Node>]) -> Result<()>) -> Result<()> {
        let mut last = 0;
        loop {
            let files = self.files_after(&mut last);
            if files.is_empty() {
                return Ok(());
            }
            visit(&files)?;
        }
    }

    /// Has the files stay that are clean from now on, until the result goes.
    fn keep(&self) -> Kept<'_> {
        let _files = self.files.lock();
        self.syncs.fetch_add(1, Ordering::Relaxed);
        Kept(self)
    }

    /// Calls `visit` with every file that has some, with no lock held.
    fn each(&self, visit: impl Fn(&Arc<Node>)) {
        let _ = self.each_few(|files| {
            files.iter().for_each(&visit);
            Ok(())
        });
    }
}

/// See [`Unsaved::keep`].
struct Kept<'a>(&'a Unsaved);

impl Drop for Kept<'_> {
    fn drop(&mut self) {
        let is_last = {
            let _files = self.0.files.lock();
            self.0.syncs.fetch_sub(1, Ordering::Relaxed) == 1
        };
        if is_last {
            self.0.each(|node| node.let_go_if_clean());
        }
    }
}

impl Connection {
    /// Starts to write back whatever changed. Waits for no server.
    pub fn write_back(&self) {
        self.unsaved.each(|node| {
            node.start_write_back();
            node.send_times();
        });
    }

    /// Writes back whatever changed, and waits for the server. A file that it
    /// refuses keeps no other from getting there. The first error is the result.
    pub fn sync(&self) -> Result<()> {
        // A file whose pages get there before its turn comes below still has
        // its times to save.
        let _kept = self.unsaved.keep();
        self.unsaved.each(|node| _ = node.start_write_back());
        let task = sched::current();
        let gives_up = || task.user().is_some_and(signal::gives_up);
        let mut result = Ok(());
        let _ = self.unsaved.each_few(|files| {
            files.iter().try_for_each(|node| {
                result = result.and(node.save(None));
                match gives_up() || self.with(|queue| queue.is_dead()) {
                    true => Err(Errno::EINTR),
                    false => Ok(()),
                }
            })
        });
        result
    }

    /// Has somebody who changes pages wait while the server owes too many.
    /// The caller holds nothing that the server could need.
    pub fn wait_for_room(&self) -> Result<()> {
        let most = caches::dirty_thresholds().most as u64;
        let most = spans::allowance(most, memory::least_limit()) as usize;
        let owed = || self.unsaved.pages.load(Ordering::Relaxed);
        if owed() > most / 2 {
            self.write_back();
        }
        wait_for_changes(&self.unsaved.room, || {
            if owed() <= most {
                return Some(());
            }
            // Others may have changed more since.
            self.write_back();
            None
        })
    }
}

/// A change of some bytes that is on its way to the server, until this goes.
pub struct Span {
    node: Arc<Node>,
    number: u64,
    /// The pages it takes to the server, for one that writes them back.
    pages: Range<u64>,
    outcome: Result<()>,
}

impl Span {
    pub fn node(&self) -> &Arc<Node> {
        &self.node
    }

    /// Whether the server took what it was to write.
    pub fn end(mut self, outcome: Result<()>) {
        self.outcome = outcome;
    }

    /// The server took the pages, but nobody knows how much of them, as there
    /// was no memory for its answer. They count as changed again.
    pub fn goes_again(mut self) {
        self.outcome = Ok(());
        let Some(data) = &self.node.data else { return };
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
        data.unstored.fetch_add(1, Ordering::Release);
        // Also wakes whoever waits for fewer, to have them written again.
        self.node.count_saved(back - more);
    }
}

impl Drop for Span {
    fn drop(&mut self) {
        let (node, pages) = (&self.node, self.pages.clone());
        let Some(data) = &node.data else { return };
        let (count, was_behind) = {
            let mut state = data.state.lock();
            state.spans.end(self.number);
            let is_asked = pages.is_empty();
            if is_asked {
                data.asked.fetch_sub(1, Ordering::Release);
            }
            let was_behind = is_asked && mem::take(&mut state.is_behind);
            (state.writing.remove(pages.clone()), was_behind)
        };
        if was_behind {
            node.connection.unsaved.write_soon();
        }
        if count > 0 {
            if let Err(err) = self.outcome {
                data.lost.record(err);
                node.connection.lost.record(err);
                *data.lost_at_close.lock() = Some(err);
            }
            WRITING.fetch_sub(count, Ordering::Relaxed);
            node.count_saved(count);
            node.let_go_if_clean();
        }
        if data.calm.is_watched() {
            data.calm.notify_all(WRITABLE);
        }
    }
}

/// Keeps a file from being written back while its size changes.
pub struct Hold<'a>(&'a Arc<Node>);

impl Drop for Hold<'_> {
    fn drop(&mut self) {
        if let Some(data) = &self.0.data {
            data.state.lock().holds -= 1;
            data.calm.notify_all(WRITABLE);
        }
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
/// caller cannot settle the memory it owes before that.
pub fn wait_for(done: &Completion) -> Result<()> {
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
    if !done.watch(watcher) {
        return Ok(());
    }
    sched::io_wait(|| loop {
        task.take_woken();
        if done.is_done() {
            return Ok(());
        }
        if gives_up() {
            return Err(Errno::EINTR);
        }
        sched::sleep_until_woken(None, || task.is_woken() || gives_up());
    })
}

impl Data {
    /// The contents of a new file, which are known here until
    /// [`Data::forget`].
    pub fn new() -> Arc<Data> {
        let data = Arc::new(Data {
            pages: Pages::of_file(),
            reads: SpinLock::new(Reads::default()),
            faults: SpinLock::new(Default::default()),
            turns: Turns::new(),
            state: SpinLock::new(State::default()),
            calm: Head::new(),
            lost: WriteErrors::default(),
            lost_at_close: SpinLock::new(None),
            unstored: AtomicUsize::new(0),
            writable_maps: AtomicUsize::new(0),
            asked: AtomicUsize::new(0),
            was_mapped: AtomicBool::new(false),
            runs: AtomicBool::new(false),
        });
        FILES.lock().insert(data.address() as u64, data.clone());
        data
    }

    fn address(self: &Arc<Self>) -> usize {
        Arc::as_ptr(self).addr()
    }

    /// The file has no node any more.
    pub fn forget(self: &Arc<Self>) {
        let known = FILES.lock().remove(&(self.address() as u64));
        drop(known);
    }

    /// Claims the slots of up to `most` pages from the first absent one of
    /// `range` on, up to the next that is there. `None` if there is none.
    pub fn claim(&self, range: Range<u64>, most: usize) -> Result<Option<Arriving>> {
        let is_absent = |&index: &u64| matches!(self.pages.get(index), Lookup::Absent);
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
    fn has_dirty(&self, range: Range<u64>) -> bool {
        self.state.lock().dirty.runs(range).next().is_some()
    }

    pub fn is_dirty(&self, index: u64) -> bool {
        self.state.lock().dirty.contains(index)
    }

    pub fn is_clean(&self) -> bool {
        self.state.lock().is_clean()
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
    fn is_mapped(&self) -> bool {
        self.was_mapped.load(Ordering::Acquire)
    }
}

impl Node {
    pub fn data(&self) -> Result<&Arc<Data>> {
        self.check()?;
        match &self.data {
            Some(data) => Ok(data),
            None if self.is_dir() => Err(Errno::EISDIR),
            None => Err(Errno::EINVAL),
        }
    }

    fn address(&self) -> usize {
        core::ptr::from_ref(self).addr()
    }

    /// Takes `count` pages off those that the server does not have.
    fn count_saved(&self, count: usize) {
        let unsaved = &self.connection.unsaved;
        unsaved.pages.fetch_sub(count, Ordering::Relaxed);
        if unsaved.room.is_watched() {
            unsaved.room.notify_all(WRITABLE);
        }
    }

    /// Announces a change of `range`, in bytes, to the server.
    pub fn begin(self: &Arc<Self>, range: Range<u64>) -> Option<Span> {
        let data = self.data.as_ref()?;
        let number = {
            let mut state = data.state.lock();
            data.asked.fetch_add(1, Ordering::Relaxed);
            state.spans.begin(range)
        };
        Some(Span {
            node: self.clone(),
            number,
            pages: 0..0,
            outcome: Err(Errno::EIO),
        })
    }

    /// Has nothing written back until the result goes. What was on its way
    /// before is the caller's to wait for.
    pub fn hold(self: &Arc<Self>) -> Option<Hold<'_>> {
        self.data.as_ref()?.state.lock().holds += 1;
        Some(Hold(self))
    }

    /// Counts page `index` as changed through `view`. `false` if it is not in
    /// memory, or is another than `written`.
    pub fn mark(
        self: &Arc<Self>,
        data: &Data,
        view: &Arc<View>,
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
                is_first = self.add_dirty(data, view, index);
            }
            true
        });
        if is_first {
            worker::wake();
        }
        is_there
    }

    /// Counts page `index` as changed, and the file as one with changed pages.
    /// Returns whether it is the first of the connection. All of it is one
    /// step for who takes the page to the server or finds the file clean.
    fn add_dirty(self: &Arc<Self>, data: &Data, view: &Arc<View>, index: u64) -> bool {
        let unsaved = &self.connection.unsaved;
        let mut files = unsaved.files.lock();
        let mut state = data.state.lock();
        if state.dirty.insert(index..index + 1) == 0 {
            return false;
        }
        state.view.get_or_insert_with(|| view.clone());
        DIRTY.fetch_add(1, Ordering::Relaxed);
        unsaved.pages.fetch_add(1, Ordering::Relaxed);
        let is_first = files.is_empty();
        files.entry(self.address()).or_insert_with(|| self.clone());
        is_first
    }

    /// Takes `count` pages off those that changed.
    fn unmark(&self, count: usize) {
        if count > 0 {
            DIRTY.fetch_sub(count, Ordering::Relaxed);
            self.count_saved(count);
            self.let_go_if_clean();
        }
    }

    /// Lets go of the open file that changed pages go through, once there are
    /// none.
    fn let_go_if_clean(&self) {
        let Some(data) = &self.data else { return };
        // Both may be the last of their kind, and go once the locks are free.
        let _left = {
            let mut files = self.connection.unsaved.files.lock();
            let mut state = data.state.lock();
            if !state.is_clean() {
                return;
            }
            let is_kept = self.connection.unsaved.syncs.load(Ordering::Relaxed) > 0;
            let file = match is_kept {
                true => None,
                false => files.remove(&self.address()),
            };
            (state.view.take(), file)
        };
    }

    /// Takes the changed pages from `from` on that are not on their way yet, as
    /// on their way: a few pieces of up to `most`, each for a request. Leaves
    /// out what the server has yet to change otherwise, as it may do so in any
    /// order; the result says whether that has some of `wanted`. `None` if no
    /// page changed, or if nothing is to be written back now.
    fn take_dirty(
        self: &Arc<Self>,
        data: &Data,
        from: u64,
        most: u64,
        wanted: &Range<u64>,
    ) -> Option<(Arc<View>, Vec<Span>, bool)> {
        let mut state = data.state.lock();
        if state.holds > 0 || state.dirty.is_empty() {
            return None;
        }
        let view = state.view.clone()?;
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
        let spans: Vec<Span> = pieces
            .into_iter()
            .map(|pages| {
                state.dirty.remove(pages.clone());
                state.writing.insert(pages.clone());
                let bytes = pages.start * PAGE..pages.end.saturating_mul(PAGE);
                Span {
                    node: self.clone(),
                    number: state.spans.begin(bytes),
                    pages,
                    outcome: Err(Errno::EIO),
                }
            })
            .collect();
        Some((view, spans, is_late))
    }

    /// Sends the pages that changed to the server, and does not wait for it.
    /// `false` if there was nothing to send, or not all may go now. Allocates
    /// memory.
    pub fn start_write_back(self: &Arc<Self>) -> bool {
        self.start_write_back_of(&(0..u64::MAX))
    }

    /// [`Node::start_write_back`], whose result is about the pages of `wanted`
    /// alone.
    fn start_write_back_of(self: &Arc<Self>, wanted: &Range<u64>) -> bool {
        let Some((data, session)) = self.data.as_ref().zip(self.connection.session_now()) else {
            return false;
        };
        let most = (session.write_limit() / PAGE_SIZE).max(1) as u64;
        let mut from = 0;
        let mut is_late = false;
        loop {
            let taken = self.take_dirty(data, from, most, wanted);
            let Some((view, spans, has_late)) = taken else {
                return false;
            };
            is_late |= has_late;
            let is_all = spans.len() < SPANS_AT_ONCE;
            from = spans.last().map_or(from, |last| last.pages.end);
            self.send_spans(data, &view, spans);
            if is_all {
                return !is_late;
            }
        }
    }

    /// Sends the pages of `spans` to the server through `view`.
    fn send_spans(self: &Arc<Self>, data: &Data, view: &Arc<View>, spans: Vec<Span>) {
        let mut taken = PageSet::new();
        for span in &spans {
            taken.insert(span.pages.clone());
        }
        let count = taken.len();
        DIRTY.fetch_sub(count, Ordering::Relaxed);
        WRITING.fetch_add(count, Ordering::Relaxed);
        self.write_protect(data, &taken);
        for span in spans {
            let first = span.pages.start;
            let pages = span.pages.clone().map_while(|index| {
                match data.pages.get(index) {
                    Lookup::Ready(page) => Some(page),
                    // The file was cut short here.
                    _ => None,
                }
            });
            view.write_pages(first, pages.collect(), span);
        }
    }

    /// Writes the pages that changed back, and waits for the server.
    pub fn write_back(self: &Arc<Self>) -> Result<()> {
        self.write_back_range(0..u64::MAX)
    }

    /// Writes back the pages that changed and when that was, and waits for the
    /// server, which knows the open file as `handle`.
    pub fn save(self: &Arc<Self>, handle: Option<u64>) -> Result<()> {
        self.write_back()?;
        self.flush_times(handle)
    }

    /// [`Node::write_back`] of those that have some of the bytes of `range`,
    /// and maybe others. `ENOMEM` if some have to go again: they are not lost.
    pub fn write_back_range(self: &Arc<Self>, range: Range<u64>) -> Result<()> {
        let Some(data) = &self.data else {
            return Ok(());
        };
        let pages = range.start / PAGE..range.end.div_ceil(PAGE);
        // Started first, for a caller that ends and does not wait.
        self.start_write_back();
        let unstored = || data.unstored.load(Ordering::Acquire);
        let mut before = unstored();
        let mut is_all = false;
        loop {
            data.wait_for_spans(range.clone())?;
            if !data.has_dirty(pages.clone()) {
                return Ok(());
            }
            if is_all {
                // What changed again since is not the caller's.
                return match unstored() == before {
                    true => Ok(()),
                    false => Err(Errno::ENOMEM),
                };
            }
            // A page that was on its way as it was before goes once it got
            // there, and those of a file that changes its size after that. One
            // of which the server has yet to change other bytes than these
            // goes after those, so all of its bytes count here.
            data.wait_for_spans(pages.start * PAGE..pages.end.saturating_mul(PAGE))?;
            wait_for_changes(&data.calm, || (data.state.lock().holds == 0).then_some(()))?;
            before = unstored();
            is_all = self.start_write_back_of(&pages);
        }
    }

    /// Maps `pages` read-only in every shared mapping, so that a store to one
    /// counts it as changed again.
    fn write_protect(self: &Arc<Self>, data: &Data, pages: &PageSet) {
        if data.writable_maps.load(Ordering::Acquire) == 0 {
            return;
        }
        let inode: Arc<dyn Inode> = self.clone();
        process::for_each_mm(|mm| mm.with(|space| space.write_protect_file(&inode, pages)));
    }

    /// Drops the pages of `range` that the server has, as it has others by
    /// now, also where they are mapped.
    pub fn drop_pages(self: &Arc<Self>, range: Range<u64>) {
        let Some(data) = &self.data else { return };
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
    pub fn cut(self: &Arc<Self>, size: u64) {
        let Some(data) = &self.data else { return };
        let gone = size.div_ceil(PAGE)..u64::MAX;
        self.drop_changed(data, gone.clone());
        self.zero_rest(size);
        if data.is_mapped() {
            let inode: Arc<dyn Inode> = self.clone();
            process::for_each_mm(|mm| mm.with(|space| space.file_truncated(&inode, gone.start)));
        }
    }

    /// Drops the pages of `range`, whether the server has them or not.
    fn drop_changed(&self, data: &Data, range: Range<u64>) {
        // In this order, as only a page that is there can change.
        data.pages.forget(range.clone());
        let count = data.state.lock().dirty.remove(range);
        self.unmark(count);
    }

    /// Zeroes the page that `at` is in from there on.
    pub fn zero_rest(&self, at: u64) {
        self.zero(at..at.next_multiple_of(PAGE));
    }

    /// Zeroes `range`, which is in one page, if that is in memory.
    fn zero(&self, range: Range<u64>) {
        let Some(data) = &self.data else { return };
        if range.is_empty() {
            return;
        }
        data.pages.with_ready(range.start / PAGE, |page| {
            let Some(page) = page else { return };
            let start = (range.start % PAGE) as usize;
            let len = (range.end - range.start) as usize;
            contents::fill(page, start..start + len, |bytes| bytes.fill(0));
        });
    }

    /// The server zeroed `range`, in bytes, or took it away.
    pub fn punch(self: &Arc<Self>, range: Range<u64>) {
        let Some(data) = &self.data else { return };
        let whole = range.start.div_ceil(PAGE)..range.end / PAGE;
        if whole.start > whole.end {
            return self.zero(range);
        }
        self.zero(range.start..whole.start * PAGE);
        self.zero(whole.end * PAGE..range.end);
        if whole.is_empty() {
            return;
        }
        self.drop_changed(data, whole.clone());
        if data.is_mapped() {
            let inode: Arc<dyn Inode> = self.clone();
            process::for_each_mm(|mm| mm.with(|space| space.file_punched(&inode, whole.clone())));
        }
    }

    /// Has what changed written back soon, by somebody else.
    pub fn write_back_soon(&self) {
        if self.data.as_ref().is_some_and(|data| !data.is_clean()) {
            self.connection.unsaved.write_soon();
        }
    }

    /// Unmaps up to `want` pages of `choice` that the server has, and returns
    /// how many.
    fn unmap_of(self: &Arc<Self>, choice: &Choice, want: usize) -> usize {
        let Some(data) = &self.data else { return 0 };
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
    pub fn has_pages_of(&self, account: Option<&Account>) -> bool {
        let data = self.data.as_ref();
        data.is_some_and(|data| data.pages.has_of(account))
    }
}

impl InMemory for Node {
    fn pages(&self) -> &Pages {
        let data = self.data.as_ref();
        &data.expect("a file with pages is a regular one").pages
    }

    fn is_unsaved(&self, index: u64) -> bool {
        let data = self.data.as_ref();
        data.is_some_and(|data| data.state.lock().keeps(index))
    }

    fn may_be_unsaved(&self, index: u64) -> bool {
        let state = self.data.as_ref().map(|data| data.state.try_lock());
        state.is_some_and(|state| state.is_none_or(|state| state.keeps(index)))
    }
}

impl Clocked for Connection {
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

/// Drops up to about `want` pages of `choice` that servers have and nobody
/// maps. Waits for no lock and allocates nothing, so it may run where an
/// allocation failed.
pub fn reclaim(choice: &Choice, want: usize) -> usize {
    let Some(files) = FILES.try_lock() else {
        return 0;
    };
    let mut dropped = 0;
    for data in files.values() {
        if dropped >= want {
            break;
        }
        let keep = |index| data.state.try_lock().is_none_or(|state| state.keeps(index));
        dropped += data.pages.reclaim(choice, want - dropped, &keep);
    }
    dropped
}

/// Drops up to `want` pages of `choice` that servers have, nobody maps and
/// nobody used since the last sweep, for as long as `visits` are left. Waits
/// for no lock and allocates nothing.
pub fn sweep(choice: &Choice, want: usize, visits: &mut usize) -> usize {
    static FROM: AtomicU64 = AtomicU64::new(0);
    clock::sweep(&FROM, &FILES, want, visits, |data, want, visits| {
        let keep = |index| data.state.try_lock().is_none_or(|state| state.keeps(index));
        data.pages.sweep_on(choice, want, visits, &keep)
    })
}

/// [`reclaim`], but waits for spin locks.
pub fn reclaim_of(choice: &Choice, want: usize) -> usize {
    let mut dropped = 0;
    for data in FILES.lock().values() {
        if dropped >= want {
            break;
        }
        if data.pages.has_of(choice.account()) {
            let keep = |index| data.state.lock().keeps(index);
            dropped += data.pages.reclaim_of(choice, want - dropped, &keep);
        }
    }
    dropped
}

/// Unmaps up to about `want` pages of `choice` that servers have, and returns
/// how many.
pub fn unmap_of(choice: &Choice, want: usize) -> usize {
    let mut unmapped = 0;
    super::each_connection(|connection| {
        let mut last = 0;
        while unmapped < want {
            let Some((id, node)) = connection.next_node(last) else {
                break;
            };
            if node.has_pages_of(choice.account()) {
                unmapped += node.unmap_of(choice, want - unmapped);
            }
            last = id;
        }
    });
    unmapped
}

/// Starts to write back every file that has pages charged to `account` or
/// below it, or any. Waits for no server.
pub fn write_back_of(account: Option<&Account>) {
    super::each_connection(|connection| {
        connection.unsaved.each(|node| {
            if node.has_pages_of(account) {
                node.start_write_back();
            }
        });
    });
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
