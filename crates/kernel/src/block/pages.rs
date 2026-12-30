//! A map of pages by index whose pages arrive from a disk: the building
//! block of the block device cache and of a disk filesystem's file pages.
//!
//! A page being read sits in its slot with the completion of its read, so
//! a second reader waits for that read instead of starting another. The
//! first reader to see the read finished makes the page ready, or drops
//! the slot if the read failed, so a later reader tries again.
//!
//! Reclaim sweeps the ready pages like a clock: a page used since the hand
//! last passed it is spared once, and a page nobody else holds or maps is
//! dropped. The pages that programs map have a hand of their own, which goes
//! once around in each turn that the filesystem has. A page that this hand is
//! about to take is marked in its slot before it is unmapped ([`Going`]), so
//! that nobody maps it again meanwhile.

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::{
    mem,
    ops::Range,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};

use abi::Errno;
use vfs::{Page, PageMap, RunSink, PAGE_SIZE};

use super::{cache::page_address, filled::Filled, Completion};
use crate::{
    cgroup::memory::{self, is_charged_to, Account, Choice, Looks, Payers},
    mm::{contents, frame, PhysAddr},
    sched,
    sync::{relax, IrqSpinLock},
};

/// Every cached page has one, so it is no larger than a ready page needs.
enum Slot {
    Loading(Box<Load>),
    /// In memory, and whether it was used since reclaim's hand passed.
    Ready(Arc<Page>, bool),
    /// In memory and in a [`Going`]. Whoever maps pages passes it by. Everybody
    /// else who finds it uses it, and so it stays.
    Going(Arc<Page>),
}

impl Slot {
    /// The page, unless it is still being read.
    fn page(&self) -> Option<&Arc<Page>> {
        match self {
            Slot::Ready(page, _) | Slot::Going(page) => Some(page),
            Slot::Loading(_) => None,
        }
    }

    /// Notes that somebody uses the page if it is there. One that was about to
    /// go stays.
    fn note_used(&mut self) {
        match self {
            Slot::Ready(_, used) => *used = true,
            Slot::Going(page) => *self = Slot::Ready(page.clone(), true),
            Slot::Loading(_) => {}
        }
    }
}

const _: () = assert!(size_of::<Option<Slot>>() == 16);
const _: () = assert!(size_of::<PageMap<Slot>>() == 24);

/// A page being read: ready once `done` is, if the read succeeded and the
/// page has the checksum that was asked for.
struct Load {
    page: Arc<Page>,
    done: Arc<Completion>,
    /// The standard CRC-32C of the page.
    sum: Option<u32>,
}

impl Load {
    /// Whether the read, which is over, brought what it should.
    fn is_good(&self) -> bool {
        self.done.succeeded()
            && self.sum.is_none_or(|sum| {
                sum == !checksum::crc32c(!0, contents::bytes(&self.page, 0..PAGE_SIZE))
            })
    }
}

/// What a slot holds, as a reader finds it.
pub enum Lookup {
    Ready(Arc<Page>),
    Loading(Arc<Page>, Arc<Completion>),
    Absent,
}

/// How many pages [`Pages::look`] takes with one search and one time under the
/// lock, which masks interrupts.
const TOGETHER: usize = 16;

/// The pages of a range one after another, looked up several at a time where
/// more than one is wanted.
#[derive(Default)]
pub struct Look {
    found: Option<Found>,
    /// Slots that were empty.
    empty: Range<u64>,
}

/// Ready pages, held.
#[derive(Default)]
struct Found {
    pages: [Option<Arc<Page>>; TOGETHER],
    /// The first of `pages` that was not handed out yet.
    next: usize,
}

impl Found {
    fn take(&mut self) -> Option<Arc<Page>> {
        let page = self.pages.get_mut(self.next)?.take()?;
        self.next += 1;
        Some(page)
    }
}

impl Look {
    /// The ready page at `index`, the one after that of the last call, from
    /// what was found or from another look at `pages`, which goes on up to
    /// `end`.
    pub fn ready(&mut self, pages: &Pages, index: u64, end: u64) -> Option<Arc<Page>> {
        if self.is_empty(index) {
            return None;
        }
        if let Some(page) = self.found.as_mut().and_then(Found::take) {
            return Some(page);
        }
        if index + 1 < end {
            return pages.look(index..end, self);
        }
        // A single page needs no room for others.
        match pages.get(index) {
            Lookup::Ready(page) => return Some(page),
            Lookup::Loading(..) => {}
            Lookup::Absent => self.empty = index..index + 1,
        }
        None
    }

    /// Whether the slot at `index` was empty, which somebody else may have
    /// filled since.
    pub fn is_empty(&self, index: u64) -> bool {
        self.empty.contains(&index)
    }
}

/// Hands `sink` the `len` bytes at `offset` of a file whose pages `page`
/// finds, those of up to [`TOGETHER`] pages at a time, which are held
/// meanwhile. Ends where `sink` takes fewer bytes than it was given, or at an
/// error, which only a read of nothing returns.
pub fn hand_out(
    offset: u64,
    len: usize,
    mut page: impl FnMut(u64) -> Result<Arc<Page>, Errno>,
    sink: &mut RunSink<'_>,
) -> Result<usize, Errno> {
    let mut done = 0;
    while done < len {
        let mut held: [Option<(Arc<Page>, Range<usize>)>; TOGETHER] = [const { None }; TOGETHER];
        let mut wanted = 0;
        let mut failed = None;
        for slot in &mut held {
            let left = len - done - wanted;
            if left == 0 {
                break;
            }
            let at = offset + (done + wanted) as u64;
            let within = (at % PAGE_SIZE as u64) as usize;
            let bytes = within..PAGE_SIZE.min(within + left);
            match page(at / PAGE_SIZE as u64) {
                Ok(page) => {
                    wanted += bytes.len();
                    *slot = Some((page, bytes));
                }
                Err(err) => {
                    failed = Some(err);
                    break;
                }
            }
        }
        let mut pieces: [&[u8]; TOGETHER] = [&[]; TOGETHER];
        let mut count = 0;
        for (piece, (page, bytes)) in pieces.iter_mut().zip(held.iter().flatten()) {
            *piece = contents::bytes(page, bytes.clone());
            count += 1;
        }
        let taken = match (count, failed) {
            (0, Some(err)) => Err(err),
            _ => sink(&pieces[..count]),
        };
        match taken {
            Ok(taken) => done += taken,
            Err(err) if done == 0 => return Err(err),
            Err(_) => break,
        }
        if taken != Ok(wanted) || failed.is_some() {
            break;
        }
    }
    Ok(done)
}

/// Holds the pages of a write.
pub struct PageList {
    /// Spares an allocation if it is the only one.
    first: Option<Arc<Page>>,
    others: Vec<Arc<Page>>,
}

impl PageList {
    /// Room for `count` pages.
    pub fn with_capacity(count: usize) -> PageList {
        PageList {
            first: None,
            others: Vec::with_capacity(count.saturating_sub(1)),
        }
    }

    pub fn push(&mut self, page: Arc<Page>) {
        match self.first {
            None => self.first = Some(page),
            Some(_) => self.others.push(page),
        }
    }
}

/// At how many pages and inodes those who want memory looked.
#[cfg(feature = "ktest")]
pub static LOOKS: AtomicU64 = AtomicU64::new(0);

/// What [`Pages::leave_if_empty`] calls between its look and what it does.
#[cfg(feature = "ktest")]
static AS_ONE_LEAVES: IrqSpinLock<Option<fn()>> = IrqSpinLock::new(None);

#[cfg(feature = "ktest")]
pub fn set_as_one_leaves(hook: Option<fn()>) {
    *AS_ONE_LEAVES.lock() = hook;
}

#[cfg(feature = "ktest")]
fn as_one_leaves() {
    let hook = *AS_ONE_LEAVES.lock();
    if let Some(hook) = hook {
        hook();
    }
}

/// Where a filesystem has it that a file has pages.
struct Home {
    of: Arc<Filled>,
    number: u64,
    /// Whether it says so of this file. Changes under the lock of the slots.
    is_noted: AtomicBool,
}

pub struct Pages {
    slots: IrqSpinLock<PageMap<Slot>>,
    /// Where reclaim's sweep goes on from.
    hand: AtomicU64,
    /// Where the look at the mapped pages goes on from, and the last turn in
    /// which it came to the end. Written under the lock of the slots, so
    /// that no two look at the same pages in one turn.
    mapped_hand: AtomicU64,
    mapped_turn: AtomicU64,
    /// The control groups the pages are charged to, for pages of a file.
    payers: Option<Payers>,
    home: Option<Home>,
    /// Pages may turn out to be wrong once they are read.
    checked: bool,
}

impl Default for Pages {
    fn default() -> Self {
        Self::new()
    }
}

impl Pages {
    pub const fn new() -> Pages {
        Pages {
            slots: IrqSpinLock::new(PageMap::new()),
            hand: AtomicU64::new(0),
            mapped_hand: AtomicU64::new(0),
            mapped_turn: AtomicU64::new(0),
            payers: None,
            home: None,
            checked: false,
        }
    }

    /// The pages of a file, each of which is charged to the control group
    /// of the process that brings it into memory. The file is `number` in
    /// `filled` while it has some.
    pub fn of_file(filled: &Arc<Filled>, number: u64) -> Pages {
        let mut pages = Pages::new();
        pages.payers = Some(Payers::default());
        pages.home = Some(Home {
            of: filled.clone(),
            number,
            is_noted: AtomicBool::new(false),
        });
        pages
    }

    /// The pages of a file whose filesystem has checksums of them, which
    /// [`Pages::begin_checked`] is told. Who finds a page read checks it.
    pub fn of_checked_file(filled: &Arc<Filled>, number: u64) -> Pages {
        let mut pages = Pages::of_file(filled, number);
        pages.checked = true;
        pages
    }

    /// Puts `slot` in the empty slot at `index`; `false` if it is taken.
    fn fill(&self, slots: &mut PageMap<Slot>, index: u64, slot: Slot) -> bool {
        let is_new = slots.insert(index, slot);
        self.note_in(slots);
        is_new
    }

    /// Has the filesystem know that the file has something. The caller holds
    /// the lock of the slots, which are `_slots`.
    fn note_in(&self, _slots: &mut PageMap<Slot>) {
        if let Some(home) = &self.home {
            if !home.is_noted.load(Ordering::Relaxed) {
                home.of.add(home.number);
                home.is_noted.store(true, Ordering::Relaxed);
            }
        }
    }

    /// Has the filesystem know that the file has something beside pages that
    /// could go.
    pub fn note_filled(&self) {
        self.note_in(&mut self.slots.lock());
    }

    /// Notes the file once more, which was out of the filesystem's list for a
    /// while: a look meanwhile took its number for one of no file.
    pub fn note_again(&self) {
        let mut slots = self.slots.lock();
        if let Some(home) = &self.home {
            home.is_noted.store(false, Ordering::Relaxed);
            self.note_in(&mut slots);
        }
    }

    /// Whether the filesystem knows of the pages, if there are some.
    #[cfg(feature = "ktest")]
    pub fn is_known(&self) -> bool {
        let slots = self.slots.lock();
        let is_noted = |home: &Home| home.of.has(home.number);
        slots.is_empty() || self.home.as_ref().is_none_or(is_noted)
    }

    /// Has the filesystem forget that the file has pages if it has none, and
    /// the caller knows that it has nothing else. Waits for no lock: a file that
    /// stays noted is only looked at once more.
    pub fn leave_if_empty(&self) {
        let (Some(home), Some(slots)) = (&self.home, self.slots.try_lock()) else {
            return;
        };
        if !slots.is_empty() {
            return;
        }
        #[cfg(feature = "ktest")]
        as_one_leaves();
        if home.of.try_remove(home.number) {
            home.is_noted.store(false, Ordering::Relaxed);
        }
        drop(slots);
    }

    /// Charges `page`, which is new.
    fn charge(&self, page: &Page) {
        if let Some(payers) = &self.payers {
            payers.charge(frame_of(page));
        }
    }

    /// What the slot at `index` holds. A finished read settles first.
    pub fn get(&self, index: u64) -> Lookup {
        found(settled(&mut self.slots.lock(), index))
    }

    /// Gives `look` the ready pages from the start of `range` on, or the empty
    /// slots there, as far as one search reaches, and returns the first page.
    /// Neither may be there: the first page is still being read then, or could
    /// not be.
    fn look(&self, range: Range<u64>, look: &mut Look) -> Option<Arc<Page>> {
        let found = look.found.insert(Found::default());
        look.empty = 0..0;
        let mut slots = self.slots.lock();
        let indexes = range.clone().zip(slots.near_mut(range.start));
        for ((index, slot), place) in indexes.zip(0..TOGETHER) {
            let slot = match slot {
                Some(slot) if look.empty.is_empty() => slot,
                None if place == 0 || !look.empty.is_empty() => {
                    look.empty = range.start..index + 1;
                    continue;
                }
                _ => break,
            };
            // Who waits for a page alone checks it, as that takes a while.
            if let Slot::Loading(load) = slot {
                if self.checked || !load.done.is_done() || !load.is_good() {
                    break;
                }
                *slot = Slot::Ready(load.page.clone(), true);
            }
            slot.note_used();
            if let Slot::Ready(page, _) = slot {
                found.pages[place] = Some(page.clone());
            }
        }
        drop(slots);
        found.take()
    }

    /// Hands `visit` the ready page at `index`, or `None`, under the lock:
    /// no one drops the page while `visit` holds it.
    pub fn with_ready<R>(&self, index: u64, visit: impl FnOnce(Option<&Page>) -> R) -> R {
        let mut slots = self.slots.lock();
        let mut slot = settled(&mut slots, index);
        if let Some(slot) = &mut slot {
            slot.note_used();
        }
        visit_ready(slot, visit)
    }

    /// [`Pages::with_ready`] for a caller that maps the page. One that is about
    /// to go counts as absent. The caller may hold the lock of an address space,
    /// which who drops the page needs, so it cannot wait here: it lets go of
    /// that and calls [`Pages::stand_by`].
    pub fn with_mappable<R>(&self, index: u64, visit: impl FnOnce(Option<&Page>) -> R) -> R {
        visit_ready(settled(&mut self.slots.lock(), index), visit)
    }

    /// Waits until the page at `index` has gone or stays, if it is about to go.
    /// That takes as long as its mappings, and nobody sleeps meanwhile. The
    /// caller holds no spin lock.
    pub fn stand_by(&self, index: u64) {
        while matches!(self.slots.lock().get(index), Some(Slot::Going(_))) {
            relax();
        }
    }

    /// Whether the slot at `index` is taken, for a caller that reads what is
    /// missing around another page. A page that is there counts as used, but
    /// one that is about to go does so.
    pub fn holds(&self, index: u64) -> bool {
        let mut slots = self.slots.lock();
        let slot = settled(&mut slots, index);
        let is_taken = slot.is_some();
        if let Some(Slot::Ready(_, used)) = slot {
            *used = true;
        }
        is_taken
    }

    /// The pages from the start of `range` on up to the first that is not
    /// ready. They stay in the cache for as long as somebody holds them.
    pub fn ready_run(&self, range: Range<u64>) -> Vec<Arc<Page>> {
        let mut run = Vec::new();
        for index in range {
            let Lookup::Ready(page) = self.get(index) else {
                break;
            };
            if run.try_reserve(1).is_err() {
                break;
            }
            run.push(page);
        }
        run
    }

    /// Hands `visit` every ready page in `range`, in order, under the lock, but
    /// for those that are about to go.
    pub fn each_ready(&self, range: Range<u64>, visit: &mut dyn FnMut(u64, &Page)) {
        self.slots.lock().retain(range, |index, slot| {
            if let Slot::Loading(load) = slot {
                if !load.done.is_done() {
                    return true;
                }
                if !load.is_good() {
                    return false;
                }
                *slot = Slot::Ready(load.page.clone(), true);
            }
            if let Slot::Ready(page, _) = slot {
                visit(index, page);
            }
            true
        });
    }

    /// What names the page at `index` among all pages of files.
    fn key(&self, index: u64) -> [u64; 2] {
        [core::ptr::from_ref(self).addr() as u64, index]
    }

    /// Notes that the page at `index` goes for want of memory.
    fn note_dropped(&self, index: u64) {
        if self.payers.is_some() {
            memory::file_page_dropped(self.key(index));
        }
    }

    /// Claims the empty slot at `index` for `page`, which `done` reads, or
    /// fails with what the slot holds. A reader that waits for the one or
    /// the other hears of a read that fails, even one that fails at once.
    pub fn begin(
        &self,
        index: u64,
        page: &Arc<Page>,
        done: &Arc<Completion>,
    ) -> Result<(), Lookup> {
        self.claim(index, page, done, None)
    }

    /// Claims a slot as [`Pages::begin`] does for a page whose standard
    /// CRC-32C is to be `sum`. A page that has another counts as one that
    /// could not be read.
    pub fn begin_checked(
        &self,
        index: u64,
        page: &Arc<Page>,
        done: &Arc<Completion>,
        sum: u32,
    ) -> Result<(), Lookup> {
        debug_assert!(self.checked);
        self.claim(index, page, done, Some(sum))
    }

    fn claim(
        &self,
        index: u64,
        page: &Arc<Page>,
        done: &Arc<Completion>,
        sum: Option<u32>,
    ) -> Result<(), Lookup> {
        self.charge(page);
        let load = Box::new(Load {
            page: page.clone(),
            done: done.clone(),
            sum,
        });
        let mut slots = self.slots.lock();
        let slot = settled(&mut slots, index);
        if slot.is_some() {
            return Err(found(slot));
        }
        self.fill(&mut slots, index, Slot::Loading(load));
        if self.payers.is_some() {
            memory::file_page_read(self.key(index));
        }
        Ok(())
    }

    /// Puts `page`, which is new and needs no read, in the empty slot at
    /// `index`; `false` if the slot is taken.
    pub fn insert(&self, index: u64, page: Arc<Page>) -> bool {
        self.charge(&page);
        let mut slots = self.slots.lock();
        self.fill(&mut slots, index, Slot::Ready(page, true))
    }

    /// Whether the cache holds any page of `range`, ready or being read.
    pub fn holds_any(&self, range: Range<u64>) -> bool {
        self.slots.lock().range(range).next().is_some()
    }

    /// The page at `index`: the one the cache holds, once any read of it
    /// finished, or a new zeroed one put in the empty slot, for a writer
    /// that overwrites it or a page past the end of a file. Fails with
    /// `EIO` if a read of it failed.
    pub fn get_or_zero(&self, index: u64) -> Result<Arc<Page>, Errno> {
        loop {
            match self.get(index) {
                Lookup::Ready(page) => return Ok(page),
                Lookup::Loading(page, done) => return self.wait(index, page, &done),
                Lookup::Absent => {
                    let page = Arc::new(Page::new()?);
                    if self.insert(index, page.clone()) {
                        return Ok(page);
                    }
                }
            }
        }
    }

    /// Gives up a slot [`Pages::begin`] claimed, for a page that no read, or
    /// only that of a part of it, stands behind.
    pub fn abandon(&self, index: u64, done: &Arc<Completion>) {
        let mut slots = self.slots.lock();
        if let Some(Slot::Loading(load)) = slots.get(index) {
            if Arc::ptr_eq(&load.done, done) {
                if let Some(Slot::Loading(load)) = slots.remove(index) {
                    load.done.keep(load.page);
                }
            }
        }
    }

    /// Waits for the read of `page` at `index` and returns it, or `EIO`.
    /// `EAGAIN` for a caller that must not wait, while the read goes on.
    pub fn wait(
        &self,
        index: u64,
        page: Arc<Page>,
        done: &Arc<Completion>,
    ) -> Result<Arc<Page>, Errno> {
        if !sched::may_wait() && !done.is_done() {
            return Err(Errno::EAGAIN);
        }
        let result = done.wait();
        let mut slots = self.slots.lock();
        let found = settled(&mut slots, index);
        result?;
        match found {
            _ if !self.checked => Ok(page),
            Some(Slot::Ready(found, _) | Slot::Going(found)) if Arc::ptr_eq(found, &page) => {
                Ok(page)
            }
            // It was wrong, or left the file.
            _ => Err(Errno::EIO),
        }
    }

    /// Drops the ready pages no one else holds, and returns how many.
    pub fn drop_unused(&self) -> usize {
        let mut dropped = 0;
        self.slots.lock().retain(0..u64::MAX, |_, slot| {
            let unused = match slot {
                Slot::Ready(page, _) | Slot::Going(page) => Arc::strong_count(page) == 1,
                // A page read ahead that no one asked for: once its read
                // finished, the device no longer writes into it.
                Slot::Loading(load) => load.done.is_done() && Arc::strong_count(&load.page) == 1,
            };
            dropped += usize::from(unused);
            !unused
        });
        dropped
    }

    /// Drops the ready pages in `range` that no one else holds or maps and
    /// that `keep` does not claim.
    pub fn let_go(&self, range: Range<u64>, keep: &dyn Fn(u64) -> bool) {
        self.slots.lock().retain(range, |index, slot| match slot {
            Slot::Ready(page, _) | Slot::Going(page) => {
                Arc::strong_count(page) > 1 || is_mapped(page) || keep(index)
            }
            Slot::Loading(..) => true,
        });
    }

    /// Retires a range without waiting for a batch still being built.
    /// Its completion keeps the old memory until the transfer ends.
    pub fn forget(&self, range: Range<u64>) {
        self.forget_unless(range, &|_| false);
    }

    /// [`Pages::forget`], but for the ready pages that `keep` claims.
    pub fn forget_unless(&self, range: Range<u64>, keep: &dyn Fn(u64) -> bool) {
        self.slots.lock().retain(range, |index, slot| match slot {
            Slot::Ready(..) | Slot::Going(_) => keep(index),
            Slot::Loading(load) => {
                load.done.keep(load.page.clone());
                false
            }
        });
    }

    /// [`Pages::forget`] of the whole file, in steps: whoever wants the lock
    /// gets it in between, and finds what is left.
    pub fn forget_all(&self) {
        let first = || {
            self.slots
                .lock()
                .range(0..u64::MAX)
                .next()
                .map(|(at, _)| at)
        };
        while let Some(first) = first() {
            self.forget(first..first.saturating_add(Self::AT_ONCE as u64));
        }
    }

    /// Empties the slot at `index` unless it holds `page`, whoever else holds
    /// what is there. A read on its way there goes on, for those who wait for
    /// it already and nobody else.
    pub fn keep_only(&self, index: u64, page: Option<&Arc<Page>>) {
        let mut slots = self.slots.lock();
        let is_there = match settled(&mut slots, index) {
            Some(Slot::Ready(found, _) | Slot::Going(found)) => {
                page.is_some_and(|page| Arc::ptr_eq(found, page))
            }
            Some(Slot::Loading(_)) => false,
            None => return,
        };
        if is_there {
            return;
        }
        if let Some(Slot::Loading(load)) = slots.remove(index) {
            load.done.keep(load.page);
        }
    }

    /// Puts `page`, which the disk has, at `index`, as one that nobody used
    /// yet. A slot that is taken is emptied instead: nobody knows whether what
    /// it holds was read before the disk had the page.
    pub fn offer(&self, index: u64, page: &Arc<Page>) {
        self.charge(page);
        let mut slots = self.slots.lock();
        if settled(&mut slots, index).is_none() {
            self.fill(&mut slots, index, Slot::Ready(page.clone(), false));
            return;
        }
        drop(slots);
        self.keep_only(index, Some(page));
    }

    /// Drops every page in `range`, ready or being read, whoever else
    /// holds them: what a truncate or a hole punch cut from a file. A page
    /// being read is dropped once the disk is done with its memory.
    pub fn remove(&self, range: Range<u64>) {
        loop {
            let loading = {
                let mut slots = self.slots.lock();
                let loading = slots.range(range.clone()).find_map(|(_, slot)| match slot {
                    Slot::Loading(load) if !load.done.is_done() => Some(load.done.clone()),
                    _ => None,
                });
                if loading.is_none() {
                    slots.retain(range, |_, _| false);
                    return;
                }
                loading
            };
            if let Some(done) = loading {
                let _ = done.wait();
            }
        }
    }

    /// Drops up to `want` ready pages, sweeping from where the last sweep
    /// stopped, at most twice around: pages used since the hand last
    /// passed get a second chance, and pages no one else holds or maps and
    /// that `keep` does not claim, such as pages changed since the disk
    /// last had them, go. Gives up at once if the map is locked, since it
    /// may run under the lock of an allocation that failed. Returns how
    /// many it dropped.
    pub fn reclaim(&self, choice: &Choice, want: usize, keep: &dyn Fn(u64) -> bool) -> usize {
        let Some(mut slots) = self.slots.try_lock() else {
            return 0;
        };
        let mut visits = 2 * slots.len();
        self.sweep(&mut slots, want, &mut visits, choice, keep)
    }

    /// How many pages a look goes over before it lets go of the lock, which
    /// masks interrupts.
    pub const AT_ONCE: usize = 1024;

    /// The sweep of [`Pages::reclaim`] from the hand to the end of the file,
    /// for as long as `visits` are left, each of which is one page looked at,
    /// and for [`Pages::AT_ONCE`] of them at most. A page that was used is
    /// spared until the next sweep comes by. Gives up at once if the map is
    /// locked. Returns how many pages it dropped, and whether it came to the
    /// end.
    pub fn sweep_on(
        &self,
        choice: &Choice,
        want: usize,
        visits: &mut usize,
        keep: &dyn Fn(u64) -> bool,
    ) -> (usize, bool) {
        let Some(mut slots) = self.slots.try_lock() else {
            return (0, true);
        };
        let mut cursor = self.hand.load(Ordering::Relaxed);
        let mut dropped = 0;
        let end = visits.saturating_sub(Self::AT_ONCE);
        let is_over = loop {
            if dropped >= want || *visits == end {
                break false;
            }
            let next = slots.range(cursor..u64::MAX).next();
            let Some(index) = next.map(|(index, _)| index) else {
                break true;
            };
            *visits -= 1;
            cursor = index + 1;
            if drop_if_unused(&mut slots, index, choice, keep) {
                self.note_dropped(index);
                dropped += 1;
            }
        };
        let hand = if is_over { 0 } else { cursor };
        self.hand.store(hand, Ordering::Relaxed);
        (dropped, is_over)
    }

    /// The next pages that programs map, for the turn `turn`, from where the
    /// last look of it ended: up to `found`'s capacity, for as long as
    /// `visits` are left and for [`Pages::AT_ONCE`] of them at most. Those
    /// that `keep` claims are left out, and unless `any`, so are those that
    /// were looked up since the last turn. Whether the turn is over for this
    /// file.
    pub fn next_mapped(
        &self,
        choice: &Choice,
        turn: u64,
        found: &mut Vec<(u64, Arc<Page>)>,
        visits: &mut usize,
        any: bool,
        keep: &dyn Fn(u64) -> bool,
    ) -> bool {
        let mut slots = self.slots.lock();
        if self.mapped_turn.load(Ordering::Relaxed) >= turn {
            return true;
        }
        let mut cursor = self.mapped_hand.load(Ordering::Relaxed);
        let end = visits.saturating_sub(Self::AT_ONCE);
        let is_over = loop {
            if found.len() == found.capacity() || *visits == end {
                break false;
            }
            let next = slots.range(cursor..u64::MAX).next();
            let Some(index) = next.map(|(index, _)| index) else {
                break true;
            };
            *visits -= 1;
            cursor = index + 1;
            let Some(Slot::Ready(page, used)) = settled(&mut slots, index) else {
                continue;
            };
            let frame = frame_of(page);
            if !is_mapped(page) || !choice.has(frame) {
                continue;
            }
            let stays = keep(index);
            if !stays && core::mem::take(used) && !any {
                choice.count(frame, Looks::AGED);
                continue;
            }
            choice.count(frame, Looks::SCANNED);
            if !stays {
                found.push((index, page.clone()));
            }
        };
        let hand = if is_over { 0 } else { cursor };
        self.mapped_hand.store(hand, Ordering::Relaxed);
        if is_over {
            self.mapped_turn.store(turn, Ordering::Relaxed);
        }
        is_over
    }

    /// Marks those of `pages`, which [`Pages::next_mapped`] found, that nobody
    /// but the caller holds or looked up since and `keep` does not claim. The
    /// others are left out.
    pub fn begin_to_drop(
        &self,
        mut pages: Vec<(u64, Arc<Page>)>,
        keep: &dyn Fn(u64) -> bool,
    ) -> Going<'_> {
        let mut slots = self.slots.lock();
        pages.retain(|(index, page)| {
            let Some(slot) = slots.get_mut(*index) else {
                return false;
            };
            let goes = matches!(slot, Slot::Ready(held, false)
                if Arc::ptr_eq(held, page) && Arc::strong_count(held) == 2)
                && !keep(*index);
            if goes {
                *slot = Slot::Going(page.clone());
            }
            goes
        });
        Going { of: self, pages }
    }

    /// Whether some page may be charged to `account` or below it; with
    /// `None`, whether there is one.
    pub fn has_of(&self, account: Option<&Account>) -> bool {
        match account {
            Some(account) => self.payers.as_ref().is_some_and(|all| all.has(account)),
            None => !self.is_empty(),
        }
    }

    /// Whether there is a page charged to `account` or below it, or any, whose
    /// index `wanted` picks.
    pub fn any_of(&self, account: Option<&Account>, wanted: &dyn Fn(u64) -> bool) -> bool {
        let slots = self.slots.lock();
        let is_it = |(index, slot): (u64, &Slot)| {
            slot.page().is_some_and(|page| {
                account.is_none_or(|account| is_charged_to(frame_of(page), account))
                    && wanted(index)
            })
        };
        self.has_of(account) && slots.range(0..u64::MAX).any(is_it)
    }

    /// Drops up to `want` pages like [`Pages::reclaim`], but waits for
    /// the lock.
    pub fn reclaim_of(&self, choice: &Choice, want: usize, keep: &dyn Fn(u64) -> bool) -> usize {
        let mut slots = self.slots.lock();
        let mut visits = 2 * slots.len();
        self.sweep(&mut slots, want, &mut visits, choice, keep)
    }

    /// A step of [`Pages::reclaim_of`], for a caller that lets go of a lock
    /// between two: at most [`Pages::AT_ONCE`] of the `visits` that are left,
    /// each of which is one page looked at. Twice the length of the file goes
    /// around it as often as a whole reclaim does. Without `waits` it takes
    /// all of them if somebody has the lock.
    pub fn reclaim_step(
        &self,
        choice: &Choice,
        want: usize,
        visits: &mut usize,
        waits: bool,
        keep: &dyn Fn(u64) -> bool,
    ) -> usize {
        let slots = match waits {
            true => Some(self.slots.lock()),
            false => self.slots.try_lock(),
        };
        let Some(mut slots) = slots else {
            *visits = 0;
            return 0;
        };
        let mut now = Self::AT_ONCE.min(*visits);
        let later = *visits - now;
        let dropped = self.sweep(&mut slots, want, &mut now, choice, keep);
        *visits = later + now;
        dropped
    }

    /// Up to `want` pages of `choice` that a user mapping holds, in order,
    /// without those that `keep` claims.
    pub fn mapped_of(
        &self,
        choice: &Choice,
        want: usize,
        keep: &dyn Fn(u64) -> bool,
    ) -> Vec<(u64, Arc<Page>)> {
        let slots = self.slots.lock();
        let ready = slots
            .range(0..u64::MAX)
            .filter_map(|(index, slot)| match slot {
                Slot::Ready(page, _) => Some((index, page)),
                Slot::Loading(_) | Slot::Going(_) => None,
            });
        ready
            .filter(|(index, page)| is_mapped(page) && !keep(*index) && takes(choice, page))
            .take(want)
            .map(|(index, page)| (index, page.clone()))
            .collect()
    }

    /// The sweep of [`Pages::reclaim`], over the pages of `choice`, for as long
    /// as `visits` are left. A file without pages takes all of them.
    fn sweep(
        &self,
        slots: &mut PageMap<Slot>,
        want: usize,
        visits: &mut usize,
        choice: &Choice,
        keep: &dyn Fn(u64) -> bool,
    ) -> usize {
        // One slot at a time, so that it allocates nothing: it may run because
        // an allocation failed.
        let mut cursor = self.hand.load(Ordering::Relaxed);
        let mut dropped = 0;
        while dropped < want && *visits > 0 {
            *visits -= 1;
            let Some(index) = slots
                .range(cursor..u64::MAX)
                .next()
                .or_else(|| slots.range(0..u64::MAX).next())
                .map(|(index, _)| index)
            else {
                *visits = 0;
                break;
            };
            cursor = index + 1;
            if drop_if_unused(slots, index, choice, keep) {
                self.note_dropped(index);
                dropped += 1;
            }
        }
        self.hand.store(cursor, Ordering::Relaxed);
        dropped
    }

    pub fn len(&self) -> usize {
        self.slots.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Drop for Pages {
    /// A file may go while the disk still reads ahead in it.
    fn drop(&mut self) {
        for (_, slot) in self.slots.lock().range(0..u64::MAX) {
            if let Slot::Loading(load) = slot {
                load.done.keep(load.page.clone());
            }
        }
    }
}

/// Pages of a file that are about to go, in order. From the first mark to the
/// end of this the caller only unmaps them and never sleeps, as whoever wants
/// to map one spins meanwhile ([`Pages::stand_by`]). However it ends, no mark
/// is left: a page has gone, or it stays.
pub struct Going<'a> {
    of: &'a Pages,
    pages: Vec<(u64, Arc<Page>)>,
}

impl Going<'_> {
    pub fn pages(&self) -> &[(u64, Arc<Page>)] {
        &self.pages
    }

    /// Drops those that nobody wanted, holds or maps by now and `keep` does not
    /// claim, and returns how many. The others stay. `choice` is the one they
    /// were found with.
    pub fn drop_unmapped(mut self, choice: &Choice, keep: &dyn Fn(u64) -> bool) -> usize {
        self.end(|index, page| {
            // The slot and this have it.
            let goes = Arc::strong_count(page) == 2 && !is_mapped(page) && !keep(index);
            if goes {
                choice.count(frame_of(page), Looks::TAKEN);
            }
            goes
        })
    }

    /// Clears all marks: pages that `goes` picks have gone after that, and the
    /// others stay. Returns how many went.
    fn end(&mut self, goes: impl Fn(u64, &Arc<Page>) -> bool) -> usize {
        // They are freed after the lock is.
        let pages = mem::take(&mut self.pages);
        let mut slots = self.of.slots.lock();
        let mut dropped = 0;
        for (index, page) in &pages {
            let marked =
                |slot: &&mut Slot| matches!(slot, Slot::Going(held) if Arc::ptr_eq(held, page));
            let Some(slot) = slots.get_mut(*index).filter(marked) else {
                continue;
            };
            if goes(*index, page) {
                self.of.note_dropped(*index);
                slots.remove(*index);
                dropped += 1;
            } else {
                *slot = Slot::Ready(page.clone(), false);
            }
        }
        dropped
    }
}

impl Drop for Going<'_> {
    fn drop(&mut self) {
        if !self.pages.is_empty() {
            self.end(|_, _| false);
        }
    }
}

/// Hands `visit` the page of a settled `slot` that is ready, which it uses.
fn visit_ready<R>(slot: Option<&mut Slot>, visit: impl FnOnce(Option<&Page>) -> R) -> R {
    match slot {
        Some(Slot::Ready(page, used)) => {
            *used = true;
            visit(Some(page))
        }
        _ => visit(None),
    }
}

/// The slot at `index` once a finished read in it has settled: ready, or
/// gone if the read failed. Looks once whether it is over, as it may end at
/// any moment: a second look could take one that failed for a page.
fn settled(slots: &mut PageMap<Slot>, index: u64) -> Option<&mut Slot> {
    slots.get_if(index, |slot| {
        if let Slot::Loading(load) = slot {
            if load.done.is_done() {
                if !load.is_good() {
                    return false;
                }
                *slot = Slot::Ready(load.page.clone(), true);
            }
        }
        true
    })
}

/// Drops the page at `index` if `choice` has it, nobody holds or maps it and
/// `keep` does not claim it, and says whether it did. One that was used is
/// noted as unused instead.
fn drop_if_unused(
    slots: &mut PageMap<Slot>,
    index: u64,
    choice: &Choice,
    keep: &dyn Fn(u64) -> bool,
) -> bool {
    #[cfg(feature = "ktest")]
    LOOKS.fetch_add(1, Ordering::Relaxed);
    let Some(Slot::Ready(page, used)) = settled(slots, index) else {
        return false;
    };
    let frame = frame_of(page);
    if !choice.has(frame) {
        return false;
    }
    if core::mem::take(used) {
        choice.count(frame, Looks::AGED);
        choice.note_used();
        return false;
    }
    if Arc::strong_count(page) != 1 || is_mapped(page) || keep(index) {
        choice.count(frame, Looks::SCANNED);
        return false;
    }
    choice.count(frame, Looks::SCANNED.and(Looks::TAKEN));
    choice.take(frame);
    slots.remove(index);
    true
}

/// What a reader finds in a settled `slot`, which it uses.
fn found(slot: Option<&mut Slot>) -> Lookup {
    let Some(slot) = slot else {
        return Lookup::Absent;
    };
    slot.note_used();
    match slot {
        Slot::Ready(page, _) | Slot::Going(page) => Lookup::Ready(page.clone()),
        Slot::Loading(load) => Lookup::Loading(load.page.clone(), load.done.clone()),
    }
}

fn frame_of(page: &Page) -> PhysAddr {
    PhysAddr::new(page_address(page, 0))
}

/// Whether `choice` has `page`, which then counts as one that goes.
pub fn takes(choice: &Choice, page: &Page) -> bool {
    choice.takes(frame_of(page))
}

/// Whether a user mapping holds the frame of `page` besides the file.
pub fn is_mapped(page: &Page) -> bool {
    frame::page_info(frame_of(page)).refcount() > 1
}
