//! The clocks by which reclaim finds the pages of files that nobody needs,
//! on every filesystem that keeps its files in memory by their inodes.

use alloc::{
    collections::BTreeMap,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    ops::Bound,
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    time::Duration,
};

use vfs::{Inode, NameMap, PageSet, PAGE_SIZE};

use crate::{
    block::{
        filled::{number_at, Filled},
        pages::{takes, Pages},
    },
    cgroup::memory::{Account, Choice},
    mm::user::AddressSpace,
    process::{self, Mm},
    sched,
    sync::{SpinLock, SpinLockGuard},
    time::{self, Instant},
};

/// A file that may have pages in memory.
pub(crate) trait HasPages {
    fn pages(&self) -> &Pages;

    /// Whether the disk or the server does not have the page at `index` yet.
    fn is_unsaved(&self, index: u64) -> bool;

    /// The same without a wait for a lock: `true` when that is not known.
    fn may_be_unsaved(&self, index: u64) -> bool;

    /// Has the filesystem forget that the file has something that can go if it
    /// has nothing. Waits for no lock.
    fn leave_if_empty(&self) {
        self.pages().leave_if_empty();
    }
}

/// The same for an inode, which programs may map.
pub(crate) trait InMemory: HasPages + Inode + 'static {}

impl<T: HasPages + Inode + 'static> InMemory for T {}

/// The names that a directory was asked for: the number of the inode that each
/// names, or `None` for a name it does not have.
pub(crate) type Names<K> = NameMap<Option<K>>;

/// The most names a directory keeps, so that a program that asks for ever
/// more of them does not fill memory.
pub(crate) const MAX_NAMES: usize = 1 << 16;

/// Forgets `names`, and returns about how many pages that frees.
pub(crate) fn forget_names<K>(mut names: SpinLockGuard<'_, Names<K>>) -> usize {
    let gone = core::mem::take(&mut *names);
    drop(names);
    pages_of::<K>(gone.len())
}

/// About how many pages `count` names take.
fn pages_of<K>(count: usize) -> usize {
    (count * size_of::<(Vec<u8>, Option<K>)>()).div_ceil(PAGE_SIZE)
}

/// The number of a file among those of its filesystem, less than `u64::MAX`.
pub(crate) trait Number: Copy + Ord + Into<u64> + TryFrom<u64> {}

impl<K: Copy + Ord + Into<u64> + TryFrom<u64>> Number for K {}

/// An inode of a disk, which can be read again.
pub(crate) trait Forgettable: HasPages {
    /// Whether only the list of the filesystem, which is locked, holds the
    /// inode, and nothing needs it there.
    fn is_unused(self: &Arc<Self>) -> bool;

    /// Whether somebody asked for the inode, or held it, since the hand came
    /// by.
    fn was_used(&self) -> &AtomicBool;
}

/// Whether a file by which a hand comes can go.
enum Goes {
    Now,
    /// Once the hand comes by again, as somebody used it since it did last.
    Later,
    /// Something holds it, or it has pages.
    Not,
}

fn goes<N: Forgettable>(file: &Arc<N>) -> Goes {
    let was_used = file.was_used();
    if !file.is_unused() {
        was_used.store(true, Ordering::Relaxed);
        return Goes::Not;
    }
    let was_used = was_used.load(Ordering::Relaxed) && was_used.swap(false, Ordering::Relaxed);
    match file.pages().is_empty() {
        true if was_used => Goes::Later,
        true => Goes::Now,
        false => Goes::Not,
    }
}

/// A mounted filesystem whose files the clocks go over.
pub(crate) trait Clocked {
    /// See [`Clock::drop_mapped`].
    fn drop_mapped(
        &self,
        choice: &Choice,
        want: usize,
        visits: &mut usize,
        any: bool,
    ) -> (usize, bool);
}

/// The files that a filesystem has in memory, each at a place that is less
/// than `u64::MAX`.
pub(crate) trait Files {
    type File: InMemory;

    /// The first file with pages from the place `from` on, among as many as
    /// `most`, and how many that took a look at. `from` becomes the place of
    /// the last one of them.
    fn next(&self, from: &mut u64, most: usize) -> (usize, Option<Arc<Self::File>>);
}

/// How much a look does before others may have the lock of the files: pages
/// looked at.
const AT_ONCE: usize = Pages::AT_ONCE;
/// What it costs to come to a file, in pages looked at.
const COME_TO: usize = 8;
/// How many inodes a look goes over before others may have their lock.
const INODES_AT_ONCE: usize = 256;

/// The files that a filesystem has in memory by their numbers, and those of
/// them that have something that can go.
pub(crate) struct Table<'a, K, N> {
    pub files: &'a SpinLock<BTreeMap<K, Arc<N>>>,
    pub filled: &'a Filled,
}

impl<K: Number, N: HasPages> Table<'_, K, N> {
    fn lock(&self, waits: bool) -> Option<SpinLockGuard<'_, BTreeMap<K, Arc<N>>>> {
        match waits {
            true => Some(self.files.lock()),
            false => self.files.try_lock(),
        }
    }

    /// The file at `place`. The list forgets one that the filesystem does not
    /// have any more.
    fn at<'f>(&self, files: &'f BTreeMap<K, Arc<N>>, place: u64) -> Option<&'f Arc<N>> {
        let number = number_at(place);
        let file = K::try_from(number)
            .ok()
            .and_then(|number| files.get(&number));
        if file.is_none() {
            self.filled.try_remove(number);
        }
        file
    }

    /// Drops up to `want` pages from the file at the hand on, for as long as
    /// `visits` are left: each page is one, and a file without any. `sweep_on`
    /// is [`Pages::sweep_on`] for the pages of one. Returns how many it
    /// dropped, and whether it came to the last file. Takes no lock it would
    /// wait for and allocates nothing.
    pub(crate) fn sweep(
        &self,
        hand: &AtomicU64,
        want: usize,
        visits: &mut usize,
        sweep_on: impl Fn(&N, usize, &mut usize) -> (usize, bool),
    ) -> (usize, bool) {
        let mut place = hand.load(Ordering::Relaxed);
        let mut dropped = 0;
        let mut is_over = false;
        while !is_over && dropped < want && *visits > 0 {
            let Some(files) = self.lock(false) else {
                break;
            };
            let mut left = AT_ONCE;
            while left > 0 && dropped < want && *visits > 0 {
                let Some(next) = self.filled.next(place, false) else {
                    (place, is_over) = (0, true);
                    break;
                };
                place = next;
                let before = *visits;
                let mut is_through = true;
                if let Some(file) = self.at(&files, place) {
                    let gone;
                    (gone, is_through) = sweep_on(file, want - dropped, visits);
                    dropped += gone;
                    if is_through {
                        file.leave_if_empty();
                    }
                }
                place += u64::from(is_through);
                *visits = (*visits).min(before - 1);
                left = left.saturating_sub(COME_TO + before - *visits);
            }
        }
        hand.store(place, Ordering::Relaxed);
        (dropped, is_over)
    }

    /// Goes once over all files that have something, from the one at `hand` on:
    /// takes `looks` at each, which `take` counts down, until `want` pages
    /// went, and leaves the hand at the last that had some. Returns how many
    /// went. Without `waits` it takes no lock it would wait for, and passes
    /// over what is locked. No file is held between two looks: one that is
    /// removed then would count as in use, and its blocks come back too late
    /// for a writer that waits for them.
    pub(crate) fn take_from_all(
        &self,
        hand: &AtomicU64,
        want: usize,
        waits: bool,
        looks: impl Fn(&N) -> usize,
        take: impl Fn(&N, usize, &mut usize) -> usize,
    ) -> usize {
        let first = hand.load(Ordering::Relaxed);
        let mut dropped = 0;
        let mut place = first;
        let mut is_around = false;
        // The looks left at the file there, once it came to it.
        let mut visits = None;
        loop {
            let Some(files) = self.lock(waits) else {
                return dropped;
            };
            let mut left = AT_ONCE;
            while left > 0 {
                if dropped >= want {
                    return dropped;
                }
                let next = self.filled.next(place, waits);
                let Some(next) = next.filter(|&next| !is_around || next < first) else {
                    if is_around || first == 0 {
                        return dropped;
                    }
                    (place, visits, is_around) = (0, None, true);
                    continue;
                };
                if next != place {
                    (place, visits) = (next, None);
                }
                left = left.saturating_sub(COME_TO);
                let file = self.at(&files, place);
                let mut rest = visits.unwrap_or_else(|| file.map_or(0, |file| looks(file)));
                if let Some(file) = file {
                    let before = rest;
                    if rest > 0 {
                        let gone = take(file, want - dropped, &mut rest);
                        if gone > 0 {
                            hand.store(place, Ordering::Relaxed);
                        }
                        dropped += gone;
                    }
                    left = left.saturating_sub(before - rest);
                    if rest == 0 {
                        file.leave_if_empty();
                    }
                }
                visits = Some(rest).filter(|&rest| rest > 0);
                place += u64::from(rest == 0);
            }
            drop(files);
            if waits {
                sched::reschedule_if_needed();
            }
        }
    }

    /// Drops up to `want` clean pages of `choice` that no one holds or maps, of
    /// every file that has some, and returns how many. A group goes on with the
    /// file that gave its last ones, and so does not pass those of others each
    /// time. Without `waits` it takes no lock it would wait for and allocates
    /// nothing.
    pub(crate) fn reclaim(&self, choice: &Choice, want: usize, waits: bool) -> usize {
        let looks = |file: &N| {
            choice.found_used();
            match file.pages().has_of(choice.account()) {
                true => 2 * file.pages().len(),
                false => 0,
            }
        };
        let start = AtomicU64::new(0);
        let hand = choice.account().map_or(&start, |group| &group.owner.files);
        self.take_from_all(hand, want, waits, looks, |file, want, visits| {
            let keep = |index| match waits {
                true => file.is_unsaved(index),
                false => file.may_be_unsaved(index),
            };
            let gone = file
                .pages()
                .reclaim_step(choice, want, visits, waits, &keep);
            // The second time it comes to each it takes those that were used
            // the first time.
            if *visits > 0 && *visits <= file.pages().len() {
                match choice.found_used() {
                    true => choice.note_used(),
                    false => *visits = 0,
                }
            }
            gone
        })
    }

    /// How many names the directories keep, `names` of each.
    #[cfg(feature = "ktest")]
    pub(crate) fn names_kept(&self, names: impl Fn(&N) -> &SpinLock<Names<K>>) -> usize {
        let files: Vec<Arc<N>> = self.files.lock().values().cloned().collect();
        files.iter().map(|file| names(file).lock().len()).sum()
    }

    /// Forgets the names of directories, `names` of each, until about `want`
    /// pages went, and returns how many. A directory whose names somebody has
    /// keeps them.
    pub(crate) fn forget_names(
        &self,
        want: usize,
        waits: bool,
        names: impl Fn(&N) -> &SpinLock<Names<K>>,
    ) -> usize {
        /// How many go before the look asks whether that is enough.
        const PIECE: usize = 64;
        self.take_from_all(
            &AtomicU64::new(0),
            want,
            waits,
            |file| names(file).try_lock().map_or(0, |names| names.len()),
            |file, _, visits| {
                let names = names(file).try_lock();
                let gone = names.map_or(0, |mut names| names.forget(PIECE));
                *visits = match gone {
                    0 => 0,
                    _ => visits.saturating_sub(gone),
                };
                pages_of::<K>(gone)
            },
        )
    }

    /// The next file from `from` on, among as many as `most`, that has pages
    /// charged to `account` or below it, or any, and how many files that took a
    /// look at. `from` becomes the place of the last one of them. Waits for
    /// spin locks.
    pub(crate) fn next_of(
        &self,
        account: Option<&Account>,
        from: &mut u64,
        most: usize,
    ) -> (usize, Option<Arc<N>>) {
        let files = self.files.lock();
        let mut place = *from;
        for seen in 0..most {
            let Some(next) = self.filled.next(place, true) else {
                return (seen, None);
            };
            (*from, place) = (next, next + 1);
            let Some(file) = self.at(&files, next) else {
                continue;
            };
            if file.pages().has_of(account) {
                return (seen + 1, Some(file.clone()));
            }
            file.leave_if_empty();
        }
        (most, None)
    }

    /// Hands `visit` the files that may have pages charged to `account` or
    /// below it, or all that have any, with no lock held and one after the
    /// other, until it returns `false`.
    pub(crate) fn each_of(&self, account: Option<&Account>, mut visit: impl FnMut(Arc<N>) -> bool) {
        let most = AT_ONCE / COME_TO;
        let mut from = 0;
        loop {
            let (seen, next) = self.next_of(account, &mut from, most);
            let goes_on = match next {
                Some(file) => visit(file),
                None => seen == most,
            };
            if !goes_on {
                return;
            }
            from += 1;
        }
    }

    /// How many of the files have pages that the list does not know of.
    #[cfg(feature = "ktest")]
    pub(crate) fn unknown(&self) -> usize {
        let files = self.files.lock();
        let is_unknown = |file: &&Arc<N>| !file.pages().is_known();
        files.values().filter(is_unknown).count()
    }
}

impl<K: Number, N: InMemory> Files for Table<'_, K, N> {
    type File = N;

    fn next(&self, from: &mut u64, most: usize) -> (usize, Option<Arc<N>>) {
        self.next_of(None, from, most.min(AT_ONCE / COME_TO))
    }
}

/// The hands of one filesystem.
pub(crate) struct Clock {
    /// Where the next [`Clock::sweep`] starts.
    sweep_from: AtomicU64,
    /// The inode that the next [`Clock::forget`] starts with.
    forget_from: AtomicU64,
    turn: SpinLock<Turn>,
}

/// The turn over the pages that programs map.
struct Turn {
    /// Its number, from 1 on.
    number: u64,
    began: Instant,
    /// Where it goes on.
    from: u64,
}

impl Clock {
    /// How long a turn takes at least. A page that some program uses more
    /// often than that is seen to be used in every turn, so it stays for as
    /// long as there is something else to take, however fast memory goes.
    const LEAST: Duration = Duration::from_secs(1);
    /// Where the turn goes on once it went through every file. No file is
    /// there.
    const OVER: u64 = u64::MAX;

    pub(crate) const fn new() -> Clock {
        Clock {
            sweep_from: AtomicU64::new(0),
            forget_from: AtomicU64::new(0),
            turn: SpinLock::new(Turn {
                number: 1,
                began: Instant::from_nanos(0),
                from: 0,
            }),
        }
    }

    /// Drops up to `want` clean pages of `files` and `choice` that no one
    /// holds or maps and that were not used since the last sweep came by, from
    /// where that ended, as [`Table::sweep`] does.
    pub(crate) fn sweep<K: Number, N: HasPages>(
        &self,
        files: &Table<'_, K, N>,
        choice: &Choice,
        want: usize,
        visits: &mut usize,
    ) -> (usize, bool) {
        files.sweep(&self.sweep_from, want, visits, |file, want, visits| {
            let keep = |index| file.may_be_unsaved(index);
            file.pages().sweep_on(choice, want, visits, &keep)
        })
    }

    /// Forgets those of `files` that nothing holds, that have no page in memory
    /// and that nobody used since it came by last, from where that ended, for
    /// as long as `visits` are left, each of which is one of them. Returns how
    /// many went, and notes in `choice` whether it left some only because they
    /// were used. Waits for spin locks only.
    pub(crate) fn forget<K: Number, N: Forgettable>(
        &self,
        files: &SpinLock<BTreeMap<K, Arc<N>>>,
        choice: &Choice,
        visits: usize,
    ) -> usize {
        let mut left = visits;
        let mut forgotten = 0;
        while left > 0 {
            let from = self.forget_from.load(Ordering::Relaxed);
            let most = left.min(INODES_AT_ONCE);
            let step = forget_some(files, from, most, |file| match goes(file) {
                Goes::Now => true,
                Goes::Later => {
                    choice.note_used();
                    false
                }
                Goes::Not => false,
            });
            let Some(step) = step else {
                break;
            };
            let next = step.next.unwrap_or(0);
            self.forget_from.store(next, Ordering::Relaxed);
            forgotten += step.forgotten;
            if step.seen == 0 && from == 0 {
                break;
            }
            left -= step.seen;
        }
        forgotten
    }

    /// The number of the turn to go on with, and the inode; `None` until it
    /// is time for the next, unless it may begin `early`.
    fn current(&self, early: bool) -> Option<(u64, u64)> {
        let mut turn = self.turn.lock();
        if turn.from == Self::OVER {
            let now = time::now();
            if !early && now.saturating_duration_since(turn.began) < Self::LEAST {
                return None;
            }
            *turn = Turn {
                number: turn.number + 1,
                // One before its time says nothing of who used a page since.
                began: if early { turn.began } else { now },
                from: 0,
            };
        }
        Some((turn.number, turn.from))
    }

    /// Has the turn `number` go on with the inode `from`, unless it is over
    /// and another began. Two CPUs that go on with one turn may come here in
    /// any order, and so take it back to a file that it went through: that
    /// one knows the last turn that went through it, and has nothing more to
    /// give to this one.
    fn go_on_from(&self, number: u64, from: u64) {
        let mut turn = self.turn.lock();
        if turn.number == number {
            turn.from = from;
        }
    }

    /// Goes on with the turn over the pages of `files` and `choice` that
    /// programs map, for as long as `visits` are left, and drops up to about
    /// `want` of those that no program used since the last turn, or with `any`
    /// of all. Returns how many it dropped, and whether the turn is over. Waits
    /// for spin locks only.
    pub(crate) fn drop_mapped(
        &self,
        files: &impl Files,
        choice: &Choice,
        want: usize,
        visits: &mut usize,
        any: bool,
    ) -> (usize, bool) {
        /// What it costs to look for the pages of one file in every address
        /// space, in pages looked at.
        const FILE: usize = 128;
        /// How many files without pages it passes before others may have the
        /// lock.
        const AT_ONCE: usize = 1024;
        let mut dropped = 0;
        let Some((turn, mut from)) = self.current(any) else {
            return (0, true);
        };
        while dropped < want && *visits > 0 {
            let most = AT_ONCE.min(*visits);
            let (seen, next) = files.next(&mut from, most);
            if next.is_none() && seen == 0 {
                self.go_on_from(turn, Self::OVER);
                return (dropped, true);
            }
            *visits -= seen;
            let mut is_over = true;
            if let Some(node) = next {
                let gone;
                (gone, is_over) = drop_mapped_of(&node, choice, turn, want - dropped, visits, any);
                dropped += gone;
                *visits = visits.saturating_sub(FILE);
            }
            from += u64::from(is_over);
            self.go_on_from(turn, from);
            sched::reschedule_if_needed();
        }
        (dropped, false)
    }
}

/// Counts the pages of what goes in smaller pieces. Many looks for memory free
/// less than a page each, and each would count for nothing by itself.
pub(crate) struct Pieces(AtomicUsize);

impl Pieces {
    pub(crate) const fn new() -> Pieces {
        Pieces(AtomicUsize::new(0))
    }

    /// How many pages are full with `count` more pieces, of which `per_page`
    /// take one.
    pub(crate) fn pages(&self, count: usize, per_page: usize) -> usize {
        let before = self.0.fetch_add(count, Ordering::Relaxed);
        (before + count) / per_page - before / per_page
    }
}

/// What a step over the inodes did.
struct Step {
    seen: usize,
    forgotten: usize,
    /// The number of the one after the last, if there is one.
    next: Option<u64>,
}

/// Takes those that `goes` picks out of `files`, among the next `most` from the
/// number `from` on. `None` without memory for that.
fn forget_some<K: Number, N: Forgettable>(
    files: &SpinLock<BTreeMap<K, Arc<N>>>,
    from: u64,
    most: usize,
    goes: impl Fn(&Arc<N>) -> bool,
) -> Option<Step> {
    let mut step = Step {
        seen: 0,
        forgotten: 0,
        next: None,
    };
    // They are freed after the lock is. It grows here, where that may reclaim.
    let mut gone: Vec<Arc<N>> = Vec::new();
    gone.try_reserve_exact(most).ok()?;
    let Ok(first) = K::try_from(from) else {
        return Some(step);
    };
    let mut files = files.lock();
    let end = files.range(first..).nth(most).map(|(&number, _)| number);
    let bounds = (
        Bound::Included(first),
        end.map_or(Bound::Unbounded, Bound::Excluded),
    );
    let picked = files.extract_if(bounds, |_, file| {
        step.seen += 1;
        goes(file)
    });
    gone.extend(picked.map(|(_, file)| file));
    drop(files);
    #[cfg(feature = "ktest")]
    crate::block::pages::LOOKS.fetch_add(step.seen as u64, Ordering::Relaxed);
    step.forgotten = gone.len();
    step.next = end.map(Into::into);
    Some(step)
}

/// Forgets up to about `want` of `files` that nothing holds and that have no
/// page in memory, whoever used them, and returns how many. Goes over all of
/// them if need be. Waits for spin locks only.
pub(crate) fn forget_any<K: Number, N: Forgettable>(
    files: &SpinLock<BTreeMap<K, Arc<N>>>,
    want: usize,
) -> usize {
    let mut forgotten = 0;
    let mut from = Some(0);
    while let Some(first) = from.filter(|_| forgotten < want) {
        let step = forget_some(files, first, INODES_AT_ONCE, |file| {
            !matches!(goes(file), Goes::Not)
        });
        let Some(step) = step else {
            break;
        };
        forgotten += step.forgotten;
        from = step.next;
        sched::reschedule_if_needed();
    }
    forgotten
}

/// [`Clock::drop_mapped`] for the file `node`: in one step, at most as many
/// pages as a table maps.
fn drop_mapped_of<N: InMemory>(
    node: &Arc<N>,
    choice: &Choice,
    turn: u64,
    want: usize,
    visits: &mut usize,
    any: bool,
) -> (usize, bool) {
    const AT_ONCE: usize = 512;
    // More than it wants, as most of them may be in use.
    let at_once = if any { want.min(AT_ONCE) } else { AT_ONCE };
    let (mut pages, mut used) = (Vec::new(), Vec::new());
    if pages.try_reserve_exact(at_once).is_err() || used.try_reserve_exact(at_once).is_err() {
        return (0, true);
    }
    let keep = |index| node.is_unsaved(index);
    let is_over = node
        .pages()
        .next_mapped(choice, turn, &mut pages, visits, any, &keep);
    if pages.is_empty() {
        return (0, is_over);
    }
    let inode: Arc<dyn Inode> = node.clone();
    let mut mappers = Mappers::default();
    if any {
        let mut locked = PageSet::new();
        mappers.find(&inode, |space| space.locked_of(&inode, &mut locked));
        pages.retain(|(index, _)| !locked.contains(*index));
    } else {
        used.resize(pages.len(), false);
        mappers.find(&inode, |space| space.age_file(&inode, &pages, &mut used));
        let mut used = used.iter();
        pages.retain(|_| used.next() == Some(&false));
    }
    pages.retain(|(_, page)| takes(choice, page));
    // Holding them, no other page comes to be at their addresses. Nobody maps
    // them again from here on, and nothing here sleeps until they are gone.
    let going = node.pages().begin_to_drop(pages, &keep);
    if !going.pages().is_empty() {
        mappers.visit(|space| space.unmap_file(&inode, going.pages()));
    }
    (going.drop_unmapped(choice, &keep), is_over)
}

/// The address spaces that map a file. One that comes to do so later keeps the
/// pages that it maps.
#[derive(Default)]
struct Mappers {
    all: Vec<Weak<Mm>>,
    /// Those visited stay until this goes: the last one to let go of an address
    /// space frees it, which may have to wait for a disk.
    held: Vec<Arc<Mm>>,
}

impl Mappers {
    /// Hands every address space to `look`, and notes those that map `inode`,
    /// as far as there is memory for that.
    fn find(&mut self, inode: &Arc<dyn Inode>, mut look: impl FnMut(&mut AddressSpace)) {
        process::for_each_mm(|mm| {
            let is_one = mm.with(|space| {
                look(space);
                space.maps_file(inode)
            });
            if is_one && self.all.try_reserve(1).is_ok() {
                self.all.push(Arc::downgrade(mm));
            }
        });
        if self.held.try_reserve_exact(self.all.len()).is_err() {
            self.all.clear();
        }
    }

    /// Hands those that are still there to `visit`, and never sleeps.
    fn visit(&mut self, mut visit: impl FnMut(&mut AddressSpace)) {
        for mm in self.all.iter().filter_map(Weak::upgrade) {
            mm.with(&mut visit);
            // There is room for all.
            self.held.push(mm);
        }
    }
}
