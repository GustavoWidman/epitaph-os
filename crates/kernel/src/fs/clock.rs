//! The clocks by which reclaim finds the pages of files that nobody needs,
//! on every filesystem that keeps its files in memory by their inodes.

use alloc::{
    collections::BTreeMap,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use vfs::{Inode, PageSet, PAGE_SIZE};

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
pub(crate) type Names<K> = BTreeMap<Vec<u8>, Option<K>>;

/// Forgets `names`, and returns about how many pages that frees.
pub(crate) fn forget_names<K>(mut names: SpinLockGuard<'_, Names<K>>) -> usize {
    let gone = core::mem::take(&mut *names);
    drop(names);
    (gone.len() * size_of::<(Vec<u8>, Option<K>)>()).div_ceil(PAGE_SIZE)
}

/// The number of a file among those of its filesystem, less than `u64::MAX`.
pub(crate) trait Number: Copy + Ord + Into<u64> + TryFrom<u64> {}

impl<K: Copy + Ord + Into<u64> + TryFrom<u64>> Number for K {}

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

    /// Goes once over all files that have something: takes `looks` at each,
    /// which `take` counts down, until `want` pages went. Returns how many
    /// did. Without `waits` it takes no lock it would wait for, and passes
    /// over what is locked. No file is held between two looks: one that is
    /// removed then would count as in use, and its blocks come back too late
    /// for a writer that waits for them.
    fn take_from_all(
        &self,
        want: usize,
        waits: bool,
        looks: impl Fn(&N) -> usize,
        take: impl Fn(&N, usize, &mut usize) -> usize,
    ) -> usize {
        let mut dropped = 0;
        let mut place = 0;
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
                let Some(next) = self.filled.next(place, waits) else {
                    return dropped;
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
                        dropped += take(file, want - dropped, &mut rest);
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
    /// every file that has some, and returns how many. Without `waits` it takes
    /// no lock it would wait for and allocates nothing.
    pub(crate) fn reclaim(&self, choice: &Choice, want: usize, waits: bool) -> usize {
        let looks = |file: &N| match file.pages().has_of(choice.account()) {
            true => 2 * file.pages().len(),
            false => 0,
        };
        self.take_from_all(want, waits, looks, |file, want, visits| {
            let keep = |index| match waits {
                true => file.is_unsaved(index),
                false => file.may_be_unsaved(index),
            };
            file.pages()
                .reclaim_step(choice, want, visits, waits, &keep)
        })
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
        self.take_from_all(
            want,
            waits,
            |_| 1,
            |file, _, visits| {
                *visits = 0;
                names(file).try_lock().map_or(0, forget_names)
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
