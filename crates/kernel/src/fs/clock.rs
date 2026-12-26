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

use vfs::{Inode, PageSet};

use crate::{
    block::pages::{takes, Pages},
    cgroup::memory::Choice,
    mm::user::AddressSpace,
    process::{self, Mm},
    sched,
    sync::SpinLock,
    time::{self, Instant},
};

/// A file with pages in memory.
pub(super) trait InMemory: Inode + 'static {
    fn pages(&self) -> &Pages;

    /// Whether the disk does not have the page at `index` yet.
    fn is_unsaved(&self, index: u64) -> bool;

    /// The same without a wait for a lock: `true` when that is not known.
    fn may_be_unsaved(&self, index: u64) -> bool;
}

/// A mounted filesystem whose files the clocks go over.
pub(super) trait Clocked {
    /// See [`Clock::drop_mapped`].
    fn drop_mapped(
        &self,
        choice: &Choice,
        want: usize,
        visits: &mut usize,
        any: bool,
    ) -> (usize, bool);
}

/// The files that a filesystem has in memory, each with a number that is less
/// than `u64::MAX`.
pub(super) trait Files {
    type File: InMemory;

    /// The first file with pages from the number `from` on, among as many as
    /// `most`, and how many that took a look at. `from` becomes the number of
    /// the last one of them.
    fn next(&self, from: &mut u64, most: usize) -> (usize, Option<Arc<Self::File>>);
}

impl<K, N> Files for SpinLock<BTreeMap<K, Arc<N>>>
where
    K: Copy + Ord + Into<u64> + TryFrom<u64>,
    N: InMemory,
{
    type File = N;

    fn next(&self, from: &mut u64, most: usize) -> (usize, Option<Arc<N>>) {
        let Ok(first) = K::try_from(*from) else {
            return (0, None);
        };
        let mut seen = 0;
        let nodes = self.lock();
        let next = nodes.range(first..).take(most).find(|(&number, node)| {
            seen += 1;
            *from = number.into();
            !node.pages().is_empty()
        });
        (seen, next.map(|(_, node)| node.clone()))
    }
}

/// [`Clock::sweep`] over `files`, from the one at `hand` on. `sweep_on` is
/// [`Pages::sweep_on`] for the pages of one.
pub(super) fn sweep<K, N>(
    hand: &AtomicU64,
    files: &SpinLock<BTreeMap<K, Arc<N>>>,
    want: usize,
    visits: &mut usize,
    sweep_on: impl Fn(&N, usize, &mut usize) -> (usize, bool),
) -> usize
where
    K: Copy + Ord + Into<u64> + TryFrom<u64>,
{
    let from = K::try_from(hand.load(Ordering::Relaxed));
    let (Some(files), Ok(from)) = (files.try_lock(), from) else {
        return 0;
    };
    let mut dropped = 0;
    for (&number, file) in files.range(from..).chain(files.range(..from)) {
        let mut is_over = false;
        *visits = visits.saturating_sub(1);
        while !is_over && dropped < want && *visits > 0 {
            let gone;
            (gone, is_over) = sweep_on(file, want - dropped, visits);
            dropped += gone;
        }
        if !is_over {
            hand.store(number.into(), Ordering::Relaxed);
            break;
        }
    }
    dropped
}

/// The hands of one filesystem.
pub(super) struct Clock {
    /// The inode that the next [`Clock::sweep`] starts with.
    sweep_from: AtomicU64,
    turn: SpinLock<Turn>,
}

/// The turn over the pages that programs map.
struct Turn {
    /// Its number, from 1 on.
    number: u64,
    began: Instant,
    /// The inode it goes on with.
    from: u64,
}

impl Clock {
    /// How long a turn takes at least. A page that some program uses more
    /// often than that is seen to be used in every turn, so it stays for as
    /// long as there is something else to take, however fast memory goes.
    const LEAST: Duration = Duration::from_secs(1);
    /// Where the turn goes on once it went through every file. No inode has
    /// the number.
    const OVER: u64 = u64::MAX;

    pub(super) fn new() -> Clock {
        Clock {
            sweep_from: AtomicU64::new(0),
            turn: SpinLock::new(Turn {
                number: 1,
                began: Instant::from_nanos(0),
                from: 0,
            }),
        }
    }

    /// Drops up to `want` clean pages of `nodes` and `choice` that no one
    /// holds or maps and that were not used since the last sweep came by, from
    /// where that ended, for as long as `visits` are left: each file is one,
    /// and each of its pages. Takes no lock it would wait for and allocates nothing.
    pub(super) fn sweep<K, N>(
        &self,
        nodes: &SpinLock<BTreeMap<K, Arc<N>>>,
        choice: &Choice,
        want: usize,
        visits: &mut usize,
    ) -> usize
    where
        K: Copy + Ord + Into<u64> + TryFrom<u64>,
        N: InMemory,
    {
        sweep(
            &self.sweep_from,
            nodes,
            want,
            visits,
            |node, want, visits| {
                let keep = |index| node.may_be_unsaved(index);
                node.pages().sweep_on(choice, want, visits, &keep)
            },
        )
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
    /// programs map, for as long as `visits` are left, and drops up to about `want` of those
    /// that no program used since the last turn, or with `any` of all.
    /// Returns how many it dropped, and whether the turn is over. Waits for
    /// spin locks only.
    pub(super) fn drop_mapped(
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
            if next.is_none() && seen < most {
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
