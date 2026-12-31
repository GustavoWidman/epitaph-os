//! Advisory locks on the bytes of a file: who holds which, what stands in
//! the way of another, how a holder's locks split and join, and who of those
//! that wait may try again. Putting them to sleep is the kernel's business.

use alloc::{collections::BTreeMap, vec::Vec};
use core::{
    iter,
    ops::Bound::{Excluded, Unbounded},
};

/// The last byte a lock may cover; one that reaches it covers whatever the
/// file grows to.
pub const LAST_BYTE: u64 = i64::MAX as u64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockKind {
    /// Any number of holders may share a byte.
    Shared,
    Exclusive,
}

/// The bytes from `first` to `last`, both included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub first: u64,
    pub last: u64,
}

/// What a filesystem is asked for that keeps the locks on its files itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockRequest {
    /// Stands for who has it: a table of files, or an open file.
    pub owner: u64,
    /// `None` to let go of what there is.
    pub kind: Option<LockKind>,
    pub span: Span,
    /// It is one of `flock`, which those of `fcntl` do not see.
    pub is_whole: bool,
}

/// What the kernel knows of a lock that a server is asked for too, or is to let
/// go of.
pub trait KnownLocks {
    /// Stands for the file, as long as somebody has it open.
    fn file(&self) -> u64;

    /// Whether nobody here has a lock in the way.
    fn is_free(&self) -> bool;

    /// Notes that the owner has the lock, or lets go of it.
    fn change(&self);

    /// Notes that nobody knows whether the server gave the lock. An exclusive
    /// one that it was to replace may have become shared there.
    fn give_up(&self);
}

impl Span {
    pub const FILE: Span = Span {
        first: 0,
        last: LAST_BYTE,
    };

    pub const fn overlaps(self, other: Span) -> bool {
        self.first <= other.last && other.first <= self.last
    }

    fn join(self, other: Span) -> Span {
        Span {
            first: self.first.min(other.first),
            last: self.last.max(other.last),
        }
    }

    /// What is left of it before and after `hole`, which it overlaps.
    fn without(self, hole: Span) -> impl Iterator<Item = Span> {
        let before = (self.first < hole.first).then(|| Span {
            first: self.first,
            last: hole.first - 1,
        });
        let after = (hole.last < self.last).then(|| Span {
            first: hole.last + 1,
            last: self.last,
        });
        [before, after].into_iter().flatten()
    }
}

/// `owner`'s lock on the bytes of `span`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lock<O> {
    pub owner: O,
    pub kind: LockKind,
    pub span: Span,
}

impl<O: Eq> Lock<O> {
    /// Whether the two cannot be held at once.
    fn excludes(&self, other: &Lock<O>) -> bool {
        self.owner != other.owner
            && self.span.overlaps(other.span)
            && (self.kind == LockKind::Exclusive || other.kind == LockKind::Exclusive)
    }
}

/// The locks on one file. Those of one owner never overlap, and two of the
/// same kind never touch.
///
/// Each call looks at a few locks of each owner, however many it has, but for
/// those that the call itself replaces or lets go of.
#[derive(Debug)]
pub struct Locks<O> {
    /// Nobody is here who has none.
    owners: BTreeMap<O, Held<O>>,
}

/// The locks of one owner.
#[derive(Debug)]
pub struct Held<O> {
    shared: Runs<O>,
    exclusive: Runs<O>,
}

/// Runs of bytes that do not touch: the last byte of each by its first, and
/// the owner as it was when it took them.
#[derive(Debug)]
struct Runs<O>(BTreeMap<u64, (u64, O)>);

impl<O: Copy> Runs<O> {
    /// The first of those that have bytes of `span`.
    fn first_in(&self, span: Span) -> Option<(Span, O)> {
        let before = self.0.range(..=span.first).next_back();
        before
            .filter(|(_, &(last, _))| last >= span.first)
            .or_else(|| self.0.range(span.first..=span.last).next())
            .map(|(&first, &(last, owner))| (Span { first, last }, owner))
    }

    /// Takes the bytes of `span` out. Returns whether any was there.
    fn take(&mut self, span: Span) -> bool {
        let mut is_hit = false;
        while let Some((run, owner)) = self.first_in(span) {
            is_hit = true;
            self.0.remove(&run.first);
            for rest in run.without(span) {
                self.0.insert(rest.first, (rest.last, owner));
            }
        }
        is_hit
    }

    /// Puts `span` in, of which it has no byte or all are to be of one run
    /// with those that touch it.
    fn put(&mut self, mut span: Span, owner: O) {
        let around = Span {
            first: span.first.saturating_sub(1),
            last: span.last.saturating_add(1),
        };
        while let Some((run, _)) = self.first_in(around) {
            self.0.remove(&run.first);
            span = span.join(run);
        }
        self.0.insert(span.first, (span.last, owner));
    }

    /// Those that start at `first` or behind it.
    fn from(&self, first: u64, kind: LockKind) -> impl Iterator<Item = Lock<O>> + '_ {
        self.0
            .range(first..)
            .map(move |(&first, &(last, owner))| Lock {
                owner,
                kind,
                span: Span { first, last },
            })
    }
}

impl<O> Default for Held<O> {
    fn default() -> Self {
        Self {
            shared: Runs(BTreeMap::new()),
            exclusive: Runs(BTreeMap::new()),
        }
    }
}

impl<O: Copy> Held<O> {
    fn is_empty(&self) -> bool {
        self.shared.0.is_empty() && self.exclusive.0.is_empty()
    }

    /// Those that start at `first` or behind it.
    fn from(&self, first: u64) -> impl Iterator<Item = Lock<O>> + '_ {
        let mut shared = self.shared.from(first, LockKind::Shared).peekable();
        let mut exclusive = self.exclusive.from(first, LockKind::Exclusive).peekable();
        iter::from_fn(move || match (shared.peek(), exclusive.peek()) {
            (Some(one), Some(other)) if one.span.first < other.span.first => shared.next(),
            (Some(_), None) => shared.next(),
            _ => exclusive.next(),
        })
    }

    /// The first that another owner's lock of `kind` on `span` cannot be held
    /// together with.
    fn conflict(&self, kind: LockKind, span: Span) -> Option<Lock<O>> {
        let of = |runs: &Runs<O>, kind| {
            let (span, owner) = runs.first_in(span)?;
            Some(Lock { owner, kind, span })
        };
        let exclusive = of(&self.exclusive, LockKind::Exclusive);
        let shared = match kind {
            LockKind::Shared => None,
            LockKind::Exclusive => of(&self.shared, LockKind::Shared),
        };
        let both = exclusive.into_iter().chain(shared);
        both.min_by_key(|held| held.span.first)
    }
}

impl<O> Default for Locks<O> {
    fn default() -> Self {
        Self {
            owners: BTreeMap::new(),
        }
    }
}

impl<O: Copy + Ord> Locks<O> {
    pub fn is_empty(&self) -> bool {
        self.owners.is_empty()
    }

    /// The locks of one owner after those of another, each by where they
    /// start.
    pub fn iter(&self) -> impl Iterator<Item = Lock<O>> + '_ {
        self.owners.values().flat_map(|held| held.from(0))
    }

    /// Those after the one of `owner` that starts at `first`, which may be
    /// gone, or all of them.
    pub fn after(&self, last: Option<(O, u64)>) -> impl Iterator<Item = Lock<O>> + '_ {
        let of_owner = last.and_then(|(owner, first)| {
            let held = self.owners.get(&owner)?;
            Some(held.from(first + 1))
        });
        let owners = last.map_or(Unbounded, |(owner, _)| Excluded(owner));
        let others = self.owners.range((owners, Unbounded));
        let others = others.flat_map(|(_, held)| held.from(0));
        of_owner.into_iter().flatten().chain(others)
    }

    /// Which kind of lock `owner` has on the first byte that it has any of.
    pub fn kind_of(&self, owner: O) -> Option<LockKind> {
        self.held_in(owner, Span::FILE).map(|held| held.kind)
    }

    /// How many locks `owner` has. Those that touch are one if they are of a
    /// kind.
    pub fn count_of(&self, owner: O) -> usize {
        let count = |held: &Held<O>| held.shared.0.len() + held.exclusive.0.len();
        self.owners.get(&owner).map_or(0, count)
    }

    /// The first lock of `owner` that has bytes of `span`.
    pub fn held_in(&self, owner: O, span: Span) -> Option<Lock<O>> {
        let held = self.owners.get(&owner)?;
        held.conflict(LockKind::Exclusive, span)
    }

    /// The first lock that `wanted` cannot be held together with.
    pub fn conflict(&self, wanted: &Lock<O>) -> Option<Lock<O>> {
        let others = self.owners.iter().filter(|(&it, _)| it != wanted.owner);
        others
            .filter_map(|(_, held)| held.conflict(wanted.kind, wanted.span))
            .min_by_key(|held| held.span.first)
    }

    /// Gives `lock`, which must have no [`Locks::conflict`], in place of
    /// what its owner holds of those bytes. Returns whether that is less than
    /// it held, which may let others in.
    pub fn lock(&mut self, lock: Lock<O>) -> bool {
        let held = self.owners.entry(lock.owner).or_default();
        let (same, other) = match lock.kind {
            LockKind::Shared => (&mut held.shared, &mut held.exclusive),
            LockKind::Exclusive => (&mut held.exclusive, &mut held.shared),
        };
        let replaces = other.take(lock.span);
        same.put(lock.span, lock.owner);
        replaces && lock.kind == LockKind::Shared
    }

    /// Takes the bytes of `span` from `owner`'s locks. Returns whether it
    /// held any.
    pub fn unlock(&mut self, owner: O, span: Span) -> bool {
        let Some(held) = self.owners.get_mut(&owner) else {
            return false;
        };
        let is_hit = held.shared.take(span) | held.exclusive.take(span);
        if held.is_empty() {
            self.owners.remove(&owner);
        }
        is_hit
    }

    /// Takes all of `owner`'s locks at once, if it held any. There can be many
    /// to free, which is for the caller to do where nobody waits.
    #[must_use]
    pub fn release(&mut self, owner: O) -> Option<Held<O>> {
        self.owners.remove(&owner)
    }
}

/// Those who wait for a lock on one file, each known by a `W`, in the order
/// they came. When locks are let go, those are called that can take theirs
/// together, and a call that comes to nothing goes on to the next.
pub struct LockWaiters<O, W> {
    waiting: Vec<Waiting<O, W>>,
}

struct Waiting<O, W> {
    who: W,
    wants: Lock<O>,
    /// Whose lock is in the way, or will be once that one took it. None for
    /// one that was called and has not tried again yet.
    behind: Option<O>,
}

impl<O, W> Default for LockWaiters<O, W> {
    fn default() -> Self {
        Self {
            waiting: Vec::new(),
        }
    }
}

impl<O: Copy + Ord, W: Clone + PartialEq> LockWaiters<O, W> {
    /// `who` tried to take `wants` and found a lock of `behind` in the way.
    /// It keeps the place it has. If it returns true, `who` had been called,
    /// and [`LockWaiters::call`] has to look for others.
    #[must_use]
    pub fn wait(&mut self, who: W, wants: Lock<O>, behind: O) -> bool {
        let behind = Some(behind);
        match self.waiting.iter_mut().find(|waiting| waiting.who == who) {
            Some(waiting) => core::mem::replace(&mut waiting.behind, behind).is_none(),
            None => {
                self.waiting.push(Waiting { who, wants, behind });
                false
            }
        }
    }

    /// `who` waits no more. If it returns true and `who` did not take the lock,
    /// [`LockWaiters::call`] has to look for others.
    #[must_use]
    pub fn leave(&mut self, who: &W) -> bool {
        let at = self.waiting.iter().position(|waiting| waiting.who == *who);
        at.is_some_and(|at| self.waiting.remove(at).behind.is_none())
    }

    /// Returns those who can go on, after one of `held` was let go or one that
    /// had been called did not take its lock. For those who wait for another
    /// than before, `may_wait` gets that one's owner, and has them go on, too,
    /// if it returns false.
    pub fn call(
        &mut self,
        held: &Locks<O>,
        mut may_wait: impl FnMut(&W, &Lock<O>, O) -> bool,
    ) -> Vec<W> {
        let is_exclusive = |lock: &Lock<O>| lock.kind == LockKind::Exclusive;
        // What those take that were called.
        let taken = self.waiting.iter().filter(|it| it.behind.is_none());
        let (mut exclusive, mut shared): (Vec<_>, Vec<_>) =
            taken.map(|it| it.wants).partition(is_exclusive);
        let mut called = Vec::new();
        for waiting in &mut self.waiting {
            let Some(behind) = waiting.behind else {
                continue;
            };
            let wants = waiting.wants;
            let of_shared = if is_exclusive(&wants) {
                &shared[..]
            } else {
                &[]
            };
            let mut taken = exclusive.iter().chain(of_shared);
            let next = (held.conflict(&wants))
                .or_else(|| taken.find(|taken| taken.excludes(&wants)).copied());
            match next {
                Some(next) if next.owner == behind => continue,
                Some(next) if may_wait(&waiting.who, &wants, next.owner) => {
                    waiting.behind = Some(next.owner);
                    continue;
                }
                // It finds out for itself what keeps it from waiting.
                Some(_) => {}
                None if is_exclusive(&wants) => exclusive.push(wants),
                None => shared.push(wants),
            }
            waiting.behind = None;
            called.push(waiting.who.clone());
        }
        called
    }
}
