//! Advisory locks on the bytes of a file: who holds which, what stands in
//! the way of another, how a holder's locks split and join, and who of those
//! that wait may try again. Putting them to sleep is the kernel's business.

use alloc::vec::Vec;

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

impl Span {
    pub const FILE: Span = Span {
        first: 0,
        last: LAST_BYTE,
    };

    pub const fn overlaps(self, other: Span) -> bool {
        self.first <= other.last && other.first <= self.last
    }

    /// Whether no byte lies between the two.
    const fn touches(self, other: Span) -> bool {
        self.first <= other.last.saturating_add(1) && other.first <= self.last.saturating_add(1)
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
#[derive(Debug)]
pub struct Locks<O> {
    /// In the order of their first byte.
    held: Vec<Lock<O>>,
}

impl<O> Default for Locks<O> {
    fn default() -> Self {
        Self { held: Vec::new() }
    }
}

impl<O: Copy + Eq> Locks<O> {
    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &Lock<O>> {
        self.held.iter()
    }

    /// The first lock that `wanted` cannot be held together with.
    pub fn conflict(&self, wanted: &Lock<O>) -> Option<Lock<O>> {
        self.held.iter().find(|held| held.excludes(wanted)).copied()
    }

    /// Gives `lock`, which must have no [`Locks::conflict`], in place of
    /// what its owner holds of those bytes. Returns whether that is less than
    /// it held, which may let others in.
    pub fn lock(&mut self, lock: Lock<O>) -> bool {
        let replaces_more = lock.kind == LockKind::Shared
            && self.held.iter().any(|held| {
                held.owner == lock.owner
                    && held.kind == LockKind::Exclusive
                    && held.span.overlaps(lock.span)
            });
        let mut span = lock.span;
        self.held.retain(|held| {
            let joins =
                held.owner == lock.owner && held.kind == lock.kind && held.span.touches(lock.span);
            if joins {
                span = span.join(held.span);
            }
            !joins
        });
        self.unlock(lock.owner, lock.span);
        let at = self
            .held
            .partition_point(|held| held.span.first < span.first);
        self.held.insert(at, Lock { span, ..lock });
        replaces_more
    }

    /// Takes the bytes of `span` from `owner`'s locks. Returns whether it
    /// held any.
    pub fn unlock(&mut self, owner: O, span: Span) -> bool {
        let hit = |held: &Lock<O>| held.owner == owner && held.span.overlaps(span);
        if !self.held.iter().any(hit) {
            return false;
        }
        let left = self.held.extract_if(.., |held| hit(held));
        let left: Vec<Lock<O>> = left
            .flat_map(|held| {
                held.span
                    .without(span)
                    .map(move |span| Lock { span, ..held })
            })
            .collect();
        self.held.extend(left);
        self.held.sort_by_key(|held| held.span.first);
        true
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

impl<O: Copy + Eq, W: Clone + PartialEq> LockWaiters<O, W> {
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
