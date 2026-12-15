//! Advisory locks on the bytes of a file: who holds which, what stands in
//! the way of another, and how a holder's locks split and join. Waiting for
//! one is the kernel's business.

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
        self.held
            .iter()
            .find(|held| {
                held.owner != wanted.owner
                    && held.span.overlaps(wanted.span)
                    && (held.kind == LockKind::Exclusive || wanted.kind == LockKind::Exclusive)
            })
            .copied()
    }

    /// Gives `lock`, which must have no [`Locks::conflict`], in place of
    /// what its owner holds of those bytes.
    pub fn lock(&mut self, lock: Lock<O>) {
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
