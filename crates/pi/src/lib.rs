//! Locks that lend their owner the rank of the best task that waits for them,
//! without a kernel: who owns and who waits for each, whom an unlock hands
//! it to, and what rank is lent along a chain of owners that wait themselves.
//!
//! A lock is known here from its first waiter on until the last one is gone.
//! Only a real-time rank is lent: ordinary tasks share a CPU by weight, which
//! a lock does not change.

#![no_std]

extern crate alloc;

#[cfg(test)]
mod tests;

use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use core::cmp::Reverse;

use sched::Rank;

/// How many owners in a row may wait for the next one, and how many tasks a
/// rank is passed on to at most.
pub const LONGEST_CHAIN: usize = 64;

/// The task would wait for itself, or at the end of too long a chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deadlock;

/// The ranks that tasks are lent from here on, [`Rank::NOTHING`] for none.
pub type Lent<T> = Vec<(T, Rank)>;

/// The best rank first, and of one rank who came first.
type Place = (Reverse<Rank>, u64);

struct Lock<T> {
    owner: T,
    waiters: BTreeMap<Place, T>,
    /// The owner got it from one that ended, and has yet to say so in memory.
    is_unsettled: bool,
}

impl<T> Lock<T> {
    /// The rank of the best waiter.
    fn best(&self) -> Reverse<Rank> {
        let first = self.waiters.first_key_value();
        first.map_or(Reverse(Rank::NOTHING), |(place, _)| place.0)
    }
}

/// What a task has to do with locks that others wait for, or it does.
struct Part<K> {
    /// Each with the rank of its best waiter.
    owns: BTreeSet<(Reverse<Rank>, K)>,
    /// The lock, and the place among those who wait for it.
    waits: Option<(K, Place)>,
    /// Its own rank, as long as it waits.
    rank: Rank,
    lent: Rank,
}

impl<K> Part<K> {
    const NONE: Part<K> = Part {
        owns: BTreeSet::new(),
        waits: None,
        rank: Rank::NOTHING,
        lent: Rank::NOTHING,
    };

    /// The rank as which it waits: its own or what it is lent, and
    /// [`Rank::ORDINARY`] at least.
    fn waits_as(&self) -> Rank {
        self.rank.max(self.lent).max(Rank::ORDINARY)
    }
}

/// All locks that tasks `T` wait for, by their keys `K`.
pub struct Locks<K, T> {
    locks: BTreeMap<K, Lock<T>>,
    parts: BTreeMap<T, Part<K>>,
    /// How many places were given out.
    places: u64,
}

impl<K: Copy + Ord, T: Clone + Ord> Locks<K, T> {
    pub const fn new() -> Locks<K, T> {
        Locks {
            locks: BTreeMap::new(),
            parts: BTreeMap::new(),
            places: 0,
        }
    }

    /// The owner of a lock that somebody waits for, or that is unsettled.
    pub fn owner(&self, key: K) -> Option<&T> {
        self.locks.get(&key).map(|lock| &lock.owner)
    }

    /// Whether the owner has yet to [`Locks::settle`] the lock.
    pub fn is_unsettled(&self, key: K) -> bool {
        self.locks.get(&key).is_some_and(|lock| lock.is_unsettled)
    }

    /// Whom an unlock hands the lock to.
    pub fn next(&self, key: K) -> Option<&T> {
        let best = self.locks.get(&key)?.waiters.first_key_value()?;
        Some(best.1)
    }

    /// The lock that `task` waits for.
    pub fn waits_for(&self, task: &T) -> Option<K> {
        self.parts.get(task)?.waits.map(|(key, _)| key)
    }

    /// A lock that `task` owns and that is known here.
    pub fn first_owned(&self, task: &T) -> Option<K> {
        let first = self.parts.get(task)?.owns.first()?;
        Some(first.1)
    }

    /// Has `task`, whose own rank is `rank`, wait for the lock `key`, which
    /// `owner` has if nobody waits for it yet.
    pub fn wait(&mut self, key: K, owner: &T, task: &T, rank: Rank) -> Result<Lent<T>, Deadlock> {
        let owner = self.owner(key).unwrap_or(owner).clone();
        self.check_chain(&owner, task)?;
        if !self.locks.contains_key(&key) {
            self.add(key, owner.clone());
        }
        self.part(task).rank = rank;
        self.queue(key, task);
        Ok(self.lend(owner))
    }

    /// `task` waits no longer. `None` if it does not, as it has the lock.
    pub fn leave(&mut self, task: &T) -> Option<Lent<T>> {
        let (key, place) = self.parts.get_mut(task)?.waits.take()?;
        self.forget_idle(task);
        self.change(key, |lock| lock.waiters.remove(&place));
        let owner = self.owner(key)?.clone();
        self.remove_idle(key);
        Some(self.lend(owner))
    }

    /// Hands the lock to the best of its waiters, who has to
    /// [`Locks::settle`] it if it `is_unsettled`. Returns that one.
    pub fn hand_over(&mut self, key: K, is_unsettled: bool) -> Option<(T, Lent<T>)> {
        let lock = self.locks.get_mut(&key)?;
        let was = lock.best();
        let (_, new) = lock.waiters.pop_first()?;
        let old = core::mem::replace(&mut lock.owner, new.clone());
        lock.is_unsettled = is_unsettled;
        let best = lock.best();
        self.disown(&old, (was, key));
        let part = self.part(&new);
        part.waits = None;
        part.owns.insert((best, key));
        self.remove_idle(key);
        let mut lent = self.lend(old);
        lent.extend(self.lend(new.clone()));
        Some((new, lent))
    }

    /// The owner has said in memory that it has the lock.
    pub fn settle(&mut self, key: K) {
        if let Some(lock) = self.locks.get_mut(&key) {
            lock.is_unsettled = false;
        }
        self.remove_idle(key);
    }

    /// The own rank of `task` is `rank` from here on.
    pub fn rerank(&mut self, task: &T, rank: Rank) -> Lent<T> {
        match self.parts.get_mut(task) {
            Some(part) if part.waits.is_some() => part.rank = rank,
            _ => return Vec::new(),
        }
        match self.sort_anew(task) {
            Some(owner) => self.lend(owner),
            None => Vec::new(),
        }
    }

    fn part(&mut self, task: &T) -> &mut Part<K> {
        self.parts.entry(task.clone()).or_insert(Part::NONE)
    }

    fn add(&mut self, key: K, owner: T) {
        let lock = Lock {
            owner: owner.clone(),
            waiters: BTreeMap::new(),
            is_unsettled: false,
        };
        self.part(&owner).owns.insert((lock.best(), key));
        self.locks.insert(key, lock);
    }

    fn disown(&mut self, owner: &T, owned: (Reverse<Rank>, K)) {
        if let Some(part) = self.parts.get_mut(owner) {
            part.owns.remove(&owned);
        }
        self.forget_idle(owner);
    }

    /// Changes who waits for the lock `key`, and what its owner has of it.
    fn change<R>(&mut self, key: K, change: impl FnOnce(&mut Lock<T>) -> R) {
        let Some(lock) = self.locks.get_mut(&key) else {
            return;
        };
        let was = lock.best();
        change(lock);
        let best = lock.best();
        if best == was {
            return;
        }
        if let Some(part) = self.parts.get_mut(&lock.owner) {
            part.owns.remove(&(was, key));
            part.owns.insert((best, key));
        }
    }

    /// Puts `task` behind its equals among those who wait for the lock `key`.
    fn queue(&mut self, key: K, task: &T) {
        self.places += 1;
        let turn = self.places;
        let part = self.part(task);
        let place = (Reverse(part.waits_as()), turn);
        part.waits = Some((key, place));
        self.change(key, |lock| lock.waiters.insert(place, task.clone()));
    }

    /// Forgets a lock that nobody waits for.
    fn remove_idle(&mut self, key: K) {
        let is_idle = |lock: &Lock<T>| lock.waiters.is_empty() && !lock.is_unsettled;
        if self.locks.get(&key).is_some_and(is_idle) {
            if let Some(lock) = self.locks.remove(&key) {
                self.disown(&lock.owner, (lock.best(), key));
            }
        }
    }

    /// Forgets a task that has nothing to do with any lock.
    fn forget_idle(&mut self, task: &T) {
        let is_idle = |part: &Part<K>| {
            part.owns.is_empty() && part.waits.is_none() && part.lent == Rank::NOTHING
        };
        if self.parts.get(task).is_some_and(is_idle) {
            self.parts.remove(task);
        }
    }

    /// Fails if `task` is one of those that `owner` waits for in the end.
    fn check_chain(&self, owner: &T, task: &T) -> Result<(), Deadlock> {
        let mut at = owner;
        for _ in 0..=LONGEST_CHAIN {
            if at == task {
                return Err(Deadlock);
            }
            let Some(next) = self.waits_for(at).and_then(|key| self.owner(key)) else {
                return Ok(());
            };
            at = next;
        }
        Err(Deadlock)
    }

    /// Lends `task` what those who wait for its locks have, and passes that
    /// on to the owner of the lock it waits for itself. A chain that was made
    /// from its far end on can be longer than what one call goes along. The
    /// rest of it is lent what it was until a call reaches it.
    fn lend(&mut self, mut task: T) -> Lent<T> {
        let mut changes = Vec::new();
        for _ in 0..LONGEST_CHAIN {
            let Some(part) = self.parts.get(&task) else {
                break;
            };
            let best = part.owns.first().map(|(best, _)| best.0);
            let lent = best.filter(|rank| rank.is_realtime());
            let lent = lent.unwrap_or(Rank::NOTHING);
            if lent == part.lent {
                self.forget_idle(&task);
                break;
            }
            self.part(&task).lent = lent;
            changes.push((task.clone(), lent));
            let owner = self.sort_anew(&task);
            self.forget_idle(&task);
            match owner {
                Some(owner) => task = owner,
                None => break,
            }
        }
        changes
    }

    /// Puts `task` where its rank belongs among those who wait for the same
    /// lock, behind its equals. Returns the owner, unless nothing changed.
    fn sort_anew(&mut self, task: &T) -> Option<T> {
        let part = self.parts.get(task)?;
        let (key, place) = part.waits?;
        if place.0 == Reverse(part.waits_as()) {
            return None;
        }
        self.change(key, |lock| lock.waiters.remove(&place));
        self.queue(key, task);
        self.owner(key).cloned()
    }
}

impl<K: Copy + Ord, T: Clone + Ord> Default for Locks<K, T> {
    fn default() -> Locks<K, T> {
        Locks::new()
    }
}
