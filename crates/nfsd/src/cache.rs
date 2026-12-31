//! What a program was asked and what it said. Its answers hold for a while. A
//! question stays until it is answered, however often it comes up, so the
//! client that asks again later finds what the first request asked for.

use alloc::vec::Vec;
use core::hash::Hash;

use crate::{
    address::{pick, Candidate, Place},
    table::{Index, Secret, Table},
    Outcome, Status,
};

/// Questions without an answer.
const QUESTIONS: usize = 300;
/// Of those, the ones that came up for one place.
const QUESTIONS_BESIDE: usize = 8;
/// Things that are known or asked for.
const ENTRIES: usize = 4096;
/// After this time an unanswered question is asked again, in nanoseconds: the
/// program may have ended with it.
const PATIENCE: u64 = 60_000_000_000;

const SECOND: u64 = 1_000_000_000;

#[derive(Debug)]
struct Entry<K, V> {
    key: K,
    hash: u64,
    /// Where the client is that it came up for first.
    from: Place,
    known: Option<Known<V>>,
    question: Option<Question>,
}

#[derive(Debug)]
struct Known<V> {
    value: Option<V>,
    since: u64,
    until: u64,
}

#[derive(Clone, Copy, Debug)]
struct Question {
    since: u64,
    /// The place in the row of questions.
    order: u64,
    was_read: bool,
}

/// What is known of something.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Found<V> {
    Is(V),
    /// There is no such thing.
    Nothing,
    /// The program is asked, or will be if the client tries again.
    Asked,
}

/// A clock that programs know, and one that nobody sets.
#[derive(Clone, Copy, Debug)]
pub struct Now {
    /// Seconds since 1970.
    pub wall: i64,
    /// Nanoseconds.
    pub steady: u64,
}

#[derive(Debug)]
pub struct Cache<K, V> {
    entries: Table<Entry<K, V>>,
    index: Index,
    secret: Secret,
    questions: usize,
    order: u64,
}

impl<K: Hash + Eq, V: Clone> Cache<K, V> {
    pub const fn new(random: [u64; 2]) -> Cache<K, V> {
        Cache {
            entries: Table::new(),
            index: Index::new(),
            secret: Secret(random),
            questions: 0,
            order: 0,
        }
    }

    fn find(&self, hash: u64, key: &K) -> Option<u32> {
        let same = |&place: &u32| self.entries.get(place).is_some_and(|e| e.key == *key);
        self.index.find(hash).find(same)
    }

    /// Looks something up for a client at `from`. It becomes a question if
    /// nothing is known of it, or if that is getting old.
    pub fn look_up(&mut self, now: u64, key: K, from: Place) -> Found<V> {
        let hash = self.secret.hash(&key);
        let place = match self.find(hash, &key) {
            Some(place) => place,
            None => match self.add(key, hash, from, now) {
                Ok(place) => place,
                Err(_) => return Found::Asked,
            },
        };
        let Some(entry) = self.entries.get(place) else {
            return Found::Asked;
        };
        let known = entry.known.as_ref().filter(|known| now < known.until);
        let found = match known {
            None => Found::Asked,
            Some(known) => known.value.clone().map_or(Found::Nothing, Found::Is),
        };
        if known.is_none_or(|known| known.is_old(now)) {
            self.ask(place, now);
        }
        found
    }

    /// Makes a question of an entry, if there is room for one more.
    fn ask(&mut self, place: u32, now: u64) {
        let Some(entry) = self.entries.get_mut(place) else {
            return;
        };
        if let Some(question) = &mut entry.question {
            if now.saturating_sub(question.since) >= PATIENCE {
                question.since = now;
                question.order = self.order;
                question.was_read = false;
                self.order = self.order.wrapping_add(1);
            }
            return;
        }
        let from = entry.from;
        if self.questions >= QUESTIONS || self.questions_for(from) >= QUESTIONS_BESIDE {
            return;
        }
        let question = Question {
            since: now,
            order: self.order,
            was_read: false,
        };
        if let Some(entry) = self.entries.get_mut(place) {
            entry.question = Some(question);
            self.order = self.order.wrapping_add(1);
            self.questions = self.questions.saturating_add(1);
        }
    }

    fn questions_for(&self, from: Place) -> usize {
        let entries = self.entries.iter();
        entries
            .filter(|(_, entry)| entry.question.is_some() && entry.from == from)
            .count()
    }

    fn add(&mut self, key: K, hash: u64, from: Place, now: u64) -> Outcome<u32> {
        if self.entries.len() >= ENTRIES {
            self.make_room(now)?;
        }
        self.index.reserve()?;
        let place = self.entries.insert(Entry {
            key,
            hash,
            from,
            known: None,
            question: None,
        })?;
        self.index.insert(hash, place)?;
        Ok(place)
    }

    fn remove(&mut self, place: u32) {
        if let Some(entry) = self.entries.remove(place) {
            self.index.remove(entry.hash, place);
            if entry.question.is_some() {
                self.questions = self.questions.saturating_sub(1);
            }
        }
    }

    /// Forgets what does not hold any more. If all does, forgets what is of no
    /// use to the place that has the most of it: whatever there is not, or else
    /// the oldest thing.
    fn make_room(&mut self, now: u64) -> Outcome<()> {
        self.retain(|entry| entry.known.as_ref().is_some_and(|known| now < known.until))?;
        if self.entries.len() < ENTRIES {
            return Ok(());
        }
        let mut candidates = Vec::new();
        candidates
            .try_reserve_exact(self.entries.len())
            .map_err(|_| Status::DELAY)?;
        candidates.extend(self.entries.iter().map(|(id, entry)| Candidate {
            place: entry.from,
            since: entry.known.as_ref().map_or(0, |known| known.since),
            id,
        }));
        let oldest = pick(&mut candidates).ok_or(Status::DELAY)?;
        let from = self.entries.get(oldest).map(|entry| entry.from);
        self.retain(|entry| {
            let is_something = entry.known.as_ref().is_some_and(|one| one.value.is_some());
            Some(entry.from) != from || is_something
        })?;
        if self.entries.len() >= ENTRIES {
            self.remove(oldest);
        }
        Ok(())
    }

    /// Keeps those that are asked for, too.
    fn retain(&mut self, keep: impl Fn(&Entry<K, V>) -> bool) -> Outcome<()> {
        let mut gone = Vec::new();
        for (place, entry) in self.entries.iter() {
            if entry.question.is_none() && !keep(entry) {
                gone.try_reserve(1).map_err(|_| Status::DELAY)?;
                gone.push(place);
            }
        }
        gone.into_iter().for_each(|place| self.remove(place));
        Ok(())
    }

    /// How often something became a question. If that changes the program has
    /// something to read.
    pub fn asked(&self) -> u64 {
        self.order
    }

    /// Whether the program has yet to answer something.
    pub fn is_asked(&self) -> bool {
        self.questions > 0
    }

    /// Whether the program has something to read.
    pub fn has_question(&self) -> bool {
        self.unread().next().is_some()
    }

    fn unread(&self) -> impl Iterator<Item = (u64, u32)> + '_ {
        self.entries.iter().filter_map(|(place, entry)| {
            let question = entry.question.filter(|question| !question.was_read)?;
            Some((question.order, place))
        })
    }

    /// The oldest question that nobody has read, which counts as read from
    /// here on.
    pub fn next_question(&mut self) -> Option<&K> {
        let (_, place) = self.unread().min()?;
        let entry = self.entries.get_mut(place)?;
        entry.question.as_mut()?.was_read = true;
        Some(&entry.key)
    }

    /// Whoever read the questions is gone, so another one has to.
    pub fn ask_again(&mut self) {
        let entries = self.entries.iter_mut();
        let questions = entries.filter_map(|(_, entry)| entry.question.as_mut());
        questions.for_each(|question| question.was_read = false);
    }

    /// Takes in what the program says, whether it was asked or not. `until` is
    /// in seconds since 1970.
    pub fn tell(
        &mut self,
        now: Now,
        key: K,
        from: Place,
        until: i64,
        value: Option<V>,
    ) -> Outcome<()> {
        let hash = self.secret.hash(&key);
        let left = u64::try_from(until.saturating_sub(now.wall)).unwrap_or(0);
        let known = Known {
            value,
            since: now.steady,
            until: now.steady.saturating_add(left.saturating_mul(SECOND)),
        };
        let place = match self.find(hash, &key) {
            Some(place) => place,
            None => self.add(key, hash, from, now.steady)?,
        };
        let entry = self.entries.get_mut(place).ok_or(Status::SERVERFAULT)?;
        entry.known = Some(known);
        if entry.question.take().is_some() {
            self.questions = self.questions.saturating_sub(1);
        }
        Ok(())
    }

    /// Forgets all that is known. Questions stay.
    pub fn flush(&mut self) {
        self.entries
            .iter_mut()
            .for_each(|(_, entry)| entry.known = None);
        // Without memory for a list of them they stay, and say nothing.
        let _ = self.retain(|_| false);
    }

    /// All that is known and holds, with the seconds that it still does.
    pub fn iter(&self, now: u64) -> impl Iterator<Item = (&K, Option<&V>, u64)> {
        self.entries.iter().filter_map(move |(_, entry)| {
            let known = entry.known.as_ref()?;
            let left = known.until.checked_sub(now).filter(|&left| left > 0)?;
            let seconds = left.checked_div(SECOND).unwrap_or(0);
            Some((&entry.key, known.value.as_ref(), seconds))
        })
    }
}

impl<V> Known<V> {
    /// Whether more than half of its time is over. It is asked for again then,
    /// so that no request has to wait when it is at its end.
    fn is_old(&self, now: u64) -> bool {
        let gone = now.saturating_sub(self.since);
        gone > self.until.saturating_sub(now)
    }
}
