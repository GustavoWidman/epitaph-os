//! When each part of what is on its way was sent.

use alloc::{
    collections::{TryReserveError, VecDeque},
    vec::Vec,
};

use super::seq::Seq;
use crate::time::Instant;

/// Data that was sent at one time or nearly so, from the end of the record before.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Record {
    pub end: Seq,
    pub is_repeat: bool,
    /// Several writes share it, of which `at` is the time of the last.
    pub is_shared: bool,
    pub at: Instant,
}

/// The records of a connection in order. The first needs no memory of its own,
/// so a connection that never has more on its way than a request allocates
/// nothing.
#[derive(Default)]
pub struct Records {
    first: Option<Record>,
    /// Those after `first`, none without it.
    more: VecDeque<Record>,
}

impl Records {
    pub fn from_vec(records: Vec<Record>) -> Records {
        let mut more = VecDeque::from(records);
        Records {
            first: more.pop_front(),
            more,
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = &Record> {
        self.first.iter().chain(&self.more)
    }

    pub fn to_vec(&self) -> Result<Vec<Record>, TryReserveError> {
        let mut records = Vec::new();
        records.try_reserve_exact(self.len())?;
        records.extend(self.iter());
        Ok(records)
    }

    pub fn len(&self) -> usize {
        usize::from(self.first.is_some()) + self.more.len()
    }

    pub fn is_empty(&self) -> bool {
        self.first.is_none()
    }

    /// How many it has room for without `first`.
    pub fn spare(&self) -> usize {
        self.more.capacity()
    }

    pub fn get(&self, index: usize) -> Option<Record> {
        match index.checked_sub(1) {
            None => self.first,
            Some(index) => self.more.get(index).copied(),
        }
    }

    pub fn last_mut(&mut self) -> Option<&mut Record> {
        self.more.back_mut().or(self.first.as_mut())
    }

    pub fn push(&mut self, record: Record) {
        match self.first {
            None => self.first = Some(record),
            Some(_) => self.more.push_back(record),
        }
    }

    /// Forgets the first.
    pub fn pop(&mut self) {
        self.first = self.more.pop_front();
    }

    /// Forgets all that end by `end`.
    pub fn drop_until(&mut self, end: Seq) {
        while self.first.is_some_and(|record| record.end <= end) {
            self.pop();
        }
    }

    /// How many end by `end`.
    pub fn count_until(&self, end: Seq) -> usize {
        match self.first {
            Some(first) if first.end <= end => {
                1 + self.more.partition_point(|record| record.end <= end)
            }
            _ => 0,
        }
    }

    /// Changes them at any place.
    pub fn edit(&mut self, change: impl FnOnce(&mut VecDeque<Record>)) {
        if let Some(first) = self.first.take() {
            self.more.push_front(first);
        }
        change(&mut self.more);
        self.first = self.more.pop_front();
    }
}
