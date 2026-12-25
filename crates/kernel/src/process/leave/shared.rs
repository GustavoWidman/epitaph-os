//! What several processes or threads may have together. The record has each
//! once, with a number that all of them name.

use alloc::{sync::Arc, vec::Vec};

use abi::Errno;
use handover::sort_by_key;

use crate::kexec::memory::push;

/// Each once, in the order of their addresses. The number of one is its place,
/// counted from 1.
pub struct Shared<T>(Vec<Arc<T>>);

impl<T> Shared<T> {
    /// The things in `all`, which may have one several times.
    pub fn of(all: impl Iterator<Item = Arc<T>>) -> Result<Self, Errno> {
        let mut found: Vec<Arc<T>> = Vec::new();
        for one in all {
            push(&mut found, one)?;
        }
        sort_by_key(&mut found, address);
        found.dedup_by(|one, before| Arc::ptr_eq(one, before));
        Ok(Self(found))
    }

    pub fn number_of(&self, one: &Arc<T>) -> Result<u32, Errno> {
        let place = self.0.binary_search_by_key(&address(one), address);
        // It came after the list was made.
        place.map(number).map_err(|_| Errno::EAGAIN)
    }

    /// The number of the one at `address`, if it is one of these.
    pub fn number_at(&self, address: usize) -> Option<u32> {
        let place = self
            .0
            .binary_search_by_key(&address, |one| self::address(one));
        place.ok().map(number)
    }

    /// Each with its number.
    pub fn all(&self) -> impl Iterator<Item = (u32, &Arc<T>)> {
        let all = self.0.iter().enumerate();
        all.map(|(place, one)| (number(place), one))
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// All in the order of their numbers.
    pub fn list(&self) -> &[Arc<T>] {
        &self.0
    }

    pub fn into_all(self) -> Vec<Arc<T>> {
        self.0
    }
}

fn number(place: usize) -> u32 {
    place as u32 + 1
}

fn address<T>(one: &Arc<T>) -> usize {
    Arc::as_ptr(one).addr()
}
