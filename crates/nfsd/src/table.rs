//! Tables that grow only if there is memory for it.

use alloc::vec::Vec;
use core::{
    hash::{Hash, Hasher},
    mem::size_of,
};

use crate::{Outcome, Status};

/// Things that are known by the number of their place. A place is used again
/// after what was there is gone.
#[derive(Debug)]
pub struct Table<T> {
    places: Vec<Slot<T>>,
    /// The first free place.
    free: Option<u32>,
    count: usize,
}

#[derive(Debug)]
enum Slot<T> {
    Used(T),
    Free { next: Option<u32> },
}

fn index(place: u32) -> usize {
    usize::try_from(place).unwrap_or(usize::MAX)
}

impl<T> Table<T> {
    /// The bytes of a place.
    pub const PLACE: usize = size_of::<Slot<T>>();

    pub const fn new() -> Table<T> {
        Table {
            places: Vec::new(),
            free: None,
            count: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn get(&self, place: u32) -> Option<&T> {
        match self.places.get(index(place))? {
            Slot::Used(value) => Some(value),
            Slot::Free { .. } => None,
        }
    }

    pub fn get_mut(&mut self, place: u32) -> Option<&mut T> {
        match self.places.get_mut(index(place))? {
            Slot::Used(value) => Some(value),
            Slot::Free { .. } => None,
        }
    }

    /// Has the next [`insert`](Self::insert) go well.
    pub fn reserve(&mut self) -> Outcome<()> {
        if self.free.is_none() {
            self.places.try_reserve(1).map_err(|_| Status::DELAY)?;
        }
        Ok(())
    }

    /// Returns the place.
    pub fn insert(&mut self, value: T) -> Outcome<u32> {
        self.reserve()?;
        let place = match self.free {
            Some(place) => {
                let slot = self.places.get_mut(index(place));
                let slot = slot.ok_or(Status::SERVERFAULT)?;
                if let Slot::Free { next } = *slot {
                    self.free = next;
                }
                *slot = Slot::Used(value);
                place
            }
            None => {
                let place = u32::try_from(self.places.len()).map_err(|_| Status::DELAY)?;
                self.places.push(Slot::Used(value));
                place
            }
        };
        self.count = self.count.saturating_add(1);
        Ok(place)
    }

    /// Puts something in a place that nothing is in, wherever that is. Nothing
    /// may be [inserted](Self::insert) before [`link_free`](Self::link_free).
    pub fn put(&mut self, place: u32, value: T) -> Outcome<()> {
        let at = index(place);
        let more = at.saturating_add(1).saturating_sub(self.places.len());
        self.places.try_reserve(more).map_err(|_| Status::DELAY)?;
        let empty = || Slot::Free { next: None };
        (0..more).for_each(|_| self.places.push(empty()));
        match self.places.get_mut(at) {
            Some(slot @ Slot::Free { .. }) => *slot = Slot::Used(value),
            _ => return Err(Status::SERVERFAULT),
        }
        self.count = self.count.saturating_add(1);
        Ok(())
    }

    /// Finds the free places between those that were [put](Self::put) there.
    pub fn link_free(&mut self) {
        self.free = None;
        for (place, slot) in (0..).zip(&mut self.places) {
            if let Slot::Free { next } = slot {
                *next = self.free.replace(place);
            }
        }
    }

    pub fn remove(&mut self, place: u32) -> Option<T> {
        let slot = self.places.get_mut(index(place))?;
        if matches!(slot, Slot::Free { .. }) {
            return None;
        }
        let old = core::mem::replace(slot, Slot::Free { next: self.free });
        self.free = Some(place);
        self.count = self.count.saturating_sub(1);
        match old {
            Slot::Used(value) => Some(value),
            Slot::Free { .. } => None,
        }
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = (u32, &mut T)> {
        let numbered = (0..).zip(&mut self.places);
        numbered.filter_map(|(place, slot)| match slot {
            Slot::Used(value) => Some((place, value)),
            Slot::Free { .. } => None,
        })
    }

    pub fn iter(&self) -> impl Iterator<Item = (u32, &T)> {
        self.iter_from(0)
    }

    /// Those from a place on.
    pub fn iter_from(&self, place: u32) -> impl Iterator<Item = (u32, &T)> {
        let numbered = (place..).zip(self.places.iter().skip(index(place)));
        numbered.filter_map(|(place, slot)| match slot {
            Slot::Used(value) => Some((place, value)),
            Slot::Free { .. } => None,
        })
    }
}

/// Finds places by a hash. Several may have the same one, so whoever looks
/// compares what is there.
#[derive(Debug)]
pub struct Index {
    /// As many as a power of two, or none. Those of one hash follow each other
    /// from where it says, with others in between and nothing empty.
    entries: Vec<Option<(u64, u32)>>,
    count: usize,
}

impl Index {
    pub const fn new() -> Index {
        Index {
            entries: Vec::new(),
            count: 0,
        }
    }

    fn mask(&self) -> usize {
        self.entries.len().wrapping_sub(1)
    }

    /// Where the search for `hash` begins.
    fn home(&self, hash: u64) -> usize {
        usize::try_from(hash & 0xffff_ffff).unwrap_or(0) & self.mask()
    }

    fn at(&self, at: usize) -> Option<(u64, u32)> {
        self.entries.get(at).copied().flatten()
    }

    /// The places with this hash.
    pub fn find(&self, hash: u64) -> impl Iterator<Item = u32> + '_ {
        let mut at = self.home(hash);
        // One entry is always empty, so this ends.
        core::iter::from_fn(move || {
            let entry = self.at(at)?;
            at = at.wrapping_add(1) & self.mask();
            Some(entry)
        })
        .filter(move |entry| entry.0 == hash)
        .map(|entry| entry.1)
    }

    /// Has the next [`insert`](Self::insert) go well.
    pub fn reserve(&mut self) -> Outcome<()> {
        // At most three quarters are used.
        let used = self.count.saturating_add(1).saturating_mul(4);
        if used <= self.entries.len().saturating_mul(3) {
            return Ok(());
        }
        let len = self.entries.len().saturating_mul(2).max(16);
        let mut entries = Vec::new();
        entries.try_reserve_exact(len).map_err(|_| Status::DELAY)?;
        entries.resize(len, None);
        let old = core::mem::replace(&mut self.entries, entries);
        old.into_iter().flatten().for_each(|entry| self.put(entry));
        Ok(())
    }

    fn put(&mut self, entry: (u64, u32)) {
        let mut at = self.home(entry.0);
        while self.at(at).is_some() {
            at = at.wrapping_add(1) & self.mask();
        }
        if let Some(place) = self.entries.get_mut(at) {
            *place = Some(entry);
        }
    }

    pub fn insert(&mut self, hash: u64, place: u32) -> Outcome<()> {
        self.reserve()?;
        self.put((hash, place));
        self.count = self.count.saturating_add(1);
        Ok(())
    }

    pub fn remove(&mut self, hash: u64, place: u32) {
        let mut at = self.home(hash);
        loop {
            match self.at(at) {
                None => return,
                Some(entry) if entry == (hash, place) => break,
                Some(_) => at = at.wrapping_add(1) & self.mask(),
            }
        }
        self.count = self.count.saturating_sub(1);
        self.close_gap(at);
    }

    /// Empties `gap`, and moves up those behind it that could not be found any
    /// more.
    fn close_gap(&mut self, mut gap: usize) {
        let mut at = gap;
        loop {
            at = at.wrapping_add(1) & self.mask();
            let Some(entry) = self.at(at) else {
                break;
            };
            // It may move if its home is not behind the gap.
            let from_home = at.wrapping_sub(self.home(entry.0)) & self.mask();
            let from_gap = at.wrapping_sub(gap) & self.mask();
            if from_home >= from_gap {
                if let Some(place) = self.entries.get_mut(gap) {
                    *place = Some(entry);
                }
                gap = at;
            }
        }
        if let Some(place) = self.entries.get_mut(gap) {
            *place = None;
        }
    }
}

/// Hashes what clients choose. Without the numbers in it nobody can make many
/// things that have the same hash.
#[derive(Clone, Copy, Debug)]
pub struct Secret(pub [u64; 2]);

impl Secret {
    /// The only keyed hash in `core`. It is deprecated in favour of that in
    /// `std`, which is not there.
    #[allow(deprecated)]
    pub fn hash(&self, value: &impl Hash) -> u64 {
        let [first, second] = self.0;
        let mut hasher = core::hash::SipHasher::new_with_keys(first, second);
        value.hash(&mut hasher);
        hasher.finish()
    }

    /// SipHash-2-4 of `parts`, one behind the other, and of nothing else. How
    /// [`hash`](Self::hash) goes through a value is for the compiler to say, so
    /// servers that are to agree on a hash have to use this one.
    #[allow(deprecated)]
    pub fn hash_bytes(&self, parts: &[&[u8]]) -> u64 {
        let [first, second] = self.0;
        let mut hasher = core::hash::SipHasher::new_with_keys(first, second);
        parts.iter().for_each(|part| hasher.write(part));
        hasher.finish()
    }
}

/// A copy, if there is memory for it.
pub fn copied(bytes: &[u8]) -> Outcome<Vec<u8>> {
    let mut out = Vec::new();
    out.try_reserve_exact(bytes.len())
        .map_err(|_| Status::DELAY)?;
    out.extend_from_slice(bytes);
    Ok(out)
}
