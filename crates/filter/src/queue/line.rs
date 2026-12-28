//! What waits in a queue, by the ids that programs know it by and in the order
//! in which it came. Adding or taking one takes the same time however many
//! there are, and allocates nothing.

use net::map::{Map, Place, Room};

/// Something that waits, between those that came right before and after it.
struct Entry<T> {
    id: u32,
    before: Option<u32>,
    after: Option<u32>,
    bytes: usize,
    value: T,
}

pub struct Line<T> {
    entries: Map<Entry<T>>,
    first: Option<u32>,
    last: Option<u32>,
    /// The id of the last that came.
    newest: u32,
    /// What all of it takes.
    bytes: usize,
}

/// The memory for one of a [`Line`].
pub struct Seat<T>(Place<Entry<T>>);

impl<T> Seat<T> {
    pub fn new(value: T, bytes: usize) -> Seat<T> {
        let entry = Entry {
            id: 0,
            before: None,
            after: None,
            bytes,
            value,
        };
        Seat(Place::new(0, entry))
    }

    pub fn into_value(self) -> T {
        self.0.into_value().value
    }
}

/// The memory for a longer [`Line`].
pub struct Longer<T>(Room<Entry<T>>);

/// Who listens does not choose the ids, so nobody can make them collide.
fn hash(id: u32) -> u64 {
    u64::from(id).wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

/// Whether `id` comes after `last`, though the ids start over.
fn is_after(id: u32, last: u32) -> bool {
    id.wrapping_sub(last).cast_signed() > 0
}

impl<T> Line<T> {
    /// An empty one. It allocates, and nothing that is added does.
    pub fn new() -> Line<T> {
        Line {
            entries: Map::for_as_many(1),
            first: None,
            last: None,
            newest: 0,
            bytes: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// The id of the last that came, whether or not it still waits.
    pub fn newest(&self) -> u32 {
        self.newest
    }

    /// The id of the next one, which nothing that waits has.
    pub fn next_id(&mut self) -> u32 {
        loop {
            self.newest = self.newest.wrapping_add(1);
            if self.get(self.newest).is_none() {
                return self.newest;
            }
        }
    }

    fn get(&self, id: u32) -> Option<&Entry<T>> {
        self.entries.get(hash(id), |entry| entry.id == id)
    }

    fn get_mut(&mut self, id: Option<u32>) -> Option<&mut Entry<T>> {
        let id = id?;
        self.entries.get_mut(hash(id), |entry| entry.id == id)
    }

    /// Adds one behind the others by the [next id](Self::next_id).
    pub fn add(&mut self, id: u32, mut seat: Seat<T>) {
        let before = self.last.replace(id);
        match self.get_mut(before) {
            Some(last) => last.after = Some(id),
            None => self.first = Some(id),
        }
        let entry = seat.0.value_mut();
        (entry.id, entry.before) = (id, before);
        self.bytes += entry.bytes;
        seat.0.rehash(hash(id));
        self.entries.put(seat.0);
    }

    /// Takes one out, with the bytes it took.
    pub fn take(&mut self, id: u32) -> Option<(T, usize)> {
        let entry = self.entries.remove(hash(id), |entry| entry.id == id)?;
        match self.get_mut(entry.before) {
            Some(before) => before.after = entry.after,
            None => self.first = entry.after,
        }
        match self.get_mut(entry.after) {
            Some(after) => after.before = entry.before,
            None => self.last = entry.before,
        }
        self.bytes -= entry.bytes;
        Some((entry.value, entry.bytes))
    }

    /// Takes out the first, unless it came after the one with the id `last`.
    pub fn take_first(&mut self, last: u32) -> Option<(T, usize)> {
        let first = self.first.filter(|&first| !is_after(first, last))?;
        self.take(first)
    }

    /// The ids of up to `most` that `is` holds for, in `found`, which has room
    /// for them, out of the next of all in an order that has nothing to do with
    /// that in which they came. `from` says where to go on, from zero at first,
    /// and the result whether there are no more.
    pub fn find(
        &self,
        from: &mut u64,
        most: usize,
        found: &mut alloc::vec::Vec<u32>,
        is: impl Fn(&T) -> bool,
    ) -> bool {
        self.entries.page(from, &mut { most }, |_, entry| {
            if is(&entry.value) && found.len() < found.capacity() {
                found.push(entry.id);
            }
        })
    }

    /// The room that would suit it better, for [`Self::grow`].
    pub fn wants(&self) -> Option<usize> {
        self.entries.wants()
    }

    /// Goes over to other room and gives back what it had.
    pub fn grow(&mut self, longer: Longer<T>) -> Longer<T> {
        Longer(self.entries.grow(longer.0))
    }
}

impl<T> Longer<T> {
    /// As much room as [`Line::wants`], if there is memory for it.
    pub fn new(size: usize) -> Option<Longer<T>> {
        Room::new(size).map(Longer)
    }
}

#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use super::*;

    fn line(values: core::ops::Range<u32>) -> Line<u32> {
        let mut line = Line::new();
        for value in values {
            let id = line.next_id();
            line.add(id, Seat::new(value, 10));
            if let Some(longer) = line.wants().and_then(Longer::new) {
                line.grow(longer);
            }
        }
        line
    }

    fn drain(line: &mut Line<u32>, last: u32) -> Vec<u32> {
        core::iter::from_fn(|| line.take_first(last))
            .map(|(value, _)| value)
            .collect()
    }

    #[test]
    fn they_leave_in_any_order_and_the_rest_keeps_its_own() {
        let mut line = line(0..10);
        assert_eq!((line.len(), line.bytes(), line.newest()), (10, 100, 10));
        // The first, the last, and some between, by ids from one on.
        for id in [1, 10, 5, 4, 6] {
            assert_eq!(line.take(id), Some((id - 1, 10)));
            assert_eq!(line.take(id), None);
        }
        assert_eq!((line.len(), line.bytes()), (5, 50));
        assert_eq!(drain(&mut line, 3), [1, 2]);
        assert_eq!(drain(&mut line, 9), [6, 7, 8]);
        assert_eq!((line.len(), line.bytes(), line.newest()), (0, 0, 10));
        let id = line.next_id();
        line.add(id, Seat::new(99, 1));
        assert_eq!((id, line.take_first(11)), (11, Some((99, 1))));
    }

    #[test]
    fn ids_start_over_and_pass_one_that_still_waits() {
        let mut line = line(0..1);
        line.newest = u32::MAX - 1;
        for value in 1..4 {
            let id = line.next_id();
            line.add(id, Seat::new(value, 0));
        }
        // 1 is the first one's.
        assert_eq!(line.newest(), 2);
        assert_eq!(line.take(1), Some((0, 10)));
        assert_eq!(drain(&mut line, u32::MAX), [1]);
        assert_eq!(drain(&mut line, 2), [2, 3]);
    }

    #[test]
    fn some_are_found_among_many() {
        let line = line(0..1000);
        let (mut from, mut all) = (0, Vec::new());
        loop {
            let mut found = Vec::with_capacity(7);
            let is_done = line.find(&mut from, 7, &mut found, |value| value % 10 == 3);
            all.extend(found);
            if is_done {
                break;
            }
        }
        all.sort_unstable();
        assert_eq!(all, (0..100).map(|n| n * 10 + 4).collect::<Vec<_>>());
    }
}
