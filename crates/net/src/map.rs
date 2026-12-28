//! A hash table whose chains and size nobody outside can steer: the hash has a
//! secret key, a [`crate::hash::Secret`], and its user computes it once for what
//! may be several lookups.
//!
//! No change of a table takes time for all that is in it. A bigger array of
//! chains comes beside the old one, and each value that comes or goes takes a
//! few chains along to it. Who holds a lock around the table can make the arrays
//! and the places of values before, see [`Map::put`] and [`Map::wants`].

use alloc::{boxed::Box, vec::Vec};
use core::{iter, mem, ops::Bound};

/// The start of a chain, or the rest of one.
pub type Link<T> = Option<Box<Node<T>>>;

/// A value in its chain.
#[derive(Clone)]
pub struct Node<T> {
    hash: u64,
    value: T,
    next: Link<T>,
}

/// An array of chains, none or a power of two and at least [`LEAST`] of them.
/// The first bits of a hash choose the chain, so the chains are in the order of
/// their hashes whatever their number.
#[derive(Clone)]
struct Chains<T>(Vec<Link<T>>);

/// The smallest array.
const LEAST: usize = 8;
/// How much smaller than the one before an array is at least.
const SHRINK: usize = 4;

impl<T> Chains<T> {
    const NONE: Chains<T> = Chains(Vec::new());

    /// None if there is no memory for that many.
    fn new(count: usize) -> Option<Chains<T>> {
        let mut chains = Vec::new();
        chains.try_reserve_exact(count).ok()?;
        chains.resize_with(count, || None);
        Some(Chains(chains))
    }

    /// How many bits of a hash choose the chain.
    fn bits(&self) -> u32 {
        self.0.len().trailing_zeros()
    }

    #[inline]
    fn index(&self, hash: u64) -> usize {
        (hash >> (u64::BITS - self.bits())) as usize
    }

    #[inline]
    fn get(&self, hash: u64, is: impl Fn(&T) -> bool) -> Option<&T> {
        if self.0.is_empty() {
            return None;
        }
        nodes(&self.0[self.index(hash)])
            .find(|node| node.hash == hash && is(&node.value))
            .map(|node| &node.value)
    }

    fn put(&mut self, mut node: Box<Node<T>>) {
        let chain = self.index(node.hash);
        node.next = self.0[chain].take();
        self.0[chain] = Some(node);
    }

    fn remove(&mut self, hash: u64, is: impl Fn(&T) -> bool) -> Option<T> {
        if self.0.is_empty() {
            return None;
        }
        let chain = self.index(hash);
        let mut link = &mut self.0[chain];
        while !matches!(link, Some(node) if node.hash == hash && is(&node.value)) {
            link = &mut link.as_mut()?.next;
        }
        let node = link.take()?;
        *link = node.next;
        Some(node.value)
    }
}

fn nodes<T>(link: &Link<T>) -> impl Iterator<Item = &Node<T>> {
    iter::successors(link.as_deref(), |node| node.next.as_deref())
}

/// Ends a long chain node by node instead of by recursion.
impl<T> Drop for Chains<T> {
    fn drop(&mut self) {
        for chain in &mut self.0 {
            let mut link = chain.take();
            while let Some(mut node) = link {
                link = node.next.take();
            }
        }
    }
}

/// A value with the memory that it takes in a [`Map`].
pub struct Place<T>(Box<Node<T>>);

impl<T> Place<T> {
    pub fn new(hash: u64, value: T) -> Place<T> {
        let next = None;
        Place(Box::new(Node { hash, value, next }))
    }

    /// Has its value found by another hash, for one that is known only once the
    /// place is made.
    pub fn rehash(&mut self, hash: u64) {
        self.0.hash = hash;
    }

    pub fn value(&self) -> &T {
        &self.0.value
    }

    pub fn value_mut(&mut self) -> &mut T {
        &mut self.0.value
    }

    pub fn into_value(self) -> T {
        self.0.value
    }
}

/// An array of chains for [`Map::grow`].
pub struct Room<T>(Chains<T>);

impl<T> Room<T> {
    /// One of the size that [`Map::wants`], if there is memory for it.
    pub fn new(size: usize) -> Option<Room<T>> {
        Chains::new(size).map(Room)
    }

    /// One in `list`, which has room for as many chains as [`Map::wants`] and
    /// none so far.
    pub fn within(mut list: Vec<Link<T>>) -> Room<T> {
        list.resize_with(list.capacity(), || None);
        Room(Chains(list))
    }
}

/// Values by their hash, in chains of one on average.
#[derive(Clone)]
pub struct Map<T> {
    chains: Chains<T>,
    /// The array before, whose chains from `moved` on are still in use.
    old: Chains<T>,
    moved: usize,
    len: usize,
}

impl<T> Default for Map<T> {
    fn default() -> Map<T> {
        Map::new()
    }
}

impl<T> Map<T> {
    pub const fn new() -> Map<T> {
        Map {
            chains: Chains::NONE,
            old: Chains::NONE,
            moved: 0,
            len: 0,
        }
    }

    /// One that has its array for so many values from the start, if there is
    /// memory for that.
    pub fn for_as_many(count: usize) -> Map<T> {
        let mut map = Map::new();
        if let Some(chains) = Chains::new(count.next_power_of_two().max(LEAST)) {
            map.chains = chains;
        }
        map
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn is_moving(&self) -> bool {
        self.moved < self.old.0.len()
    }

    #[inline]
    pub fn get(&self, hash: u64, is: impl Fn(&T) -> bool) -> Option<&T> {
        let found = self.chains.get(hash, &is);
        if found.is_some() || !self.is_moving() {
            return found;
        }
        self.old.get(hash, is)
    }

    #[inline]
    pub fn get_mut(&mut self, hash: u64, is: impl Fn(&T) -> bool) -> Option<&mut T> {
        let old = self.is_moving().then_some(&mut self.old);
        for chains in [Some(&mut self.chains), old].into_iter().flatten() {
            if chains.0.is_empty() {
                continue;
            }
            let chain = chains.index(hash);
            let mut link = chains.0[chain].as_deref_mut();
            while let Some(node) = link {
                if node.hash == hash && is(&node.value) {
                    return Some(&mut node.value);
                }
                link = node.next.as_deref_mut();
            }
        }
        None
    }

    /// Adds a value, which the caller knows is not there. Allocates.
    pub fn insert(&mut self, hash: u64, value: T) {
        self.put(Place::new(hash, value));
        if let Some(room) = self.wants().and_then(Room::new) {
            self.grow(room);
        }
    }

    /// Makes the few words that the first [`Map::put`] allocates otherwise.
    pub fn start(&mut self) {
        if self.chains.0.is_empty() {
            self.chains.0.resize_with(LEAST, || None);
        }
    }

    /// Adds a value, which the caller knows is not there, in a place made
    /// before. Only the very first allocates, a few words.
    pub fn put(&mut self, place: Place<T>) {
        self.start();
        self.chains.put(place.0);
        self.len += 1;
        self.step();
    }

    pub fn remove(&mut self, hash: u64, is: impl Fn(&T) -> bool) -> Option<T> {
        let mut value = self.chains.remove(hash, &is);
        if value.is_none() && self.is_moving() {
            value = self.old.remove(hash, is);
        }
        self.len -= usize::from(value.is_some());
        self.step();
        value
    }

    /// The size of the array of chains that would suit the values better than
    /// the one there is, for [`Map::grow`]. Without it all works, only slower.
    pub fn wants(&self) -> Option<usize> {
        let size = self.chains.0.len();
        let is_full = self.len > size;
        let is_sparse = size > LEAST && self.len <= size / 8;
        (!self.is_moving() && (is_full || is_sparse)).then(|| self.fitting().max(size / SHRINK))
    }

    /// The smallest array for the values there are and one more.
    fn fitting(&self) -> usize {
        (self.len + 1).next_power_of_two().max(LEAST)
    }

    /// Goes over to `room` if it is still [what the map wants](Map::wants), and
    /// gives back an array that nobody needs any more.
    pub fn grow(&mut self, room: Room<T>) -> Room<T> {
        if self.wants() != Some(room.0 .0.len()) {
            return room;
        }
        let old = mem::replace(&mut self.chains, room.0);
        self.moved = 0;
        Room(mem::replace(&mut self.old, old))
    }

    /// Takes some of the values along to the new array, enough to be through
    /// before the map wants another. The chains of a sparse one are mostly empty.
    fn step(&mut self) {
        let is_smaller = self.chains.0.len() < self.old.0.len();
        let count = if is_smaller { 4 * SHRINK } else { 2 };
        for _ in 0..count {
            if !self.is_moving() {
                return;
            }
            let mut link = self.old.0[self.moved].take();
            self.moved += 1;
            while let Some(mut node) = link {
                link = node.next.take();
                self.chains.put(node);
            }
        }
    }

    /// Gives back at once what a map that lost most of its values has too much.
    pub fn compact(&mut self) {
        while self.is_moving() {
            self.step();
        }
        self.old = Chains::NONE;
        self.moved = 0;
        if self.len == 0 {
            self.chains = Chains::NONE;
        } else if self.chains.0.len() > LEAST && self.len <= self.chains.0.len() / 4 {
            let Some(fitting) = Chains::new(self.fitting()) else {
                return;
            };
            let mut old = mem::replace(&mut self.chains, fitting);
            for chain in &mut old.0 {
                let mut link = chain.take();
                while let Some(mut node) = link {
                    link = node.next.take();
                    self.chains.put(node);
                }
            }
        }
    }

    /// Takes out the values that `keep` is false for.
    pub fn retain(&mut self, mut keep: impl FnMut(&T) -> bool) {
        for chain in self.chains.0.iter_mut().chain(&mut self.old.0) {
            let mut link = &mut *chain;
            loop {
                match link {
                    None => break,
                    Some(node) if keep(&node.value) => {
                        link = &mut link.as_mut().expect("a node").next;
                    }
                    Some(node) => {
                        *link = node.next.take();
                        self.len -= 1;
                    }
                }
            }
        }
    }

    /// Reads at most `left` values with the hash `from` or a higher one, in the
    /// order of their hashes, and says whether these were the last. `from`
    /// becomes the hash to go on with. A value that is there from the first
    /// page to the last is read once, whatever else comes and goes. Values with
    /// one hash come together and count as one.
    pub fn page<'a>(
        &'a self,
        from: &mut u64,
        left: &mut usize,
        mut visit: impl FnMut(u64, &'a T),
    ) -> bool {
        if self.chains.0.is_empty() {
            return true;
        }
        let old = self.is_moving().then_some(&self.old);
        let arrays = || [Some(&self.chains), old].into_iter().flatten();
        // The hashes of a chain of the smaller array.
        let bits = arrays().map(Chains::bits).min().unwrap_or(0);
        let range = u64::MAX >> bits;
        loop {
            if *left == 0 {
                return false;
            }
            let last = *from | range;
            let those = || {
                arrays()
                    .flat_map(|chains| &chains.0[chains.index(*from)..=chains.index(last)])
                    .flat_map(nodes)
            };
            let first = those().map(|node| node.hash).filter(|hash| *hash >= *from);
            let Some(first) = first.min() else {
                match last.checked_add(1) {
                    Some(next) => *from = next,
                    None => return true,
                }
                continue;
            };
            for node in those().filter(|node| node.hash == first) {
                visit(node.hash, &node.value);
            }
            *left -= 1;
            match first.checked_add(1) {
                Some(next) => *from = next,
                None => return true,
            }
        }
    }

    /// What `pick` makes of the values from a hash on, each with its hash:
    /// `most` or a few more, as those with one hash come together. If they are
    /// fewer there are no more.
    pub fn some<U>(
        &self,
        from: Bound<u64>,
        most: usize,
        pick: impl Fn(&T) -> Option<U>,
    ) -> Vec<(u64, U)> {
        self.some_in(Vec::new(), from, most, pick)
    }

    /// [`Map::some`] in the room of a vector without any so far, for who may not
    /// allocate where the map is.
    pub fn some_in<U>(
        &self,
        mut some: Vec<(u64, U)>,
        from: Bound<u64>,
        most: usize,
        pick: impl Fn(&T) -> Option<U>,
    ) -> Vec<(u64, U)> {
        let from = match from {
            Bound::Unbounded => Some(0),
            Bound::Included(hash) => Some(hash),
            Bound::Excluded(hash) => hash.checked_add(1),
        };
        let Some(mut from) = from else {
            return some;
        };
        while some.len() < most {
            let mut left = most - some.len();
            let is_done = self.page(&mut from, &mut left, |hash, value| {
                some.extend(pick(value).map(|value| (hash, value)));
            });
            if is_done {
                break;
            }
        }
        some
    }

    pub fn iter(&self) -> impl Iterator<Item = &T> {
        let chains = self.chains.0.iter().chain(&self.old.0);
        chains.flat_map(nodes).map(|node| &node.value)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::hash::Secret;

    fn hash(value: u64) -> u64 {
        Secret([1, 2]).hash(&[value])
    }

    fn holds(map: &Map<u64>, value: u64) -> bool {
        map.get(hash(value), |&v| v == value).is_some()
    }

    #[test]
    fn values_come_and_go() {
        let mut map = Map::new();
        for value in 0..1000u64 {
            map.insert(hash(value), value);
        }
        assert_eq!(map.len(), 1000);
        assert!((0..1000).all(|value| holds(&map, value)));
        assert_eq!(map.remove(hash(5), |&v| v == 5), Some(5));
        assert_eq!(map.remove(hash(5), |&v| v == 5), None);
        map.retain(|&value| value % 2 == 0);
        assert_eq!(map.len(), 500);
        assert_eq!(map.iter().count(), 500);
        assert!(map.iter().all(|value| value % 2 == 0));
        *map.get_mut(hash(6), |&v| v == 6).unwrap() = 7;
        assert!(map.get(hash(6), |&v| v == 7).is_some());
    }

    /// Changes at random against a set, with new arrays that come late or not
    /// at all.
    #[test]
    fn it_holds_what_a_set_holds() {
        let (mut map, mut set) = (Map::new(), BTreeSet::new());
        let mut random = 1u64;
        for turn in 0..60_000u64 {
            random = hash(random ^ turn);
            let value = random % 3000;
            // More and more, then fewer and fewer.
            let adds = random >> 32 & 7 < if turn % 30_000 < 15_000 { 6 } else { 1 };
            if adds && set.insert(value) {
                map.put(Place::new(hash(value), value));
            } else if !adds {
                let found = map.remove(hash(value), |&v| v == value);
                assert_eq!(found.is_some(), set.remove(&value));
            }
            if random >> 40 & 15 == 0 {
                if let Some(room) = map.wants().and_then(Room::new) {
                    map.grow(room);
                }
            }
            assert_eq!(map.len(), set.len());
            assert_eq!(holds(&map, value), set.contains(&value));
            if turn % 1000 == 0 {
                assert_eq!(map.iter().copied().collect::<BTreeSet<_>>(), set);
                assert!((0..3000).all(|value| holds(&map, value) == set.contains(&value)));
            }
        }
    }

    /// The array follows the number of values, and no change moves more than
    /// a few chains.
    #[test]
    fn it_grows_and_shrinks_a_few_chains_at_a_time() {
        let mut map = Map::new();
        let mut before = 0;
        let mut check = |map: &Map<u64>| {
            let moved = map.moved;
            assert!(moved <= before + 4 * SHRINK || !map.is_moving());
            before = if map.is_moving() { moved } else { 0 };
        };
        for value in 0..5000u64 {
            map.insert(hash(value), value);
            check(&map);
            assert!(map.len() <= map.chains.0.len().max(LEAST));
        }
        assert_eq!(map.chains.0.len(), 8192);
        for value in 0..5000u64 {
            map.remove(hash(value), |&v| v == value);
            check(&map);
            if let Some(size) = map.wants() {
                assert!(size < map.chains.0.len());
                map.grow(Room::new(size).unwrap());
            }
        }
        assert!(map.chains.0.len() <= 64, "{}", map.chains.0.len());
    }

    /// An array that came too late, or for a map that is at it already.
    #[test]
    fn it_takes_no_room_that_it_does_not_want() {
        let mut map = Map::new();
        (0..9u64).for_each(|value| map.put(Place::new(hash(value), value)));
        let size = map.wants().unwrap();
        assert_eq!(size, 16);
        assert_eq!(map.grow(Room::new(size).unwrap()).0 .0.len(), 0);
        assert_eq!(map.wants(), None);
        assert_eq!(map.grow(Room::new(size).unwrap()).0 .0.len(), size);
        assert_eq!(map.iter().count(), 9);
    }

    /// Without memory for an array the map holds all the same, and takes the
    /// first that there is.
    #[test]
    fn it_needs_no_room() {
        assert!(Room::<u64>::new(1 << 62).is_none());
        let mut map = Map::new();
        let holds_all = |map: &Map<u64>| (0..1000).all(|value| holds(map, value));
        (0..1000u64).for_each(|value| map.put(Place::new(hash(value), value)));
        assert_eq!((map.len(), map.chains.0.len()), (1000, LEAST));
        assert!(holds_all(&map));
        map.grow(Room::new(map.wants().unwrap()).unwrap());
        assert_eq!(map.chains.0.len(), 1024);
        assert!(map.is_moving() && holds_all(&map));
        for value in 1000..1010 {
            map.put(Place::new(hash(value), value));
        }
        assert!(!map.is_moving() && holds_all(&map));
        assert_eq!((map.iter().count(), map.wants()), (1010, None));
    }

    /// Pages of any size have each value that stays exactly once, though the
    /// map grows and shrinks between them.
    #[test]
    fn pages_have_each_value_once() {
        for size in [1, 3, 20, 700] {
            let mut map = Map::new();
            (0..500u64).for_each(|value| map.insert(hash(value), value));
            let (mut from, mut seen, mut next) = (0, Vec::new(), 1000u64);
            loop {
                let mut left = size;
                let before = seen.len();
                let is_done = map.page(&mut from, &mut left, |_, &value| seen.push(value));
                assert_eq!(seen.len() - before, size - left);
                if is_done {
                    break;
                }
                // Others come, and go again later.
                for _ in 0..40 {
                    let value = 1000 + next % 3000;
                    match next / 3000 % 2 {
                        0 => map.insert(hash(value), value),
                        _ => drop(map.remove(hash(value), |&v| v == value)),
                    }
                    next += 1;
                }
            }
            seen.retain(|&value| value < 500);
            assert!(seen.iter().map(|&value| hash(value)).is_sorted());
            seen.sort_unstable();
            assert_eq!(seen, (0..500).collect::<Vec<_>>());
        }
        let mut from = 0;
        assert!(Map::<u64>::new().page(&mut from, &mut 1, |_, _| panic!("a value")));
    }

    #[test]
    fn a_page_has_all_values_with_one_hash() {
        let mut map = Map::new();
        for (hash, value) in [(7, 1), (7, 2), (9, 3)] {
            map.insert(hash, value);
        }
        let (mut from, mut seen) = (0, Vec::new());
        assert!(!map.page(&mut from, &mut 1, |_, &value| seen.push(value)));
        seen.sort_unstable();
        assert_eq!(seen, [1, 2]);
        assert!(map.page(&mut from, &mut 2, |_, &value| seen.push(value)));
        assert_eq!(seen, [1, 2, 3]);
    }

    #[test]
    fn a_compact_map_has_little_room() {
        let mut map = Map::new();
        (0..4000u64).for_each(|value| map.insert(hash(value), value));
        map.retain(|&value| value < 10);
        map.compact();
        assert_eq!((map.chains.0.len(), map.old.0.len()), (16, 0));
        assert!((0..10).all(|value| holds(&map, value)));
        map.retain(|_| false);
        map.compact();
        assert_eq!(map.chains.0.len(), 0);
        assert!(!holds(&map, 1));
    }

    #[test]
    fn some_of_a_map_are_those_that_are_picked() {
        let mut map = Map::new();
        // Each hash is that of two values, of which one is picked in five.
        (0..1000u64).for_each(|value| map.insert(hash(value / 2), value));
        let pick = |&value: &u64| (value / 2 % 5 == 0).then_some(value);
        let (mut from, mut seen) = (Bound::Unbounded, Vec::new());
        loop {
            let some = map.some(from, 7, pick);
            seen.extend(some.iter().map(|(_, value)| *value));
            if some.len() < 7 {
                break;
            }
            from = Bound::Excluded(some.last().unwrap().0);
        }
        seen.sort_unstable();
        let picked: Vec<u64> = (0..1000).filter(|value| value / 2 % 5 == 0).collect();
        assert_eq!(seen, picked);
        assert_eq!(map.some(Bound::Excluded(u64::MAX), 7, pick), []);
        assert_eq!(map.some(Bound::Included(hash(0)), 1, pick)[0].0, hash(0));
    }
}
