//! The names that a directory was asked for, up to a number of them.

use alloc::{boxed::Box, collections::BTreeMap, vec::Vec};
use core::mem;

type Tree<V> = BTreeMap<Vec<u8>, V>;

/// What names of a directory stand for. Once there are as many as it may keep,
/// one goes for each that comes: of those that were there when it was full
/// last, for as long as there are any. No step takes longer for more names than
/// it takes to find one.
pub struct NameMap<V> {
    recent: Tree<V>,
    /// Those that were there when the map was full last, and that go next. Most
    /// directories never have as many.
    older: Option<Box<Tree<V>>>,
}

impl<V> NameMap<V> {
    pub const fn new() -> NameMap<V> {
        NameMap {
            recent: BTreeMap::new(),
            older: None,
        }
    }

    pub fn len(&self) -> usize {
        self.recent.len() + self.older.as_ref().map_or(0, |older| older.len())
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// What `name` stands for, if that is known.
    pub fn get(&self, name: &[u8]) -> Option<&V> {
        let older = || self.older.as_ref()?.get(name);
        self.recent.get(name).or_else(older)
    }

    /// All of them, in no order.
    pub fn iter(&self) -> impl Iterator<Item = (&[u8], &V)> {
        let older = self.older.iter().flat_map(|older| older.iter());
        let all = self.recent.iter().chain(older);
        all.map(|(name, value)| (name.as_slice(), value))
    }

    fn get_mut(&mut self, name: &[u8]) -> Option<&mut V> {
        let older = self.older.as_mut();
        let of_older = move || older?.get_mut(name);
        self.recent.get_mut(name).or_else(of_older)
    }

    /// Keeps that `name` stands for `value`, in a map of at most `most` names.
    /// Returns what went for it.
    pub fn insert(&mut self, name: &[u8], value: V, most: usize) -> Option<(Vec<u8>, V)> {
        if let Some(known) = self.get_mut(name) {
            *known = value;
            return None;
        }
        let gone = match self.len() >= most {
            true => self.pop_older(),
            false => None,
        };
        self.recent.insert(name.to_vec(), value);
        gone
    }

    /// Lets go of up to `count` names, and returns how many went. Allocates
    /// nothing.
    pub fn forget(&mut self, count: usize) -> usize {
        let mut next = || {
            let older = self.older.as_mut().and_then(|older| older.pop_first());
            older.or_else(|| self.recent.pop_first())
        };
        let gone = (0..count).map_while(|_| next()).count();
        if self.is_empty() {
            // An empty tree keeps its last node.
            *self = NameMap::new();
        }
        gone
    }

    /// Takes the next of the older names out, which are all once there are none.
    fn pop_older(&mut self) -> Option<(Vec<u8>, V)> {
        let older = self.older.get_or_insert_default();
        if older.is_empty() {
            mem::swap(&mut **older, &mut self.recent);
        }
        older.pop_first()
    }
}

impl<V> Default for NameMap<V> {
    fn default() -> NameMap<V> {
        NameMap::new()
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::String;

    use super::*;

    const MOST: usize = 100;

    fn name(number: usize) -> String {
        format!("name-{number}")
    }

    fn full() -> NameMap<usize> {
        let mut map = NameMap::new();
        for number in 0..MOST {
            assert_eq!(map.insert(name(number).as_bytes(), number, MOST), None);
        }
        map
    }

    #[test]
    fn one_goes_for_each_that_comes() {
        let mut map = full();
        for number in MOST..5 * MOST {
            let (gone, value) = map.insert(name(number).as_bytes(), number, MOST).unwrap();
            assert_eq!(gone, name(value).as_bytes());
            assert_eq!(map.len(), MOST);
            assert!(map.get(&gone).is_none());
            assert_eq!(map.get(name(number).as_bytes()), Some(&number));
            assert_eq!(map.iter().filter(|(_, value)| **value == number).count(), 1);
            assert_eq!(map.iter().count(), MOST);
        }
    }

    #[test]
    fn who_comes_stays_for_as_many_more() {
        let mut map = full();
        assert!(map.insert(b"a", 0, MOST).is_some());
        for number in 1..MOST {
            assert!(map
                .insert(name(MOST + number).as_bytes(), number, MOST)
                .is_some());
            assert_eq!(map.get(b"a"), Some(&0));
        }
    }

    #[test]
    fn a_few_go_at_a_time() {
        let mut map = full();
        assert!(map.insert(b"more", 0, MOST).is_some());
        assert_eq!(map.forget(0), 0);
        // Of the older ones first, then of the recent.
        assert_eq!(map.forget(MOST - 1), MOST - 1);
        assert_eq!((map.len(), map.get(b"more")), (1, Some(&0)));
        assert_eq!(map.forget(MOST), 1);
        assert!(map.is_empty() && map.older.is_none());
    }

    #[test]
    fn a_known_name_has_nobody_go() {
        let mut map = full();
        assert!(map.insert(b"more", 0, MOST).is_some());
        // Of the older ones, and of the recent.
        for name in [&b"name-98"[..], b"more"] {
            assert_eq!(map.insert(name, 7, MOST), None);
            assert_eq!(map.get(name), Some(&7));
            assert_eq!(map.len(), MOST);
        }
    }
}
