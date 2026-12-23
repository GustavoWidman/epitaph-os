//! Long tables, a few entries at a time: who goes through one takes the lock
//! of a part of it for a moment, and no memory for all of it.

use alloc::vec::Vec;
use core::ops::Bound;

use abi::Errno;

/// How many entries are taken from a section at a time.
pub const MOST: usize = 32;

/// How far somebody got in a table whose entries have keys in an order, in
/// each of its sections. The others may come and go meanwhile, and none is
/// missed or seen twice, but for those that share a key: if one of them does
/// not fit, all of them come again.
#[derive(Clone, Copy)]
pub struct ByKey<K> {
    section: usize,
    /// The first entry that was not visited, or the last that was.
    from: Bound<K>,
}

impl<K> Default for ByKey<K> {
    fn default() -> ByKey<K> {
        ByKey {
            section: 0,
            from: Bound::Unbounded,
        }
    }
}

impl<K: Copy> ByKey<K> {
    /// Goes on through `sections`, whose numbers grow. `list` gives entries
    /// of one from a key on, in order, and only if they are the last ones
    /// fewer than [`MOST`]. If several have the same key it gives all of them.
    /// The walk ends as [`Walk::on`] does, or as `list` fails.
    pub fn on<S: Copy, T>(
        &mut self,
        sections: impl IntoIterator<Item = (usize, S)>,
        list: impl Fn(S, Bound<K>) -> Result<Vec<(K, T)>, Errno>,
        mut visit: impl FnMut(S, K, T) -> bool,
    ) -> Result<bool, Errno> {
        for (number, section) in sections {
            if number < self.section {
                continue;
            }
            if number > self.section {
                *self = ByKey {
                    section: number,
                    from: Bound::Unbounded,
                };
            }
            loop {
                let entries = list(section, self.from)?;
                let is_last = entries.len() < MOST;
                for (key, entry) in entries {
                    if !visit(section, key, entry) {
                        self.from = Bound::Included(key);
                        return Ok(false);
                    }
                    self.from = Bound::Excluded(key);
                }
                if is_last {
                    break;
                }
            }
            *self = ByKey {
                section: number + 1,
                from: Bound::Unbounded,
            };
        }
        Ok(true)
    }
}

/// How far somebody got in a table that has sections, such as the buckets of
/// a hash table: a section, and a place in it. An entry that comes or goes
/// before that place moves the others there, so that one of the section may
/// be missed or seen twice.
#[derive(Clone, Copy, Debug, Default)]
pub struct Walk {
    pub section: usize,
    pub within: usize,
}

impl Walk {
    /// Goes on through a table of `count` sections. `list` gives the entries
    /// of a section from a place on, [`MOST`] of them or all if they are
    /// fewer, with nothing for one that is not to be seen. The walk ends
    /// before the first that `visit` is false for, and is true at the end of
    /// the table.
    pub fn on<T>(
        &mut self,
        count: usize,
        list: impl Fn(usize, usize) -> Vec<Option<T>>,
        mut visit: impl FnMut(T) -> bool,
    ) -> bool {
        while self.section < count {
            let entries = list(self.section, self.within);
            let is_last = entries.len() < MOST;
            for entry in entries {
                if entry.is_some_and(|entry| !visit(entry)) {
                    return false;
                }
                self.within += 1;
            }
            if is_last {
                self.section += 1;
                self.within = 0;
            }
        }
        true
    }

    /// Goes on through a table whose sections have numbers, which grow, and
    /// of which `entries` makes the entries. It ends as [`Walk::on`] does.
    pub fn over<S, I: IntoIterator>(
        &mut self,
        sections: impl IntoIterator<Item = (usize, S)>,
        entries: impl Fn(S) -> I,
        mut visit: impl FnMut(I::Item) -> bool,
    ) -> bool {
        for (number, section) in sections {
            if number < self.section {
                continue;
            }
            if number > self.section {
                self.section = number;
                self.within = 0;
            }
            for entry in entries(section).into_iter().skip(self.within) {
                if !visit(entry) {
                    return false;
                }
                self.within += 1;
            }
            self.section += 1;
            self.within = 0;
        }
        true
    }
}
