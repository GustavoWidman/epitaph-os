//! Long tables, a few entries at a time: who goes through one takes the lock
//! of a part of it for a moment, and no memory for all of it.

use alloc::vec::Vec;

/// How many entries are taken from a section at a time.
pub const MOST: usize = 128;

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
}
