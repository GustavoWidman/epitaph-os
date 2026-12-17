//! Reuse disjoint spans of one private mapping. A span reaches this
//! free list only after the last possible executing thread has left it.
use alloc::collections::BTreeMap;

pub const CAPACITY: usize = 128 << 20;
const ALIGNMENT: usize = 64;

pub struct Arena(BTreeMap<usize, usize>);

impl Arena {
    pub fn new(start: usize) -> Self {
        Self(BTreeMap::from([(start, CAPACITY)]))
    }
    pub fn allocate(&mut self, size: usize) -> Option<usize> {
        let len = size.next_multiple_of(ALIGNMENT);
        let (&base, &room) = self.0.iter().find(|(_, n)| **n >= len)?;
        self.0.remove(&base);
        if len < room {
            self.0.insert(base + len, room - len);
        }
        Some(base)
    }
    pub fn free(&mut self, mut base: usize, size: usize) {
        let mut len = size.next_multiple_of(ALIGNMENT);
        if let Some(next) = self.0.remove(&(base + len)) {
            len += next;
        }
        if let Some((&before, &n)) = self.0.range(..base).next_back() {
            if before + n == base {
                self.0.remove(&before);
                base = before;
                len += n;
            }
        }
        self.0.insert(base, len);
    }
}
