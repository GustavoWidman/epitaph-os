//! Reuse disjoint spans of one private mapping. A span reaches this
//! free list only after the last possible executing thread has left it.
use alloc::collections::BTreeMap;

pub const CAPACITY: usize = 128 << 20;
const ALIGNMENT: usize = 64;

pub struct Arena {
    holes: BTreeMap<usize, usize>,
    tail: core::ops::Range<usize>,
}

impl Arena {
    pub fn new(start: usize) -> Self {
        Self {
            holes: BTreeMap::new(),
            tail: start..start + CAPACITY,
        }
    }
    pub fn allocate(&mut self, size: usize) -> Option<usize> {
        let len = size.next_multiple_of(ALIGNMENT);
        let Some((&base, &room)) = self.holes.iter().find(|(_, n)| **n >= len) else {
            // During startup all allocations come from one contiguous span.
            let base = self.tail.start;
            if len > self.tail.len() {
                return None;
            }
            self.tail.start += len;
            return Some(base);
        };
        self.holes.remove(&base);
        if len < room {
            self.holes.insert(base + len, room - len);
        }
        Some(base)
    }
    pub fn free(&mut self, mut base: usize, size: usize) {
        let mut len = size.next_multiple_of(ALIGNMENT);
        if let Some(next) = self.holes.remove(&(base + len)) {
            len += next;
        }
        if let Some((&before, &n)) = self.holes.range(..base).next_back() {
            if before + n == base {
                self.holes.remove(&before);
                base = before;
                len += n;
            }
        }
        if base + len == self.tail.start {
            self.tail.start = base;
        } else {
            self.holes.insert(base, len);
        }
    }
}
