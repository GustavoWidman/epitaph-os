//! Long lists in sections, of which each has room for so many bytes.

use alloc::vec::Vec;

use crate::{section::MOST_BYTES, Why};

/// Lists of which each fits in a section.
pub struct Batches<T> {
    full: Vec<Vec<T>>,
    /// About how many bytes the last one takes.
    len: usize,
}

impl<T> Default for Batches<T> {
    fn default() -> Self {
        Self {
            full: Vec::new(),
            len: 0,
        }
    }
}

impl<T> Batches<T> {
    /// Adds `item`, which has `bytes` bytes that are not in all of its kind.
    pub fn add(&mut self, bytes: usize, item: T) -> Result<(), Why> {
        /// More than any item takes besides those.
        const AROUND: usize = 256;
        /// Far from what a section takes, as the bytes are not counted.
        const MOST: usize = MOST_BYTES / 2;
        let len = AROUND + bytes;
        if self.full.is_empty() || self.len + len > MOST {
            push(&mut self.full, Vec::new())?;
            self.len = 0;
        }
        self.len += len;
        match self.full.last_mut() {
            Some(last) => push(last, item),
            None => Err(Why::NoMemory),
        }
    }

    /// All lists, in the order that the items came in.
    pub fn finish(self) -> Vec<Vec<T>> {
        self.full
    }
}

fn push<T>(list: &mut Vec<T>, item: T) -> Result<(), Why> {
    list.try_reserve(1).map_err(|_| Why::NoMemory)?;
    list.push(item);
    Ok(())
}
