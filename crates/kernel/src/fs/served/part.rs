//! What a write has for each page of a file.

use alloc::sync::Arc;
use core::ops::Range;

use abi::Errno;
use vfs::{Page, PAGE_SIZE};

use super::data::PAGE;
use crate::mm::contents;

type Result<T> = core::result::Result<T, Errno>;
pub type Fill<'a> = &'a mut dyn FnMut(usize, &mut [u8]) -> Result<usize>;

/// The pages that `range`, in bytes, has a part of.
pub fn pages_of(range: Range<u64>) -> Range<u64> {
    range.start / PAGE..range.end.div_ceil(PAGE)
}

/// The part of a write that one page has.
#[derive(Clone)]
pub struct Part {
    pub index: u64,
    /// The bytes of the page.
    pub within: Range<usize>,
}

impl Part {
    pub fn len(&self) -> usize {
        self.within.len()
    }

    pub fn is_whole(&self) -> bool {
        self.len() == PAGE_SIZE
    }

    /// Copies the bytes from `done` on into `page`: from the page that `had`
    /// them before, as `fill` brings each byte only once, or else with `fill`.
    pub fn fill(&self, page: &Arc<Page>, done: usize, had: &Had, fill: Fill<'_>) -> Result<usize> {
        let Some((from, copied)) = had else {
            let filled = contents::fill(page, self.within.clone(), |bytes| fill(done, bytes))?;
            return Ok(filled.min(self.len()));
        };
        let within = self.within.start..self.within.start + copied;
        contents::fill(page, within.clone(), |to| {
            to.copy_from_slice(contents::bytes(from, within));
        });
        Ok(*copied)
    }
}

/// A page that the bytes of a part were copied to and that did not get into
/// memory, or not for long, and how many there are.
pub type Had = Option<(Arc<Page>, usize)>;

/// The parts of `range`, in bytes, page by page.
pub fn parts(range: Range<u64>) -> impl Iterator<Item = Part> {
    pages_of(range.clone()).map(move |index| {
        let start = index * PAGE;
        let from = range.start.max(start) - start;
        let to = (range.end - start).min(PAGE);
        Part {
            index,
            within: from as usize..to as usize,
        }
    })
}
