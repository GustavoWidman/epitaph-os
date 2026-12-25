//! The pages of a tmpfs file.

use alloc::sync::Arc;
use core::ops::Range;

use super::Shared;
use crate::{page_index::PageMap, Errno, Page, Result};

/// How many pages leave a file while it is held.
const LEAVING: usize = 1024;

/// The pages of one file by index. Each takes room in the filesystem for as
/// long as the file has it.
pub struct Pages {
    /// Shared with readers that hand a page's bytes on after they let go
    /// of the file's lock.
    pages: PageMap<Arc<Page>>,
    fs: Arc<Shared>,
}

impl Pages {
    pub fn new(fs: &Arc<Shared>) -> Pages {
        Pages {
            pages: PageMap::new(),
            fs: fs.clone(),
        }
    }

    pub fn len(&self) -> u64 {
        self.pages.len() as u64
    }

    pub fn get(&self, index: u64) -> Option<&Arc<Page>> {
        self.pages.get(index)
    }

    pub fn range(&self, range: Range<u64>) -> impl Iterator<Item = (u64, &Arc<Page>)> {
        self.pages.range(range)
    }

    /// How many pages of `range` the file does not have.
    pub fn holes(&self, range: Range<u64>) -> u64 {
        let there = match self.pages.is_empty() {
            true => 0,
            false => self.pages.range(range.clone()).count() as u64,
        };
        range.end - range.start - there
    }

    /// The page at `index`, a new one of zeroes if there is none. `ENOSPC`
    /// when the filesystem is full.
    pub fn get_or_add(&mut self, index: u64) -> Result<&Arc<Page>> {
        if self.pages.get(index).is_none() {
            if self.fs.pages.take(1) == 0 {
                return Err(Errno::ENOSPC);
            }
            let page = Page::new().inspect_err(|_| self.fs.pages.give(1))?;
            self.add(index, Arc::new(page));
        }
        Ok(self.pages.get(index).expect("a page that was just added"))
    }

    /// Puts `page`, which has taken its room, in a hole.
    pub fn add(&mut self, index: u64, page: Arc<Page>) {
        self.fs.host.page_added(&page);
        self.pages.insert(index, page);
    }

    /// Puts `page` in a hole, for which the caller has accounted already.
    pub fn add_counted(&mut self, index: u64, page: Page) {
        self.pages.insert(index, Arc::new(page));
    }

    /// Zeroes the bytes of `range` in the page at `index`, if there is one.
    pub fn zero(&self, index: u64, range: Range<usize>) {
        if let Some(page) = self.pages.get(index) {
            page.zero(range.clone());
            self.fs.host.page_written(page, range);
        }
    }

    /// Takes the first [`LEAVING`] pages of `range` out of the file. Returns
    /// where the ones that are left start.
    pub fn remove_some(&mut self, range: Range<u64>) -> Option<u64> {
        let left = self.range(range.clone()).nth(LEAVING);
        let left = left.map(|(index, _)| index);
        self.remove(range.start..left.unwrap_or(range.end));
        left
    }

    /// Takes the pages of `range` out of the file.
    pub fn remove(&mut self, range: Range<u64>) {
        let before = self.len();
        self.pages.retain(range, |_, _| false);
        self.fs.pages.give(before - self.len());
    }
}

impl Drop for Pages {
    fn drop(&mut self) {
        self.fs.pages.give(self.len());
    }
}
