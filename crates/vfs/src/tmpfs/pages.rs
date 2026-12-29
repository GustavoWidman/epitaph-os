//! The pages of a tmpfs file.

use alloc::sync::Arc;
use core::ops::Range;

use super::Shared;
use crate::{page_index::PageMap, Errno, Page, Result};

/// How many pages of a file are looked at or leave it while it is held.
pub const SOME: usize = 1024;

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

    /// Counts the first [`SOME`] pages of `range` that the file has. Returns
    /// where the ones that are left start as well.
    pub fn count_some(&self, range: Range<u64>) -> (u64, Option<u64>) {
        let mut pages = self.range(range);
        let count = pages.by_ref().take(SOME).count() as u64;
        (count, pages.next().map(|(index, _)| index))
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

    /// Takes the first [`SOME`] pages of `range` out of the file. Returns
    /// where the ones that are left start.
    pub fn remove_some(&mut self, range: Range<u64>) -> Option<u64> {
        let left = self.range(range.clone()).nth(SOME);
        let left = left.map(|(index, _)| index);
        self.remove(range.start..left.unwrap_or(range.end));
        left
    }

    /// Takes the pages of `range` out of the file that hold only zeroes and
    /// that no program has mapped.
    pub fn remove_unused(&mut self, range: Range<u64>) {
        let before = self.len();
        let host = &self.fs.host;
        self.pages
            .retain(range, |_, page| host.is_mapped(page) || !page.is_zero());
        self.fs.pages.give(before - self.len());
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
