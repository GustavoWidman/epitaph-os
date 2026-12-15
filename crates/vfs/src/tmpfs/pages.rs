//! The pages of a tmpfs file.

use alloc::sync::Arc;
use core::ops::Range;

use super::Shared;
use crate::{page_index::PageMap, Errno, Page, Result, PAGE_SIZE};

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
            self.add(index, page);
        }
        Ok(self.pages.get(index).expect("a page that was just added"))
    }

    /// Puts `page`, which has taken its room, in a hole.
    fn add(&mut self, index: u64, page: Page) {
        self.fs.host.page_added(&page);
        self.pages.insert(index, Arc::new(page));
    }

    /// Writes as much of `data` at `offset` as there is room and memory
    /// for, and returns how much that was. Fails when it is nothing.
    pub fn write(&mut self, offset: u64, data: &[u8]) -> Result<usize> {
        let page_size = PAGE_SIZE as u64;
        let end = offset + data.len() as u64;
        let holes = self.holes(offset / page_size..end.div_ceil(page_size));
        let mut room = self.fs.pages.take(holes);
        let mut done = 0;
        let mut result = Ok(());
        while done < data.len() {
            let at = offset + done as u64;
            let (index, in_page) = (at / page_size, (at % page_size) as usize);
            let chunk = (PAGE_SIZE - in_page).min(data.len() - done);
            let bytes = &data[done..done + chunk];
            match self.pages.get(index) {
                Some(page) => page.write(in_page, bytes),
                None if room == 0 => {
                    result = Err(Errno::ENOSPC);
                    break;
                }
                None => match Page::holding(in_page, bytes) {
                    Ok(page) => {
                        self.add(index, page);
                        room -= 1;
                    }
                    Err(err) => {
                        result = Err(err);
                        break;
                    }
                },
            }
            done += chunk;
        }
        self.fs.pages.give(room);
        match done {
            0 => result.map(|()| 0),
            _ => Ok(done),
        }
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
