//! Data in memory that a checkpoint has to have in its blocks.
//!
//! It is there because the log has it, or will have it with the next record.
//! Blocks that no durable root knows can be written at any time. Data in the
//! place of other data waits until its record is durable: after a power cut
//! in the middle of the write only the log has it, for the root on the disk
//! says that it is there.

use super::*;

struct Page {
    /// One run of blocks that came together, and where the page is in it.
    /// Each page has it, so that a later write can replace a part of a run.
    run: Arc<Vec<u8>>,
    at: usize,
    /// The record that has to be durable before the data goes to its block,
    /// or zero.
    after: u64,
    sent: bool,
}

impl Page {
    fn may_go(&self, durable: u64) -> bool {
        !self.sent && self.after <= durable
    }

    fn data(&self) -> &[u8] {
        &self.run[self.at..self.at + BLOCK]
    }
}

#[derive(Default)]
pub(super) struct Pages {
    pages: BTreeMap<u32, Page>,
    /// How many are still to be sent.
    waiting: usize,
}

impl Pages {
    /// Has the pages of `run` from `start` on for the blocks from `block` on.
    pub fn insert(&mut self, block: u32, run: &Arc<Vec<u8>>, start: usize, after: u64) {
        for (i, at) in (start..run.len()).step_by(BLOCK).enumerate() {
            let page = Page {
                run: run.clone(),
                at,
                after,
                sent: false,
            };
            let old = self.pages.insert(block + i as u32, page);
            self.waiting += usize::from(old.is_none_or(|old| old.sent));
        }
    }

    pub fn remove(&mut self, blocks: core::ops::Range<u32>) {
        while let Some(block) = self.first(blocks.clone()) {
            let old = self.pages.remove(&block);
            self.waiting -= usize::from(old.is_some_and(|old| !old.sent));
        }
    }

    /// The first of `blocks` that is here.
    pub fn first(&self, blocks: core::ops::Range<u32>) -> Option<u32> {
        self.pages.range(blocks).next().map(|(&block, _)| block)
    }

    pub fn get(&self, block: u32) -> Option<&[u8]> {
        self.pages.get(&block).map(Page::data)
    }

    pub fn len(&self) -> usize {
        self.pages.len()
    }

    pub fn waiting(&self) -> usize {
        self.waiting
    }

    /// Whether some of it has to be in the log before it goes to its blocks.
    pub fn needs_log(&self) -> bool {
        self.waiting != 0
            && self
                .pages
                .values()
                .any(|page| !page.may_go(0) && !page.sent)
    }

    /// Sends pages to their blocks, from the block `from` on, until it has
    /// sent `most` bytes. Returns the block to go on with, if any is left
    /// that may go when the records up to `durable` are.
    ///
    /// The device may do the writes between two flushes in any order, but
    /// has a block twice among them only if both are the same: a page that
    /// takes the place of another waits for a record, and that record for
    /// the flush after the first write.
    pub fn send(
        &mut self,
        disk: &mut impl Device,
        durable: u64,
        from: u32,
        most: usize,
    ) -> Result<Option<u32>> {
        let may_go = |page: &Page| page.may_go(durable);
        let next = self.write_some(disk, from, most, may_go)?;
        for (_, page) in self
            .pages
            .range_mut(from..)
            .take_while(|(&b, _)| next.is_none_or(|n| b < n))
        {
            if may_go(page) {
                page.sent = true;
                self.waiting -= 1;
            }
        }
        Ok(next)
    }

    /// Writes all that is still to be sent, for a root that has it.
    pub fn write(&self, disk: &mut impl Device) -> Result<()> {
        self.write_some(disk, 0, usize::MAX, |page| !page.sent)?;
        Ok(())
    }

    /// Writes the pages that `goes` says from the block `from` on, up to
    /// `most` bytes, and returns the block of the next one.
    fn write_some(
        &self,
        disk: &mut impl Device,
        from: u32,
        most: usize,
        goes: impl Fn(&Page) -> bool,
    ) -> Result<Option<u32>> {
        let mut sent = 0;
        let mut merged = Vec::new();
        let mut pages = self
            .pages
            .range(from..)
            .filter(|(_, page)| goes(page))
            .peekable();
        while let Some((&block, first)) = pages.next_if(|_| sent < most) {
            let mut end = first.at + BLOCK;
            let mut next = block + 1;
            merged.clear();
            let last = block + (PIECE / BLOCK) as u32;
            while let Some((_, other)) = pages.next_if(|(&b, _)| b == next && b < last) {
                next += 1;
                if merged.is_empty() && Arc::ptr_eq(&first.run, &other.run) && other.at == end {
                    end += BLOCK;
                } else {
                    if merged.is_empty() {
                        merged.extend_from_slice(&first.run[first.at..end]);
                    }
                    merged.extend_from_slice(other.data());
                }
            }
            disk.write(
                block,
                if merged.is_empty() {
                    &first.run[first.at..end]
                } else {
                    &merged
                },
            )?;
            sent += (next - block) as usize * BLOCK;
        }
        Ok(pages.peek().map(|(&block, _)| block))
    }
}
