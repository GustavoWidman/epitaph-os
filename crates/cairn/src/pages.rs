//! Data in memory that a checkpoint has to have in its blocks.
//!
//! It is there because the log has it, or will have it with the next record.
//! Blocks that no durable root knows can be written at any time. Data in the
//! place of other data waits until its record is durable: after a power cut
//! in the middle of the write only the log has it, for the root on the disk
//! says that it is there.

use super::*;

struct Page<B> {
    data: B,
    /// The record that has to be durable before the data goes to its block,
    /// or zero.
    after: u64,
    sent: bool,
}

impl<B> Page<B> {
    fn may_go(&self, durable: u64) -> bool {
        !self.sent && self.after <= durable
    }
}

pub(super) struct Pages<B> {
    pages: BTreeMap<u32, Page<B>>,
    /// How many are still to be sent.
    waiting: usize,
}

impl<B> Default for Pages<B> {
    fn default() -> Self {
        Self {
            pages: BTreeMap::new(),
            waiting: 0,
        }
    }
}

impl<B: Block> Pages<B> {
    /// Has `data` for `block`.
    pub fn insert(&mut self, block: u32, data: B, after: u64) {
        let page = Page {
            data,
            after,
            sent: false,
        };
        let old = self.pages.insert(block, page);
        self.waiting += usize::from(old.is_none_or(|old| old.sent));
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
        self.pages.get(&block).map(|page| page.data.bytes())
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
        disk: &mut impl Device<Block = B>,
        durable: u64,
        from: u32,
        most: usize,
    ) -> Result<Option<u32>> {
        let may_go = |page: &Page<B>| page.may_go(durable);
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
    pub fn write(&self, disk: &mut impl Device<Block = B>) -> Result<()> {
        self.write_some(disk, 0, usize::MAX, |page| !page.sent)?;
        Ok(())
    }

    /// Writes the pages that `goes` says from the block `from` on, up to
    /// `most` bytes, and returns the block of the next one. Neighbours go
    /// together.
    fn write_some(
        &self,
        disk: &mut impl Device<Block = B>,
        from: u32,
        most: usize,
        goes: impl Fn(&Page<B>) -> bool,
    ) -> Result<Option<u32>> {
        let mut sent = 0;
        let mut pages = self
            .pages
            .range(from..)
            .filter(|(_, page)| goes(page))
            .peekable();
        while let Some((&block, first)) = pages.next_if(|_| sent < most) {
            let mut next = block + 1;
            let mut run = vec![first.data.clone()];
            let last = block + (PIECE / BLOCK) as u32;
            while let Some((_, other)) = pages.next_if(|(&b, _)| b == next && b < last) {
                next += 1;
                run.push(other.data.clone());
            }
            disk.write_blocks(block, run)?;
            sent += (next - block) as usize * BLOCK;
        }
        Ok(pages.peek().map(|(&block, _)| block))
    }
}
