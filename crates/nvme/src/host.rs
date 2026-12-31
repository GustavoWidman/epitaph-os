//! Memory of the machine that a controller without its own keeps its tables
//! in: what it asks for, which blocks it gets, and the list that names them.

use alloc::vec::Vec;

use crate::PAGE;

/// What a controller asks for, in pages.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HostMemory {
    /// What it would like; 0 if it needs none.
    pub preferred: u32,
    /// Below this it can do nothing with it.
    pub least: u32,
    /// The smallest block that it takes; 0 if it does not say.
    pub least_block: u32,
    /// How many blocks it takes; 0 if it does not say.
    pub most_blocks: u16,
}

/// `1 << order` pages in a row at `address`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Block {
    pub address: u64,
    pub order: usize,
}

impl HostMemory {
    /// The blocks that fit on a list of one page.
    const LISTED: usize = PAGE as usize / 16;

    /// Takes blocks of up to `1 << largest` pages from `take`, `most` pages in
    /// all, until the controller has what it would like. `take` gives a block
    /// of an order, or nothing if there is none. The larger ones go first, as
    /// the controller may take only a few. There may be too little in the end,
    /// see [`HostMemory::suffices`].
    pub fn gather(
        &self,
        most: u64,
        largest: usize,
        mut take: impl FnMut(usize) -> Option<u64>,
    ) -> Vec<Block> {
        let smallest = u64::from(self.least_block.max(1)).next_power_of_two();
        let preferred = u64::from(self.preferred).next_multiple_of(smallest);
        let mut wanted = preferred.min(most / smallest * smallest);
        let count = match self.most_blocks {
            0 => Self::LISTED,
            count => Self::LISTED.min(count.into()),
        };
        let mut blocks = Vec::new();
        if wanted < u64::from(self.least) {
            return blocks;
        }
        for order in (smallest.trailing_zeros() as usize..=largest).rev() {
            while wanted >= 1 << order && blocks.len() < count {
                let Some(address) = take(order) else {
                    break;
                };
                blocks.push(Block { address, order });
                wanted -= 1 << order;
            }
        }
        blocks
    }

    /// Whether the controller can do something with `blocks`.
    pub fn suffices(&self, blocks: &[Block]) -> bool {
        !blocks.is_empty() && pages(blocks) >= u64::from(self.least)
    }
}

/// How many pages `blocks` have.
pub fn pages(blocks: &[Block]) -> u64 {
    blocks.iter().map(|block| 1 << block.order).sum()
}

impl Block {
    /// The entry of the list that names the block to the controller.
    pub fn entry(&self) -> [u64; 2] {
        [self.address, 1 << self.order]
    }
}
