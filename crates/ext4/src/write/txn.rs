//! The running transaction: the metadata blocks changed since the last one.
//!
//! The blocks are spread by number over parts with a lock each, so that
//! changes of different blocks seldom meet. A change edits a block in one
//! hold of its part and reads nothing from the disk meanwhile. Who reads a
//! block shares it and lets go of the part; an edit then makes a copy, so
//! nobody sees half of one.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::Range;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::inode::AsOf;
use crate::journal::Block;
use crate::{Lock, Locks, Rank};

const PARTS: usize = 64;

/// The metadata blocks the running transaction changed, by block number.
/// Each is the transaction's own until it commits, so a change edits it
/// without a copy; a commit then shares it with the committed blocks and
/// with the commit's writes.
pub(crate) struct Txn<L: Locks> {
    parts: Box<[L::Spin<Part>]>,
    count: Count,
}

/// How many blocks the parts have, in the low half, and in the high half how
/// many more the changes on their way have room for. In one word, as the
/// question is whether both together fit.
struct Count(AtomicU64);

const ROOM: u64 = 1 << 32;

/// Room in the running transaction for a change, until it is over.
#[must_use = "the room is there only until this is dropped"]
pub struct Room<'a> {
    count: &'a Count,
    blocks: u32,
}

impl Drop for Room<'_> {
    fn drop(&mut self) {
        let room = u64::from(self.blocks) * ROOM;
        self.count.0.fetch_sub(room, Ordering::Relaxed);
    }
}

#[derive(Default)]
struct Part {
    blocks: BTreeMap<u64, Block>,
    /// Directory leaves edited in place, by physical block and inode seed.
    /// Their tails stay in place. Only the checksum needs updating.
    leaves: BTreeMap<u64, u32>,
    /// How many edits of inodes there were in the blocks that fall here, in
    /// this transaction and those before it. An inode stays in its block, so
    /// this puts all copies of it in order.
    inode_edits: u64,
}

impl<L: Locks> Txn<L> {
    pub(super) fn new() -> Self {
        Self {
            parts: (0..PARTS)
                .map(|_| Lock::new(Part::default(), Rank::Leaf))
                .collect(),
            count: Count(AtomicU64::new(0)),
        }
    }

    fn part(&self, block: u64) -> &L::Spin<Part> {
        &self.parts[block as usize % PARTS]
    }

    pub(super) fn len(&self) -> usize {
        self.count.0.load(Ordering::Relaxed) as u32 as usize
    }

    /// Room for `blocks` blocks more, if there are no more than `limit` with
    /// them, or none yet, or it is for none.
    pub(super) fn room(&self, blocks: u32, limit: u32) -> Option<Room<'_>> {
        let count = &self.count;
        let fits = |held: u64| {
            let all = (held >> 32) + u64::from(held as u32) + u64::from(blocks);
            (held == 0 || blocks == 0 || all <= limit.into())
                .then(|| held + u64::from(blocks) * ROOM)
        };
        let took = count
            .0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, fits);
        // Not made if it is refused: it gives back what it has when it drops.
        took.is_ok().then(|| Room { count, blocks })
    }

    pub(super) fn contains(&self, block: u64) -> bool {
        self.part(block)
            .with(|part| part.blocks.contains_key(&block))
    }

    pub(super) fn get(&self, block: u64) -> Option<Block> {
        self.part(block)
            .with(|part| part.blocks.get(&block).cloned())
    }

    /// Has `edit` change block `block`, if the transaction has it, and
    /// returns what it does. Else hands `edit` back.
    pub(super) fn edit<R, F: FnOnce(&mut [u8]) -> R>(&self, block: u64, edit: F) -> Result<R, F> {
        self.part(block)
            .with(|part| match part.blocks.get_mut(&block) {
                // A block shared with the committed ones or a reader is copied
                // here.
                Some(bytes) => Ok(edit(&mut Arc::make_mut(bytes)[..])),
                None => Err(edit),
            })
    }

    /// [`Txn::edit`] of an inode in block `block`. Also returns what a copy of
    /// it as it is then is as of.
    pub(super) fn edit_inode<R, F: FnOnce(&mut [u8]) -> R>(
        &self,
        block: u64,
        edit: F,
    ) -> Result<(R, AsOf), F> {
        self.part(block)
            .with(|part| match part.blocks.get_mut(&block) {
                Some(bytes) => {
                    part.inode_edits += 1;
                    let done = edit(&mut Arc::make_mut(bytes)[..]);
                    Ok((done, AsOf(part.inode_edits)))
                }
                None => Err(edit),
            })
    }

    /// [`Txn::get`] of a block with inodes, and what copies of them are as
    /// of.
    pub(super) fn get_inodes(&self, block: u64) -> (Option<Block>, AsOf) {
        self.part(block)
            .with(|part| (part.blocks.get(&block).cloned(), AsOf(part.inode_edits)))
    }

    /// Adds block `block`, which has `bytes`, unless the transaction has it.
    pub(super) fn bring(&self, block: u64, bytes: Block) {
        self.part(block).with(|part| {
            part.blocks.entry(block).or_insert_with(|| {
                self.count.0.fetch_add(1, Ordering::Relaxed);
                bytes
            });
        });
    }

    /// Gives block `block` the contents `bytes`, whatever it had.
    pub(super) fn put(&self, block: u64, bytes: Vec<u8>) {
        self.part(block).with(|part| {
            // A directory leaf can become the root of an htree.
            part.leaves.remove(&block);
            if part.blocks.insert(block, Arc::new(bytes)).is_none() {
                self.count.0.fetch_add(1, Ordering::Relaxed);
            }
        });
    }

    /// [`Txn::edit`] for a directory leaf, which gets its checksum, with
    /// `seed`, at the commit.
    pub(super) fn edit_leaf<R, F: FnOnce(&mut [u8]) -> R>(
        &self,
        block: u64,
        seed: u32,
        edit: F,
    ) -> Result<R, F> {
        self.part(block)
            .with(|part| match part.blocks.get_mut(&block) {
                Some(bytes) => {
                    part.leaves.insert(block, seed);
                    Ok(edit(&mut Arc::make_mut(bytes)[..]))
                }
                None => Err(edit),
            })
    }

    /// Drops the copies of `blocks`, which were freed.
    pub(super) fn drop_blocks(&self, blocks: Range<u64>) {
        let dropped = |part: &mut Part, block: u64| {
            part.leaves.remove(&block);
            if part.blocks.remove(&block).is_some() {
                self.count.0.fetch_sub(1, Ordering::Relaxed);
            }
        };
        if blocks.end - blocks.start <= PARTS as u64 {
            for block in blocks {
                self.part(block).with(|part| dropped(part, block));
            }
            return;
        }
        for part in &self.parts {
            part.with(|part| {
                while let Some((&block, _)) = part.blocks.range(blocks.clone()).next() {
                    dropped(part, block);
                }
            });
        }
    }

    /// Has `seal` write the checksum of each changed leaf, given its bytes
    /// and seed.
    pub(super) fn seal_leaves(&mut self, seal: impl Fn(&mut [u8], u32)) {
        for part in &self.parts {
            part.with(|part| {
                for (block, seed) in core::mem::take(&mut part.leaves) {
                    let bytes = part.blocks.get_mut(&block).expect("dirty directory leaf");
                    seal(&mut Arc::make_mut(bytes)[..], seed);
                }
            });
        }
    }

    /// All blocks, in the order of their numbers.
    pub(super) fn blocks(&mut self) -> Vec<(u64, Block)> {
        let mut blocks = Vec::with_capacity(self.len());
        for part in &self.parts {
            part.with(|part| {
                let part = part.blocks.iter();
                blocks.extend(part.map(|(&block, bytes)| (block, bytes.clone())));
            });
        }
        blocks.sort_unstable_by_key(|&(block, _)| block);
        blocks
    }

    /// Takes all blocks out, in the order of their numbers.
    pub(super) fn take(&mut self) -> Vec<(u64, Block)> {
        let blocks = self.blocks();
        for part in &self.parts {
            part.with(|part| part.blocks.clear());
        }
        *self.count.0.get_mut() = 0;
        blocks
    }
}
