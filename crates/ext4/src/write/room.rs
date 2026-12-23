//! Room in the transaction for a change of names, before it begins.
//!
//! A transaction has to fit in the journal, and changes may run side by side.
//! So each takes room for the most blocks that it may touch before it touches
//! the first, and gives it back when it is over: by then what it did touch
//! counts itself. One that finds no room has changed nothing and runs again
//! after the next commit.
//!
//! How many blocks that is depends on the directory. One in many pieces has a
//! tree of extents, which is written anew when its last leaf is full.

use super::{NodeKind, Rename, Room};
use crate::inode::Inode;
use crate::{BlockSource, Error, Filesystem};

/// The extents that fit in an inode.
const ROOT_EXTENTS: u64 = 4;

/// What a change may touch.
#[derive(Clone, Copy, Default)]
struct Most {
    /// The blocks it changes in place.
    fixed: u64,
    /// The blocks it takes from the free ones, each of which may be in another
    /// group.
    new: u64,
    /// The groups it changes besides.
    groups: u64,
}

impl Most {
    /// A new inode: its bitmap, its place in the table, and a block for the
    /// attributes that find no room there.
    const INODE: Self = Self {
        fixed: 2,
        new: 1,
        groups: 1,
    };

    const fn fixed(fixed: u64) -> Self {
        Self {
            fixed,
            new: 0,
            groups: 0,
        }
    }

    fn and(self, other: Self) -> Self {
        Self {
            fixed: self.fixed + other.fixed,
            new: self.new + other.new,
            groups: self.groups + other.groups,
        }
    }
}

/// A change of names, by what its room depends on.
pub(super) enum Change<'a> {
    Create(&'a Inode, NodeKind<'a>),
    CreateUnnamed,
    Link(&'a Inode),
    /// `unlink` and `rmdir`, and that the inode goes on the orphan list.
    Remove,
    /// To a name of the directory.
    Rename(&'a Inode, Rename),
    Release(&'a Inode),
}

impl<S: BlockSource> Filesystem<S> {
    /// Takes room for `change`, until what this returns is dropped.
    /// `TransactionFull` if there is none.
    pub(super) fn room_for(&self, change: Change<'_>) -> Result<Room<'_>, Error> {
        self.room_of(match self.is_limited {
            true => self.most_of(change),
            false => 0,
        })
    }

    fn room_of(&self, blocks: u32) -> Result<Room<'_>, Error> {
        let state = self.running()?;
        #[cfg(feature = "craft")]
        state
            .asked
            .store(blocks, core::sync::atomic::Ordering::Relaxed);
        let room = state.txn.room(blocks, self.transaction_limit() as u32);
        room.ok_or(Error::TransactionFull)
    }

    /// Takes room for [`Filesystem::release`] of `inode`, which does not ask
    /// for any itself: a caller that finds none can still put the inode on
    /// the orphan list. So this asks in any case, whatever
    /// [`Filesystem::limit_transaction`] said.
    pub fn room_to_release(&self, inode: &Inode) -> Result<Room<'_>, Error> {
        self.room_of(self.most_of(Change::Release(inode)))
    }

    /// Has changes of names fail with `TransactionFull` that might make the
    /// transaction larger than [`Filesystem::transaction_limit`], or not. One
    /// that finds it empty runs in any case.
    pub fn limit_transaction(&mut self, is_limited: bool) {
        self.is_limited = is_limited;
    }

    /// The room that the last change asked for, in blocks, for tests.
    #[cfg(feature = "craft")]
    pub fn room_asked(&self) -> usize {
        let asked = self.state.as_ref().map(|state| &state.asked);
        asked.map_or(0, |asked| {
            asked.load(core::sync::atomic::Ordering::Relaxed) as usize
        })
    }

    fn most_of(&self, change: Change<'_>) -> u32 {
        let most = match change {
            Change::Create(dir, kind) => {
                let contents = Most {
                    new: u64::from(matches!(kind, NodeKind::Directory | NodeKind::Symlink(_))),
                    // The parent.
                    ..Most::fixed(1)
                };
                self.most_of_name(dir).and(Most::INODE).and(contents)
            }
            // And the superblock, which has the head of the orphan list.
            Change::CreateUnnamed => Most::INODE.and(Most::fixed(1)),
            // Two inodes, and the one before the file on the orphan list or
            // the superblock.
            Change::Link(dir) => self.most_of_name(dir).and(Most::fixed(3)),
            // Two inodes, the leaf and the superblock.
            Change::Remove => Most::fixed(4),
            Change::Rename(to, how) => {
                // The inodes of both directories and both names, the
                // superblock, the old name's leaf and a `..`.
                let both = Most::fixed(7);
                match how {
                    // The other leaf and another `..`.
                    Rename::Exchange => both.and(Most::fixed(2)),
                    // A whiteout has no attributes.
                    Rename::Whiteout { .. } => both.and(self.most_of_name(to)).and(Most {
                        new: 0,
                        ..Most::INODE
                    }),
                    Rename::Replace | Rename::NoReplace => both.and(self.most_of_name(to)),
                }
            }
            // The inode, its bitmap, the superblock, what is before it on the
            // orphan list, and a block of attributes that another inode
            // shares. The blocks it frees leave the transaction, but their
            // groups change.
            Change::Release(inode) => Most {
                fixed: 5,
                new: 0,
                groups: 1 + inode.blocks / self.sectors_per_block(),
            },
        };
        let sb = &self.sb;
        let descriptors = sb.block_size / sb.desc_size;
        let groups = most.new + most.groups;
        let blocks = most.fixed
            + most.new
            + groups.min(sb.groups.into())
            + groups.min(sb.groups.div_ceil(descriptors).into());
        u32::try_from(blocks).unwrap_or(u32::MAX)
    }

    /// A new name in directory `dir`, but for the inode of `dir`. Either a leaf
    /// splits, with an index block for each level that changes and one for
    /// each below the root that is full, or the only block becomes the root of
    /// an index with three leaves. The tree of extents gets at most one block
    /// more at each level, and one level. A map of blocks becomes a tree of
    /// extents, which may have one for each block.
    fn most_of_name(&self, dir: &Inode) -> Most {
        const NEW: u64 = 3;
        let blocks = dir.blocks / self.sectors_per_block();
        let size = dir.size / u64::from(self.sb.block_size);
        let nodes = blocks.saturating_sub(size);
        let in_place = 1 + self.max_levels() as u64 + nodes;
        if !dir.has_extents() && !dir.is_inline() {
            let levels = self.tree_levels((size + NEW) as usize);
            return Most {
                fixed: in_place,
                new: NEW + levels.iter().sum::<usize>() as u64,
                // The blocks of the map that the tree has no use for.
                groups: nodes,
            };
        }
        let extents = u64::from(self.sb.block_size) / 12 - 1;
        let (mut depth, mut reach) = (0, 0);
        while reach < nodes {
            // The most blocks that a tree with a level more has.
            reach = reach * extents + ROOT_EXTENTS;
            depth += 1;
        }
        Most {
            fixed: in_place,
            new: NEW + depth + 1,
            groups: 0,
        }
    }
}
