//! What is left to free of mappings that are gone.
//!
//! Taking mappings out of an address space is quick, however much they map:
//! whole tables leave its root at once, and no CPU gets to anything through
//! them from then on. To free the pages takes time in proportion to them, so
//! whoever holds the address space's lock leaves that for when it has let go
//! of it.

use alloc::{collections::BTreeMap, vec::Vec};

use super::{swap_space, Resident, Vma};
use crate::mm::{
    frame,
    paging::{Detached, Entry},
    tlb::Root,
};

/// The pages, tables and mappings that no address space has any more.
#[derive(Default)]
pub struct Remains {
    pub(super) tables: Detached,
    /// They hold files, which go without the lock.
    pub(super) mappings: Vec<Vma>,
    pub(super) all: BTreeMap<u64, Vma>,
}

impl Remains {
    pub(super) fn is_empty(&self) -> bool {
        self.tables.is_empty() && self.mappings.is_empty() && self.all.is_empty()
    }

    /// Frees a table that was under `root`, with the pages that it maps, which
    /// are counted in `gone`. `false` if there is none.
    pub fn free_one(&mut self, root: &Root, gone: &mut Resident) -> bool {
        let is_freed = self.tables.free_one(&mut |entry| match entry {
            Entry::Page(leaf) => {
                gone.count(leaf.frame());
                frame::put_frames(leaf.frame());
            }
            Entry::Swapped(swapped) => swap_space::free(swapped.entry),
        });
        if is_freed {
            root.uncount_table();
        }
        is_freed
    }
}
