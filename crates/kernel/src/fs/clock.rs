//! The clock by which reclaim finds the pages of files that nobody needs,
//! on every filesystem that keeps its files in memory by their inodes.

use alloc::{collections::BTreeMap, sync::Arc};
use core::sync::atomic::{AtomicU64, Ordering};

use crate::{block::pages::Pages, sync::SpinLock};

/// A file with pages in memory.
pub(super) trait InMemory {
    fn pages(&self) -> &Pages;

    /// Whether the disk does not have the page at `index` yet, without a wait
    /// for a lock: `true` when that is not known.
    fn may_be_unsaved(&self, index: u64) -> bool;
}

/// The hand of one filesystem.
pub(super) struct Clock {
    /// The inode that the next [`Clock::sweep`] starts with.
    sweep_from: AtomicU64,
}

impl Clock {
    pub(super) fn new() -> Clock {
        Clock {
            sweep_from: AtomicU64::new(0),
        }
    }

    /// Drops up to `want` clean pages of `nodes` that no one holds or maps
    /// and that were not used since the last sweep came by, from where that
    /// ended, for as long as `visits` are left: each file is one, and each of
    /// its pages. Takes no lock it would wait for and allocates nothing.
    pub(super) fn sweep<K, N>(
        &self,
        nodes: &SpinLock<BTreeMap<K, Arc<N>>>,
        want: usize,
        visits: &mut usize,
    ) -> usize
    where
        K: Copy + Ord + Into<u64> + TryFrom<u64>,
        N: InMemory,
    {
        let from = K::try_from(self.sweep_from.load(Ordering::Relaxed));
        let (Some(nodes), Ok(from)) = (nodes.try_lock(), from) else {
            return 0;
        };
        let mut dropped = 0;
        for (&number, node) in nodes.range(from..).chain(nodes.range(..from)) {
            let mut is_over = false;
            *visits = visits.saturating_sub(1);
            while !is_over && dropped < want && *visits > 0 {
                let keep = |index| node.may_be_unsaved(index);
                let gone;
                (gone, is_over) = node.pages().sweep_on(want - dropped, visits, &keep);
                dropped += gone;
            }
            if !is_over {
                self.sweep_from.store(number.into(), Ordering::Relaxed);
                break;
            }
        }
        dropped
    }
}
