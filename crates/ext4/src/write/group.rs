//! What the running transaction has of the groups, and the lock under which
//! one changes.
//!
//! A group's bitmaps, the counts in its descriptor and the blocks freed in it
//! belong together: who changes one has the group to itself from the look at
//! them on. Nobody has two groups at a time. Who only wants to know where a
//! group's tables are, or its counts as they were a moment ago, reads the
//! descriptor without the lock.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use super::bitmap::Runs;
use crate::superblock::Group;
use crate::{BlockSource, Error, Filesystem, Lock, Locks, Rank};

/// How many locks the groups share.
const PARTS: usize = 64;

pub(crate) struct Groups<L: Locks> {
    parts: Box<[Part<L>]>,
    /// How many blocks the running transaction freed.
    freed: AtomicU64,
}

struct Part<L: Locks> {
    /// The blocks that the running transaction freed in the groups of the
    /// part. Whoever has the lock has these groups to itself.
    freed: L::Mutex<Runs>,
    /// Descriptors written in the running transaction, until their bitmap
    /// checksums are final. Lookups of inodes reuse the parsed fields.
    changed: L::Spin<BTreeMap<u32, Group>>,
}

/// A group that the caller has to itself.
pub(crate) struct Held<'a> {
    pub(super) group: u32,
    pub(super) freed: &'a mut Runs,
}

impl<L: Locks> Groups<L> {
    pub(super) fn new() -> Self {
        let part = |_| Part {
            freed: Lock::new(Runs::default(), Rank::Groups),
            changed: Lock::new(BTreeMap::new(), Rank::Leaf),
        };
        Self {
            parts: (0..PARTS).map(part).collect(),
            freed: AtomicU64::new(0),
        }
    }

    fn part(&self, group: u32) -> &Part<L> {
        &self.parts[group as usize % PARTS]
    }

    /// Group `group`, if the running transaction has written its descriptor.
    pub(crate) fn changed(&self, group: u32) -> Option<Group> {
        self.part(group)
            .changed
            .with(|changed| changed.get(&group).cloned())
    }

    pub(super) fn put(&self, group: u32, g: Group) {
        self.part(group)
            .changed
            .with(|changed| changed.insert(group, g));
    }

    /// Takes the numbers of the groups whose descriptors were written, in
    /// order, and forgets the descriptors.
    pub(super) fn take_changed(&self) -> Vec<u32> {
        let mut groups = Vec::new();
        for part in &self.parts {
            groups.extend(part.changed.with(core::mem::take).into_keys());
        }
        groups.sort_unstable();
        groups
    }

    /// How many blocks the running transaction freed.
    pub(super) fn freed(&self) -> u64 {
        self.freed.load(Ordering::Acquire)
    }

    /// Calls `each` with the runs of blocks that the running transaction
    /// freed, in no order.
    pub(super) fn each_freed(&self, mut each: impl FnMut(u64, u64)) {
        for part in &self.parts {
            part.freed.with(|freed| {
                for (start, len) in freed.iter() {
                    each(start, len);
                }
            });
        }
    }

    /// Takes the runs of blocks that the running transaction freed.
    pub(super) fn take_freed(&self) -> Runs {
        let mut all = Runs::default();
        for part in &self.parts {
            for (start, len) in part.freed.with(core::mem::take).iter() {
                all.insert(start, len);
            }
        }
        self.freed.store(0, Ordering::Release);
        all
    }
}

impl<S: BlockSource> Filesystem<S> {
    /// Has `change` change group `group`, which it has to itself. It takes no
    /// other group.
    pub(super) fn in_group<R>(
        &self,
        group: u32,
        change: impl FnOnce(&mut Held<'_>) -> Result<R, Error>,
    ) -> Result<R, Error> {
        let part = self.running()?.groups.part(group);
        part.freed.with(|freed| change(&mut Held { group, freed }))
    }

    /// Has `look` look at group `group` and the blocks that the running
    /// transaction freed there, while nobody changes them.
    pub(super) fn with_freed<R>(&self, group: u32, look: impl FnOnce(&Runs) -> R) -> R {
        match &self.state {
            Some(state) => state.groups.part(group).freed.with(|freed| look(freed)),
            None => look(&Runs::default()),
        }
    }

    /// Notes that blocks `start..start + len` of `held`, which the bitmap says
    /// are free, are to stay out of reach until the transaction commits.
    pub(super) fn hold_back(&self, held: &mut Held<'_>, start: u64, len: u64) -> Result<(), Error> {
        held.freed.insert(start, len);
        // Before the blocks count as free: who asks how many of the free ones
        // are to be had reads these two the other way round.
        self.running()?
            .groups
            .freed
            .fetch_add(len, Ordering::AcqRel);
        self.free_blocks.fetch_add(len, Ordering::AcqRel);
        Ok(())
    }
}
