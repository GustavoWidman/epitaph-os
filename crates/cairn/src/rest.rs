//! A volume at rest: mounted, and on the disk as if it were unmounted.
//!
//! After a checkpoint the disk has all of it, and the log is empty. Whoever
//! goes on with it in place of this one needs only the numbers of the objects
//! that have no name and that somebody has open. An ordinary mount would free
//! them.

use super::*;

/// What tells the disk of a volume at rest from that of another one, and from
/// its own after anybody used it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rest {
    /// The CRC-32C of the superblock, which has random bits.
    pub superblock: u32,
    /// That of the last checkpoint. It goes up with each.
    pub generation: u64,
}

/// Why [`Volume::resume`] does not take a disk.
#[derive(Debug, PartialEq, Eq)]
pub enum NoResume {
    /// It cannot be read, or a mount would refuse it too.
    Unusable(Error),
    /// It is not at rest, or was used since.
    Changed,
    /// The object with this number is not one without a name.
    Held(u64),
}

impl From<Error> for NoResume {
    fn from(err: Error) -> Self {
        Self::Unusable(err)
    }
}

impl<D: Device> Volume<D> {
    /// Checks, after a checkpoint and before the next change, that the disk has
    /// everything: whoever takes the volume next finds what is here, with the
    /// [objects without a name](Self::without_names). Fails with [`Error::Invalid`]
    /// if there are changes that only the log or this volume has.
    ///
    /// Reads again what a mount reads and this volume may not have looked at
    /// for as long as it is there: the superblocks, the bitmaps and the nodes
    /// above the leaves. That takes at most 1 MiB of memory for a moment.
    pub fn check_rest(&mut self) -> Result<Rest> {
        let is_done = self.saving.is_none() && self.used == 0 && self.pending.items.is_empty();
        if self.failed || !is_done {
            return Err(Error::Invalid);
        }
        let (rest, (.., header)) = Self::rest_on(&mut self.disk).map_err(|why| match why {
            NoResume::Unusable(err) => err,
            _ => Error::Corrupt,
        })?;
        if (header.generation, header.next) != (self.checkpoint_generation, self.next) {
            return Err(Error::Corrupt);
        }
        self.space.check_saved(&mut self.disk, &header.space)?;
        self.tree
            .check_saved(&mut self.disk, &self.space, header.root)?;
        Ok(rest)
    }

    /// Fails unless `disk` has a volume that was left at `rest` and that nobody
    /// used since. Reads little, and says nothing of the rest of the volume.
    pub fn is_left_at(disk: &mut D, rest: Rest) -> core::result::Result<(), NoResume> {
        Self::left_at(disk, rest).map(drop)
    }

    /// Goes on with the volume that [`check_rest`](Self::check_rest) found at
    /// `rest`, in place of whoever had it mounted. The objects `held` are those
    /// without a name that somebody has open, and stay for
    /// [`release`](Self::release). The index takes no more than `most_memory`,
    /// as in [`mount_within`](Self::mount_within).
    ///
    /// Writes nothing. The disk stays at rest until the first change.
    pub fn resume(
        mut disk: D,
        rest: Rest,
        held: &[u64],
        most_memory: usize,
    ) -> core::result::Result<Self, NoResume> {
        let found = Self::left_at(&mut disk, rest)?;
        let mut fs = Self::load(disk, &found, most_memory)?;
        for &id in held {
            let is_unnamed = fs.look(|fs| {
                let item = fs.tree.get(Key(0, ORPHAN, id))?;
                Ok(item.is_some_and(<[u8]>::is_empty) && fs.inode(id)?.links == 0)
            });
            if !is_unnamed? {
                return Err(NoResume::Held(id));
            }
        }
        Ok(fs)
    }

    /// The objects without a name, in the order of their numbers.
    pub fn without_names(&self) -> Result<Vec<u64>> {
        let orphans = self.orphans()?.into_iter();
        Ok(orphans
            .filter_map(|(id, goal)| goal.is_none().then_some(id))
            .collect())
    }

    fn left_at(disk: &mut D, rest: Rest) -> core::result::Result<(u32, bool, Super), NoResume> {
        match Self::rest_on(disk)? {
            (found, header) if found == rest => Ok(header),
            _ => Err(NoResume::Changed),
        }
    }

    /// What `disk` is known by, with its superblock, if the log is empty. After
    /// an [`fsync`](Self::fsync) of somebody else both superblocks are what they
    /// were, and only the log is not.
    fn rest_on(disk: &mut D) -> core::result::Result<(Rest, (u32, bool, Super)), NoResume> {
        let found = Self::superblock(disk).map_err(|err| match err {
            Error::Corrupt => NoResume::Changed,
            err => err.into(),
        })?;
        let header = &found.2;
        let next = header.generation.checked_add(1).ok_or(Error::Corrupt)?;
        let record = Self::read_record(disk, &mut Vec::new(), (header.head, LOG), next, 0)?;
        if record.is_some() {
            return Err(NoResume::Changed);
        }
        let rest = Rest {
            superblock: header.sum,
            generation: header.generation,
        };
        Ok((rest, found))
    }
}
