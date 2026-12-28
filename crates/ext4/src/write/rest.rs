//! A filesystem at rest: mounted, and on the disk as if it were unmounted.

use alloc::vec::Vec;

use crate::crc::crc32c;
use crate::superblock::{self, INCOMPAT_RECOVER};
use crate::{le32, BlockDevice, BlockSource, Error, Filesystem, Options, Time};

/// What tells the disk of a filesystem at rest from that of another one, and
/// from its own after anybody used it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rest {
    /// The CRC-32C of the superblock but for its last four bytes. They are
    /// that same sum where it has one, and would make every sum over them the
    /// same.
    pub superblock: u32,
    /// The sequence of the journal's next transaction, or 0 without a
    /// journal. It goes up with every commit, while a superblock may be the
    /// same after two in one second.
    pub sequence: u32,
}

/// A file without a name that somebody has open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unlinked {
    pub ino: u32,
    /// Tells it from another file with the same inode number.
    pub generation: u32,
}

/// Why [`Filesystem::resume`] does not take a disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoResume {
    /// It cannot be read, or a mount would refuse it too.
    Unusable(Error),
    /// It is not at rest, or was used since.
    Changed,
    /// This inode is not the file without a name that somebody has open.
    Held(u32),
}

impl From<Error> for NoResume {
    fn from(err: Error) -> Self {
        Self::Unusable(err)
    }
}

impl<S: BlockSource> Filesystem<S> {
    /// Checks, after [`Filesystem::unmount`] and before the next change, that
    /// the disk needs no journal and nothing in memory: whoever mounts it
    /// next finds all that was written, with the files that have no name and
    /// are still open on the orphan list. Reads the superblocks of the
    /// filesystem and of the journal from the disk again. One that was never
    /// mounted to write is at rest if its disk is.
    pub fn check_rest(&self) -> Result<Rest, Error> {
        let Some(state) = &self.state else {
            return self.rest_on_disk().map(|(rest, _)| rest);
        };
        if state.failed {
            return Err(Error::Io);
        }
        let is_done =
            state.txn.blocks.is_empty() && state.committed.is_empty() && state.in_flight.is_none();
        if !is_done || !state.clean {
            return Err(Error::Invalid);
        }
        let (rest, orphan) = self.rest_on_disk()?;
        if orphan != state.orphans.head {
            return Err(Error::Corrupt("orphan list at rest"));
        }
        match state.journal.as_ref().map_or(0, |journal| journal.sequence) == rest.sequence {
            true => Ok(rest),
            false => Err(Error::Corrupt("journal at rest")),
        }
    }

    /// Goes on, to read only, with a filesystem that
    /// [`Filesystem::check_rest`] found at `rest`.
    pub fn resume_to_read(source: S, rest: Rest) -> Result<Self, NoResume> {
        let fs = Self::open(source, Options { read_only: true })?;
        fs.is_still_at(rest)?;
        Ok(fs)
    }

    fn is_still_at(&self, rest: Rest) -> Result<(), NoResume> {
        match self.rest_on_disk() {
            Ok((found, _)) if found == rest => Ok(()),
            Ok(_) | Err(Error::Corrupt(_)) => Err(NoResume::Changed),
            Err(err) => Err(err.into()),
        }
    }

    /// What the disk is known by, and the first of its orphans.
    fn rest_on_disk(&self) -> Result<(Rest, u32), Error> {
        let block = superblock::OFFSET >> self.sb.block_shift << self.sb.block_shift;
        let bytes = crate::read_exact(&self.source, block, self.sb.block_size as usize)?;
        let sb = &bytes[(superblock::OFFSET - block) as usize..][..superblock::LEN];
        if le32(sb, 0x60) & INCOMPAT_RECOVER != 0 {
            return Err(Error::Corrupt("superblock at rest"));
        }
        let sequence = match self.open_journal()? {
            Some(journal) if journal.start() != 0 => {
                return Err(Error::Corrupt("journal at rest"));
            }
            Some(journal) => journal.sequence,
            None => 0,
        };
        let rest = Rest {
            superblock: crc32c(!0, &sb[..superblock::CHECKSUM_AT]),
            sequence,
        };
        Ok((rest, le32(sb, LAST_ORPHAN_AT)))
    }

    /// The inodes on the orphan list, in no order that means something.
    pub fn orphans(&self) -> Vec<u32> {
        let state = self.state.as_ref();
        state.map_or_else(Vec::new, |state| {
            state.orphans.previous.keys().copied().collect()
        })
    }
}

impl<S: BlockDevice> Filesystem<S> {
    /// Goes on, to write, with a filesystem that [`Filesystem::check_rest`]
    /// found at `rest`, in place of whoever had it mounted. `held` are the
    /// files without a name that are still open: they stay on the orphan list,
    /// for [`Filesystem::release`] once nobody uses them. If one of them is
    /// not what it should be, or anything else is not as it was left, nothing
    /// is resumed.
    ///
    /// Writes nothing. The disk stays at rest until the first change commits,
    /// so another mount after a loss of power frees what was held.
    pub fn resume(source: S, now: Time, rest: Rest, held: &[Unlinked]) -> Result<Self, NoResume> {
        let mut fs = Self::open_writable(source)?;
        fs.is_still_at(rest)?;
        let (orphans, cut_after) = fs.orphan_chain()?;
        if cut_after.is_some() {
            return Err(Error::Corrupt("orphan list").into());
        }
        for &ino in orphans.previous.keys() {
            if fs.unlinked_inode(ino)?.links != 0 {
                return Err(Error::Corrupt("orphan with a name").into());
            }
        }
        for file in held {
            let is_listed = orphans.previous.contains_key(&file.ino);
            let is_it = is_listed && fs.inode_made_with(file.ino, file.generation)?.is_some();
            if !is_it {
                return Err(NoResume::Held(file.ino));
            }
        }
        let mut journal = fs.open_journal()?;
        if let Some(journal) = &mut journal {
            fs.set_journal_features(journal)?;
        }
        fs.start(journal, orphans, now);
        let was_whole = fs.is_whole()?;
        if let Some(state) = &mut fs.state {
            state.clean = true;
            state.was_whole = was_whole;
        }
        Ok(fs)
    }
}

/// `s_last_orphan`.
const LAST_ORPHAN_AT: usize = 0xE8;
