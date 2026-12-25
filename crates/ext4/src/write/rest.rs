//! A filesystem at rest: mounted, and on the disk as if it were unmounted.

use crate::crc::crc32c;
use crate::superblock::{self, INCOMPAT_RECOVER};
use crate::{le32, BlockSource, Error, Filesystem};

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

impl<S: BlockSource> Filesystem<S> {
    /// Checks, after [`Filesystem::unmount`] and before the next change, that
    /// the disk needs no journal and nothing in memory: whoever mounts it
    /// next finds all that was written, with the files that have no name and
    /// are still open on the orphan list. Reads the superblocks of the
    /// filesystem and of the journal from the disk again.
    pub fn check_rest(&self) -> Result<Rest, Error> {
        let state = self.state.as_ref().ok_or(Error::Invalid)?;
        if state.failed {
            return Err(Error::Io);
        }
        let is_done =
            state.txn.blocks.is_empty() && state.committed.is_empty() && state.in_flight.is_none();
        if !is_done || state.journal.is_some() && !state.clean {
            return Err(Error::Invalid);
        }
        let block = superblock::OFFSET >> self.sb.block_shift << self.sb.block_shift;
        let bytes = crate::read_exact(&self.source, block, self.sb.block_size as usize)?;
        let sb = &bytes[(superblock::OFFSET - block) as usize..][..superblock::LEN];
        if le32(sb, 0x60) & INCOMPAT_RECOVER != 0 {
            return Err(Error::Corrupt("superblock at rest"));
        }
        if le32(sb, LAST_ORPHAN_AT) != state.orphans.head {
            return Err(Error::Corrupt("orphan list at rest"));
        }
        let mut sequence = 0;
        if let Some(journal) = &state.journal {
            let on_disk = self.open_journal()?.ok_or(Error::Corrupt("journal"))?;
            if on_disk.start() != 0 || on_disk.sequence != journal.sequence {
                return Err(Error::Corrupt("journal at rest"));
            }
            sequence = journal.sequence;
        }
        Ok(Rest {
            superblock: crc32c(!0, &sb[..superblock::CHECKSUM_AT]),
            sequence,
        })
    }
}

/// `s_last_orphan`.
const LAST_ORPHAN_AT: usize = 0xE8;
