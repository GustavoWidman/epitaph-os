//! The label and the UUID of the filesystem, which every superblock has.

use alloc::vec::Vec;

use crate::crc::crc32c;
use crate::superblock::{self, GroupCsum, COMPAT_STABLE_INODES, INCOMPAT_CSUM_SEED};
use crate::{le16, le32, set32, BlockSource, Error, Filesystem};

/// How many backups follow a change, which is more than `sparse_super` has of
/// them. Without it each group has one, too many for a transaction, and
/// e2fsck brings the rest up to date.
const BACKUPS: usize = 64;

const UUID_AT: usize = 0x68;
const LABEL_AT: usize = 0x78;

impl<S: BlockSource> Filesystem<S> {
    /// Gives the filesystem `label`, with zeros after its end.
    pub fn set_label(&mut self, label: [u8; 16]) -> Result<(), Error> {
        self.set_in_superblocks(LABEL_AT, label)?;
        self.sb.label = label;
        Ok(())
    }

    /// Whether the filesystem can take another UUID: not where checksums or
    /// the numbers of inodes depend on the one it has.
    pub fn takes_uuid(&self) -> bool {
        let sb = &self.sb;
        let is_free = sb.group_csum == GroupCsum::None || sb.incompat & INCOMPAT_CSUM_SEED != 0;
        is_free && sb.compat & COMPAT_STABLE_INODES == 0
    }

    /// Gives the filesystem `uuid`. `Invalid` unless
    /// [`Filesystem::takes_uuid`].
    pub fn set_uuid(&mut self, uuid: [u8; 16]) -> Result<(), Error> {
        if !self.takes_uuid() {
            return Err(Error::Invalid);
        }
        self.set_in_superblocks(UUID_AT, uuid)?;
        self.sb.uuid = uuid;
        Ok(())
    }

    /// Puts `field` at byte `at` of the superblock and of its backups that are
    /// whole. Changes nothing if a block cannot be read.
    fn set_in_superblocks(&mut self, at: usize, field: [u8; 16]) -> Result<(), Error> {
        let has_checksum = self.sb.csum_seed.is_some();
        let groups = 1..u64::from(self.sb.groups);
        let first = u64::from(self.sb.first_data_block);
        let backups: Vec<u64> = groups
            .filter(|&group| self.sb.has_super(group))
            .take(BACKUPS)
            .map(|group| first + group * u64::from(self.sb.blocks_per_group))
            .collect();
        let checksum = |sb: &[u8]| crc32c(!0, &sb[..superblock::CHECKSUM_AT]);
        let mut whole = Vec::with_capacity(backups.len());
        for block in backups {
            let sb = &self.block_mut(block)?[..superblock::LEN];
            let is_whole = le16(sb, 0x38) == superblock::MAGIC
                && (!has_checksum || le32(sb, superblock::CHECKSUM_AT) == checksum(sb));
            if is_whole {
                whole.push(block);
            }
        }
        // A commit gives it its checksum.
        self.sb_mut()?[at..at + field.len()].copy_from_slice(&field);
        for block in whole {
            let sb = &mut self.block_mut(block)?[..superblock::LEN];
            sb[at..at + field.len()].copy_from_slice(&field);
            if has_checksum {
                let sum = checksum(sb);
                set32(sb, superblock::CHECKSUM_AT, sum);
            }
        }
        Ok(())
    }
}
