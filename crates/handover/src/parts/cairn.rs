//! Volumes of Cairn, beside what every filesystem on a disk has.

use alloc::vec::Vec;

use super::{DiskFilesystem, FatVolume};
use crate::{
    section,
    wire::{fields, Field},
};

fields! {
    /// What the next kernel needs to go on with a volume of Cairn. Its
    /// [`DiskFilesystem`] has the CRC-32C of the superblock, and nothing of what
    /// only the other kinds have.
    pub struct CairnVolume {
        /// The number of its filesystem.
        pub filesystem: u32,
        /// That of its last checkpoint. The disk is known by it as well: the
        /// superblock stays as it is until the next one, even if somebody
        /// mounts the volume and changes a file.
        pub generation: u64,
        /// The bytes of its index above the leaves, which a kernel keeps in
        /// memory.
        pub index: u64,
        /// In the order of their numbers.
        pub unnamed: Vec<UnnamedNode>,
    }

    /// A file without a name that the volume keeps: a deleted one, or one from
    /// `O_TMPFILE`. No other file ever gets its number.
    pub struct UnnamedNode {
        pub inode: u64,
        /// `linkat` may give it a name.
        pub is_linkable: bool,
    }
}

impl CairnVolume {
    /// The most files that one section has room for.
    pub const MOST: usize = {
        let around = u32::LEAST + 2 * u64::LEAST + u32::LEAST;
        (section::MOST_BYTES - around) / UnnamedNode::LEAST
    };
}

/// What a [`DiskFilesystem`] is, with what only that kind has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskKind<'a> {
    Ext4,
    Fat(&'a FatVolume),
    Cairn(&'a CairnVolume),
}

impl DiskFilesystem {
    /// Which kind it is in a record with these `volumes`. Without the one that
    /// belongs to it, a volume of Cairn would pass for ext4.
    pub fn kind<'a>(&'a self, volumes: &'a [CairnVolume]) -> DiskKind<'a> {
        let own = volumes.binary_search_by_key(&self.number, |volume| volume.filesystem);
        match (&self.fat, own) {
            (Some(fat), _) => DiskKind::Fat(fat),
            (None, Ok(at)) => DiskKind::Cairn(&volumes[at]),
            (None, Err(_)) => DiskKind::Ext4,
        }
    }
}
