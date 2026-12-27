//! Overlays: the directories that each is made of, and those of its files that
//! somebody has. The contents are in the filesystems of the layers.

use alloc::vec::Vec;

use crate::wire::{choices, fields, Bytes};

/// The type of the [`super::KernelFilesystem`] that each is. Its files are found
/// by the numbers that they have in the record.
pub const OVERLAY: &[u8] = b"overlay";
/// The number of the root of each.
pub const OVERLAY_ROOT: u64 = 1;

fields! {
    /// What an overlay has besides its options. The filesystems of its layers
    /// have lower numbers, so none is a layer of itself.
    pub struct Overlay {
        pub filesystem: u32,
        /// The credentials of who mounted it, with whose rights the layers are
        /// used.
        pub mounter: u32,
        pub config: OverlayConfig,
        pub numbers: OverlayNumbers,
        /// The filesystems of its layers, but for those that only have data. The
        /// first is that of the layer for changes, whether there is one or not.
        pub sources: Vec<OverlaySource>,
        /// The layer for changes comes first, if there is one, and those below
        /// from the top one down.
        pub layers: Vec<OverlayLayer>,
        pub has_upper: bool,
        /// How many of them, the last ones, only have data that a file above
        /// leads to.
        pub data_only: u32,
        /// `workdir`, and in there the directory where files are made and that
        /// of the index, by their inode numbers in the filesystem of the first
        /// layer.
        pub work_base: Option<u64>,
        pub work: Option<u64>,
        pub index: Option<u64>,
        /// The user and the group of what the overlay makes for itself.
        pub owner: [u32; 2],
        /// The layer for changes takes the attributes of an overlay.
        pub has_marks: bool,
        pub is_read_only: bool,
        /// Its last mount is gone, and only files keep it.
        pub is_unmounted: bool,
        /// Which of the inode flags `SYNC` and `DIRSYNC` every file has.
        pub synchrony: u32,
        /// What `statfs` tells it by, if it has a number of its own.
        pub uuid: Option<[u8; 16]>,
        /// The number of the next file. None is used twice.
        pub next_file: u64,
        /// The number in the name of the next file in the work directory.
        pub next_temporary: u32,
        /// What the places of names in a directory follow from.
        pub seed: [u64; 2],
    }

    /// What the mount options settled at.
    pub struct OverlayConfig {
        pub default_permissions: bool,
        pub redirect: OverlayRedirect,
        pub uuid: OverlayUuid,
        pub xino: OverlayXino,
        pub metacopy: bool,
        pub durable: OverlayDurable,
        pub userxattr: bool,
        pub verity: OverlayVerity,
    }

    pub struct OverlaySource {
        /// The device number that files of it have where their numbers do not
        /// tell them from those of others.
        pub device: u64,
        /// What handles of its files name it by, if that tells it from the
        /// others.
        pub uuid: Option<[u8; 16]>,
    }

    pub struct OverlayLayer {
        /// A mount that only the overlay has, whose root is that of the layer.
        pub mount: u32,
        /// The place of its filesystem among the sources, counted from 0. For a
        /// layer that only has data it is that behind the last one.
        pub source: u32,
        /// It may have whiteouts that are regular files.
        pub is_marked: bool,
    }

    /// Files of one overlay that somebody has, and the directories above them, in
    /// the order of their numbers. There may be several sections for one, one
    /// after the other.
    pub struct OverlayFiles {
        pub filesystem: u32,
        pub files: Vec<OverlayFile>,
    }

    /// What a file of an overlay stands for. The next kernel looks nothing up
    /// for it, as its name may lead to another file, or to none.
    pub struct OverlayFile {
        pub number: u64,
        /// The type, as the highest four bits of `st_mode` have it.
        pub kind: u32,
        /// The directory that it was found in, and its name there. 0 for the
        /// root, and for a file that lost that name.
        pub directory: u64,
        pub name: Bytes,
        /// The number of its file in the layer for changes, if that has one.
        pub upper: Option<u64>,
        /// Those in the layers below, from the top one down.
        pub lower: Vec<LayerFile>,
        /// The upper file has the data, too.
        pub is_whole: bool,
        /// Where its data is in the layers that only have that, if nobody looked
        /// there yet.
        pub data_at: Option<Bytes>,
        /// The file that the upper one was copied from.
        pub came: Option<CameFrom>,
        /// The name of the upper file in the layers below, if that is another.
        pub redirect: Option<Bytes>,
        /// Nothing below counts for what is in the directory.
        pub is_opaque: bool,
        /// Some of what is in the directory may have come from below.
        pub is_impure: bool,
        /// Whiteouts in the directory may be regular files.
        pub is_marked: bool,
        /// How many names it has, if it is in the index.
        pub links: Option<u32>,
        /// A directory that was removed.
        pub is_removed: bool,
        /// A file of a layer below whose name is covered.
        pub is_covered: bool,
    }

    pub struct LayerFile {
        /// Its place among the layers of the overlay, counted from 0.
        pub layer: u32,
        pub inode: u64,
    }

    pub struct CameFrom {
        pub source: u32,
        pub inode: u64,
    }
}

choices! {
    /// How the numbers of files in the layers become those of the overlay.
    pub enum OverlayNumbers {
        1 => Same,
        /// So many high bits say which filesystem one is of.
        2 => Tagged(u32),
        3 => Apart,
    }

    pub enum OverlayRedirect {
        1 => On,
        2 => Follow,
        3 => NoFollow,
    }

    pub enum OverlayUuid {
        1 => Off,
        2 => Null,
        3 => Auto,
        4 => On,
    }

    pub enum OverlayXino {
        1 => Off,
        2 => Auto,
        3 => On,
    }

    pub enum OverlayDurable {
        1 => Volatile,
        2 => Auto,
        3 => Strict,
    }

    pub enum OverlayVerity {
        1 => Off,
        2 => On,
        3 => Require,
    }
}
