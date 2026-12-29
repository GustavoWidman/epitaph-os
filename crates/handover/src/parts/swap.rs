//! The swap areas that are on, and the pages of programs that are there and
//! not in memory.

use alloc::vec::Vec;

use super::Place;
use crate::{
    section,
    wire::{fields, Bytes, Field},
};

fields! {
    /// They are in the order in which pages go to them.
    pub struct SwapArea {
        /// Its place among all, by which `/proc/swaps` lists them.
        pub number: u32,
        /// The device or the file that somebody gave to `swapon`.
        pub place: Place,
        pub priority: i32,
        /// The slots that it has, that of its header among them. Each has a
        /// page of [`PAGE_SIZE`](crate::PAGE_SIZE) bytes.
        pub slots: u32,
        /// The CRC-32C of the first page, which `mkswap` wrote.
        pub header: u32,
        /// In how many pieces the slots are on the disk, which is one if the
        /// area is no file.
        pub pieces: u32,
        /// The slots that could not be written, in rising order.
        pub lost: Vec<u32>,
        /// None if it is a file.
        pub disk: Option<SwapDisk>,
    }

    /// The disk that an area is on.
    pub struct SwapDisk {
        /// Its name, such as `vda`, its device number as `stat` shows it, and
        /// whether `BLKROSET` made it read-only.
        pub name: Bytes,
        pub disk: u64,
        pub is_disk_protected: bool,
        /// The number of the partition, or 0 for the whole disk. Then the same
        /// of that.
        pub partition: u32,
        pub device: u64,
        pub is_protected: bool,
        /// The length of the partition, or of the disk, in bytes.
        pub len: u64,
    }

    /// The pages of an address space that are in no frame. One may have several
    /// of these, each of which has [so many](SwappedPages::MOST) runs at the
    /// most.
    pub struct SwappedPages {
        pub space: u32,
        pub runs: Vec<SwappedRun>,
    }

    /// Pages next to each other in slots next to each other.
    pub struct SwappedRun {
        /// The number of the first page.
        pub page: u64,
        /// The number of the area, and of the first slot there. Other address
        /// spaces may name the same slots.
        pub area: u32,
        pub slot: u32,
        pub count: u32,
        /// The control group that pays for the slots, or 0 for nobody.
        pub group: u64,
    }
}

impl SwapArea {
    /// There are fewer areas than this.
    pub const AREAS: u32 = 30;
}

impl SwappedPages {
    /// The most runs that one section has room for.
    pub const MOST: usize = (section::MOST_BYTES - Self::LEAST) / SwappedRun::LEAST;
}
