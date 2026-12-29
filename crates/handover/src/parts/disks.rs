//! What programs set of disks, whether or not somebody uses them.

use alloc::vec::Vec;

use crate::wire::{fields, Bytes};

fields! {
    /// A disk that programs changed since a driver found it. The next kernel
    /// knows it again by where it is, and if there may be several, by how long
    /// it is.
    pub struct DiskSettings {
        /// The directory of the device that it is on, as a path below `/sys`
        /// without the numbers that change with the order in which devices are
        /// found.
        pub place: Bytes,
        /// The number that its controller has for it, if that has several disks
        /// by number.
        pub namespace: Option<u32>,
        /// Its length in sectors of 512 bytes.
        pub sectors: u64,
        /// How much to read ahead, in such sectors, as `BLKRASET` takes it.
        pub read_ahead: u64,
        /// `BLKROSET` made it read-only, and so each of these partitions alone.
        pub is_protected: bool,
        pub protected_partitions: Vec<u32>,
    }

    /// A disk or a partition of one, as far as the next kernel does not learn it
    /// from the disk.
    pub struct DiskPart {
        /// The name of the disk, such as `vda`, its device number as `stat`
        /// shows it, and whether `BLKROSET` made it read-only.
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
}
