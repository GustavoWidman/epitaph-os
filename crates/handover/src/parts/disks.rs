//! What programs set of disks, whether or not somebody uses them, and the disks
//! that they made of files and of others.

use alloc::vec::Vec;

use super::{Payload, Place};
use crate::{
    wire::{bits, choices, fields, Bytes},
    PAGE_SIZE,
};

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

    /// What an ext4 filesystem has in its inode table of files that somebody has
    /// or watches, in the order of their numbers. The last kernel had them in
    /// memory, and the next one reads none of them. There may be several sections
    /// for one filesystem, one after the other.
    pub struct DiskInodes {
        pub filesystem: u32,
        pub inodes: Vec<DiskInode>,
    }

    pub struct DiskInode {
        pub inode: u64,
        /// As long as every inode is there, with the checksum if they have one.
        pub bytes: Bytes,
    }

    /// What a driver finds and a mapped disk or a loop disk is on, or a program
    /// has open. The next kernel knows it by what it starts with, as it may have
    /// no filesystem that anybody could read.
    pub struct LowerDisk {
        pub part: DiskPart,
        /// The CRC-32C of its first [bytes](LowerDisk::KNOWN_BY), where LUKS
        /// and LVM have a random number each. No other disk has the same there.
        pub first: u32,
    }

    /// A disk of the device mapper.
    pub struct MappedDisk {
        /// Its device number as `stat` shows it.
        pub device: u64,
        pub name: Bytes,
        /// Empty if it has none.
        pub uuid: Bytes,
        /// The number of the last event, for which `DM_DEV_WAIT` waits.
        pub events: u32,
        /// It keeps requests until it is resumed.
        pub is_suspended: bool,
        /// The last close removes it.
        pub goes_when_closed: bool,
        /// These three as a [`LoopDisk`] has them. The first is 0 if nobody ever
        /// loaded a table, as the disk is no device before that.
        pub sequence: u64,
        pub read_ahead: u64,
        pub is_protected: bool,
        /// The table that it has, and the one that the next resume puts in its
        /// place.
        pub table: Option<MappedTable>,
        pub next: Option<MappedTable>,
    }

    pub struct MappedTable {
        /// Whether whoever loaded it asked for a disk that nobody writes to.
        pub is_read_only: bool,
        /// How many [targets](MappedTarget) it has.
        pub targets: u32,
    }

    /// What serves some sectors of a mapped disk. Those of a table follow each
    /// other as their sectors do, from the first one on, and those of the next
    /// table follow them.
    pub struct MappedTarget {
        /// The device number of the disk.
        pub disk: u64,
        /// Whether it is of the next table.
        pub is_next: bool,
        /// How many sectors of 512 bytes it serves.
        pub sectors: u64,
        pub kind: TargetKind,
    }

    /// The sectors of a device from `start` on.
    pub struct TargetPart {
        pub device: u64,
        pub start: u64,
    }

    /// A part that is encrypted with AES-XTS.
    pub struct CryptTarget {
        pub part: TargetPart,
        pub key: CryptKey,
        /// The number of its first sector, from which that sector is encrypted.
        pub first: u64,
        /// The bytes that are encrypted as one.
        pub unit: u32,
        pub options: CryptOptions,
    }

    /// A key that a table names and does not have written out.
    pub struct RingKey {
        /// The key itself: it may be in no keyring any more.
        pub key: Payload,
        /// What it is called in a keyring.
        pub kind: Bytes,
        pub name: Bytes,
    }

    /// A part whose requests go wrong at times.
    pub struct FlakeyTarget {
        pub part: TargetPart,
        /// For how many seconds all goes well, and for how many it does not,
        /// one after the other from `since` on.
        pub up: u32,
        pub down: u32,
        pub faults: Faults,
        pub since: u64,
    }

    /// A loop disk, with or without a file. The next kernel has these and no
    /// others.
    pub struct LoopDisk {
        /// Its device number as `stat` shows it.
        pub device: u64,
        /// What `BLKGETDISKSEQ` gives, which no other disk ever has.
        pub sequence: u64,
        /// How much to read ahead, in sectors of 512 bytes.
        pub read_ahead: u64,
        /// `BLKROSET` made it read-only.
        pub is_protected: bool,
        pub file: Option<LoopFile>,
    }

    /// What a loop disk has its sectors in.
    pub struct LoopFile {
        pub on: LoopOn,
        /// Where in there the disk starts, and at how many bytes it ends or 0
        /// for all of them.
        pub offset: u64,
        pub size_limit: u64,
        /// How many sectors of 512 bytes it has, whatever became of the file
        /// since.
        pub sectors: u64,
        /// The bytes of a block.
        pub block: u32,
        /// `LO_FLAGS_*`.
        pub flags: u32,
        /// `lo_file_name`, which is whatever a program says.
        pub name: [u8; 64],
        /// In the order of their numbers.
        pub partitions: Vec<LoopPartition>,
    }

    /// A device that a loop disk is on.
    pub struct LoopDevice {
        pub device: u64,
        /// The file by which somebody opened it, and the flags of `open`.
        pub place: Place,
        pub flags: u32,
    }

    /// A partition of a loop disk.
    pub struct LoopPartition {
        pub number: u32,
        /// Its device number as `stat` shows it.
        pub device: u64,
        /// Where it starts, and its length, in sectors of 512 bytes.
        pub start: u64,
        pub sectors: u64,
        /// What the table on the disk has for it.
        pub label: Bytes,
        pub uuid: Bytes,
        pub is_protected: bool,
    }

    /// A disk whose sectors are in memory, in as few bytes as they come to.
    pub struct MemoryDisk {
        /// These four as a [`LoopDisk`] has them.
        pub device: u64,
        pub sequence: u64,
        pub read_ahead: u64,
        pub is_protected: bool,
        /// The most bytes that what is written may take, or 0 for as many as
        /// there are.
        pub limit: u64,
        /// None if it has no size yet, unless somebody has chosen how it makes
        /// pages smaller. That has 0 pages then, and no parts.
        pub store: Option<MemoryStore>,
    }

    /// What a disk in memory has. The frames stay where they are, and
    /// [`MemoryFrames`] say which they are. A change to what the `zram` crate
    /// has in them needs a new version of the disk's section, as does another
    /// algorithm.
    pub struct MemoryStore {
        /// How many pages the disk has.
        pub pages: u64,
        /// The way in which it makes them smaller, as programs call it.
        pub algorithm: Bytes,
        /// The most frames that there were, without those of tables.
        pub most_frames: u64,
        /// The requests that failed, and the pages that somebody said are of no
        /// use any more.
        pub failed_reads: u64,
        pub failed_writes: u64,
        pub erased: u64,
        /// Page `n` of the disk is in part `n % parts`, as page `n / parts`.
        pub parts: Vec<StorePart>,
    }

    pub struct StorePart {
        /// The pages that are there, those of them that are four bytes over and
        /// over, and those that ever took a whole frame.
        pub pages: u64,
        pub filled: u64,
        pub whole_ever: u64,
        /// The bytes that the pages came to.
        pub bytes: u64,
        /// How many objects there are of each size.
        pub objects: Vec<u32>,
    }

    /// Frames of a disk in memory, which follow those in the section before if
    /// that is of the same list. One section has [so many](MemoryFrames::MOST)
    /// at the most, so that reading it takes no more than a page at a time.
    pub struct MemoryFrames {
        /// The device number of the disk, and which of its parts has them.
        pub disk: u64,
        pub part: u32,
        pub list: FrameList,
        /// By their numbers.
        pub frames: Vec<u32>,
        /// What each is for: a frame of the table for the entries at that place
        /// among all such frames, and a whole page for the page with that number.
        /// Nothing for objects.
        pub uses: Vec<u32>,
    }
}

choices! {
    /// What some frames of a disk in memory have.
    pub enum FrameList {
        /// The entries of the pages. Those that are empty have no frame.
        1 => Table,
        /// The objects of the size at this place among all.
        2 => Objects(u32),
        /// A page each.
        3 => Whole,
    }

    pub enum TargetKind {
        1 => Linear(TargetPart),
        2 => Crypt(CryptTarget),
        3 => Flakey(FlakeyTarget),
        /// It reads as zeroes.
        4 => Zero,
        5 => Error,
    }

    /// The two keys of AES-XTS, one after the other.
    pub enum CryptKey {
        /// The table has it written out.
        1 => Bytes(Payload),
        2 => Ring(RingKey),
        /// One of so many bytes that somebody wiped. Its disk is suspended, and
        /// takes no resume until it gets another one.
        3 => Wiped(u32),
    }

    /// What a loop disk is on.
    pub enum LoopOn {
        /// The number of an open [file](super::File) of a filesystem.
        1 => File(u32),
        2 => Device(LoopDevice),
    }
}

bits! {
    /// What a table asks of a target that encrypts.
    pub struct CryptOptions: u32 {
        ALLOW_DISCARDS = 1,
        SAME_CPU_CRYPT = 2,
        HIGH_PRIORITY = 4,
        SUBMIT_FROM_CRYPT_CPUS = 8,
        NO_READ_WORKQUEUE = 16,
        NO_WRITE_WORKQUEUE = 32,
        /// Units have numbers that follow each other, not those of sectors.
        COUNT_UNITS = 64,
    }

    /// What goes wrong at a flakey target. At most one of the last two does.
    pub struct Faults: u32 {
        READS_FAIL = 1,
        WRITES_VANISH = 2,
        WRITES_FAIL = 4,
    }
}

impl LowerDisk {
    pub const KNOWN_BY: usize = PAGE_SIZE;
}

impl MemoryDisk {
    /// What kernels that read no more than version 1 make pages smaller with.
    pub const FIRST_ALGORITHM: &[u8] = b"lz4";

    pub(super) fn needs_version(&self) -> u16 {
        match &self.store {
            Some(store) if store.algorithm.0 != Self::FIRST_ALGORITHM => 2,
            _ => 1,
        }
    }
}

impl MemoryFrames {
    /// The most frames that one section names.
    pub const MOST: usize = PAGE_SIZE / size_of::<u32>();

    /// Which list they are of, in the order that the lists have.
    pub fn list_of(&self) -> (u64, u32, u32, u32) {
        let (kind, size) = match self.list {
            FrameList::Table => (1, 0),
            FrameList::Objects(size) => (2, size),
            FrameList::Whole => (3, 0),
        };
        (self.disk, self.part, kind, size)
    }
}

impl TargetKind {
    /// The part of a device that has its sectors.
    pub fn part(&self) -> Option<&TargetPart> {
        match self {
            Self::Linear(part) => Some(part),
            Self::Crypt(crypt) => Some(&crypt.part),
            Self::Flakey(flakey) => Some(&flakey.part),
            Self::Zero | Self::Error => None,
        }
    }
}
