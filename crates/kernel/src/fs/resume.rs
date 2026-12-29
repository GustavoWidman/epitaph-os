//! Going on with the filesystems that the last kernel left at rest, before
//! anything is mounted. A mount of one of their disks, such as the root's, then
//! finds it in use by that same filesystem.
//!
//! Nothing is written: a disk stays at rest until the first change.

use alloc::{format, string::String, sync::Arc, vec::Vec};

use handover::{
    parts::{DiskFilesystem, DiskPart},
    Record,
};
use vfs::{FileSystem, Inode};

use super::{ext4, vfat};
use crate::{
    block::{self, known, lower, BlockDevice},
    fail,
    kexec::programs::pages_to_mount,
    log,
    mm::{self, swap, PAGE_SIZE},
};

/// What tells the disk of a filesystem at rest, of a swap area or of another
/// disk from that of another one, and that of a filesystem from its own after
/// anybody used it.
#[derive(Clone, Copy)]
pub enum Mark {
    Ext4(::ext4::Rest),
    Fat(::fat::Rest),
    /// The CRC-32C of the header, which has a random number.
    Swap(u32),
    /// That of the first bytes of what a mapped disk or a loop disk is on.
    First(u32),
}

impl Mark {
    pub fn of(part: &DiskFilesystem) -> Self {
        match part.fat {
            None => Self::Ext4(::ext4::Rest {
                superblock: part.superblock,
                sequence: part.sequence,
            }),
            Some(_) => Self::Fat(::fat::Rest {
                boot: part.superblock,
                table: part.sequence,
            }),
        }
    }

    /// Fails, with the reason, unless `device` has what was left so with `len`
    /// bytes. It may have room for more.
    pub fn is_on(self, device: &Arc<BlockDevice>, len: u64) -> Result<(), String> {
        has_room(device, len)?;
        match self {
            Self::Ext4(rest) => ext4::resume::is_left_on(device, rest),
            Self::Fat(rest) => vfat::resume::is_left_on(device, rest),
            Self::Swap(header) => swap::is_left_on(device, header),
            Self::First(first) => lower::starts_with(device, len, first),
        }
    }
}

/// A filesystem of the last kernel, which stays mounted for as long as this is
/// there.
pub enum Resumed {
    Ext4(ext4::resume::Resumed),
    Fat(vfat::resume::Resumed),
}

impl Resumed {
    fn new(device: Arc<BlockDevice>, part: &DiskFilesystem) -> Result<Self, String> {
        match part.fat {
            None => ext4::resume::one(device, part).map(Self::Ext4),
            Some(_) => vfat::resume::one(device, part).map(Self::Fat),
        }
    }

    /// Another mount of it.
    pub fn mount(&self) -> Option<Arc<dyn FileSystem>> {
        match self {
            Self::Ext4(own) => own.mount(),
            Self::Fat(own) => own.mount(),
        }
    }

    /// The file with this number, whether or not it has a name.
    pub fn inode(&self, number: u64) -> Option<Arc<dyn Inode>> {
        match self {
            Self::Ext4(own) => own.inode(number),
            Self::Fat(own) => own.inode(number),
        }
    }
}

/// Goes on with all filesystems in `record`, of which each comes before those
/// that it is on, and returns them with their numbers. There is no way back:
/// if that fails, the machine stops with the reason, and its disks are at
/// rest.
pub fn all(record: &Record) -> Vec<(u32, Resumed)> {
    let free = mm::stats().free_bytes;
    let lower_first = record.disk_filesystems.iter().rev();
    let resumed = lower_first.map(|part| {
        let device = known::find(&part.disk.0, part.device);
        let resumed = device.and_then(|device| Resumed::new(device, part));
        let resumed = resumed.unwrap_or_else(|why| {
            let disk = name_of(&part.disk.0, part.partition);
            fail(format_args!("cannot go on with the files of {disk}: {why}"))
        });
        (part.number, resumed)
    });
    let resumed: Vec<_> = resumed.collect();
    record.lower_disks.iter().for_each(|disk| {
        wait_for(&disk.part, "what is made of");
    });
    let areas = record.swap_areas.iter();
    let of_areas = areas.filter_map(|area| area.disk.as_ref());
    of_areas.for_each(|part| wait_for(part, "the swap area on"));
    known::all_are_found();
    if !resumed.is_empty() {
        let took = free.saturating_sub(mm::stats().free_bytes);
        log!(
            Info,
            "Epitaph goes on with {} filesystems, in {} of {} KiB",
            resumed.len(),
            took / 1024,
            pages_to_mount(record) * PAGE_SIZE as u64 / 1024
        );
    }
    resumed
}

/// Waits for the disk of `part`, which has something on it. The machine stops if
/// it does not come, and says `what` before the name of the disk.
fn wait_for(part: &DiskPart, what: &str) {
    if let Err(why) = known::find(&part.name.0, part.device) {
        let disk = name_of(&part.name.0, part.partition);
        fail(format_args!("cannot go on with {what} {disk}: {why}"));
    }
}

/// The name of the partition with this number of `disk`, or of all of it for 0.
fn name_of(disk: &[u8], partition: u32) -> String {
    let disk = String::from_utf8_lossy(disk);
    match partition {
        0 => disk.into(),
        number => block::partition_name(&disk, number),
    }
}

/// Fails, with the reason, if `device` cannot be the disk of `part`, whatever is
/// on it.
pub(super) fn may_go_on(device: &BlockDevice, part: &DiskFilesystem) -> Result<(), String> {
    has_room(device, part.len)?;
    // `BLKROSET` does not stop a filesystem that is mounted.
    match device.takes_writes() || part.is_read_only {
        true => Ok(()),
        false => Err("the disk cannot be written".into()),
    }
}

fn has_room(device: &BlockDevice, len: u64) -> Result<(), String> {
    match device.bytes() {
        bytes if bytes < len => Err(format!("the disk has {bytes} bytes, not {len}")),
        _ => Ok(()),
    }
}
