//! Going on with the filesystems that the last kernel left at rest, and with
//! the disks that programs made of others, before anything is mounted. A mount
//! of one of those disks, such as the root's, then finds it in use by that same
//! filesystem.
//!
//! Nothing is written: a disk stays at rest until the first change.

use alloc::{
    format,
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use core::mem::take;

use handover::{
    parts::{CairnVolume, DiskFilesystem, DiskInodes, DiskKind, DiskPart, LoopDisk, LoopOn},
    stack::{inode_of_file, lower_first, Step},
    Record,
};
use vfs::{FileSystem, Inode};

use super::{cairn, ext4, memory, vfat};
use crate::{
    block::{
        self, known,
        loop_device::record::{self as loops, FileOn},
        lower, mapper, stack, BlockDevice, BlockFile,
    },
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
    Cairn(::cairn::Rest),
    /// The CRC-32C of the header, which has a random number.
    Swap(u32),
    /// That of the first bytes of what a mapped disk or a loop disk is on.
    First(u32),
}

impl Mark {
    /// That of the filesystem `part` of a record with these `volumes`.
    pub fn of(part: &DiskFilesystem, volumes: &[CairnVolume]) -> Self {
        match part.kind(volumes) {
            DiskKind::Ext4 => Self::Ext4(::ext4::Rest {
                superblock: part.superblock,
                sequence: part.sequence,
            }),
            DiskKind::Fat(_) => Self::Fat(::fat::Rest {
                boot: part.superblock,
                table: part.sequence,
            }),
            DiskKind::Cairn(volume) => Self::Cairn(cairn::resume::rest_of(part, volume)),
        }
    }

    /// Fails, with the reason, unless `device` has what was left so with `len`
    /// bytes. It may have room for more.
    pub fn is_on(self, device: &Arc<BlockDevice>, len: u64) -> Result<(), String> {
        has_room(device, len)?;
        match self {
            Self::Ext4(rest) => ext4::resume::is_left_on(device, rest),
            Self::Fat(rest) => vfat::resume::is_left_on(device, rest),
            Self::Cairn(rest) => cairn::resume::is_left_on(device, rest),
            Self::Swap(header) => swap::is_left_on(device, header),
            Self::First(first) => {
                lower::is_left(lower::Start::ask(device.clone(), len).wait(), first)
            }
        }
    }
}

/// A filesystem of the last kernel, which stays mounted for as long as this is
/// there.
pub enum Resumed {
    Ext4(ext4::resume::Resumed),
    Fat(vfat::resume::Resumed),
    Cairn(cairn::resume::Resumed),
}

impl Resumed {
    /// `inodes` has those that the last kernel had in memory.
    fn new(
        device: Arc<BlockDevice>,
        part: &DiskFilesystem,
        volumes: &[CairnVolume],
        inodes: &Arc<Vec<DiskInodes>>,
    ) -> Result<Self, String> {
        match part.kind(volumes) {
            DiskKind::Ext4 => ext4::resume::one(device, part, inodes.clone()).map(Self::Ext4),
            DiskKind::Fat(_) => vfat::resume::one(device, part).map(Self::Fat),
            DiskKind::Cairn(volume) => cairn::resume::one(device, part, volume).map(Self::Cairn),
        }
    }

    /// Another mount of it.
    pub fn mount(&self) -> Option<Arc<dyn FileSystem>> {
        match self {
            Self::Ext4(own) => own.mount(),
            Self::Fat(own) => own.mount(),
            Self::Cairn(own) => own.mount(),
        }
    }

    /// Whether a file is found by its number at once, and not by a look at all
    /// directories.
    pub fn knows_numbers(&self) -> bool {
        !matches!(self, Self::Fat(_))
    }

    /// The file with this number, whether or not it has a name.
    pub fn inode(&self, number: u64) -> Option<Arc<dyn Inode>> {
        match self {
            Self::Ext4(own) => own.inode(number),
            Self::Fat(own) => own.inode(number),
            Self::Cairn(own) => own.inode(number),
        }
    }
}

/// What the last kernel had on disks, which goes on for as long as this is
/// there.
#[derive(Default)]
pub struct OnDisks {
    /// With their numbers.
    filesystems: Vec<(u32, Resumed)>,
    /// Each disk that is made of others is open, so that none goes with its
    /// last close before all that used it has it open again.
    made: Vec<BlockFile>,
}

impl OnDisks {
    /// The filesystem with this number in the record.
    pub fn with_number(&self, number: u32) -> Option<&Resumed> {
        let mut all = self.filesystems.iter();
        all.find(|(own, _)| *own == number).map(|(_, found)| found)
    }
}

/// The order in which [`all`] goes on with the disks and the filesystems of
/// `record`, while that has all files in memory.
pub fn order(record: &Record) -> Vec<Step> {
    lower_first(record).unwrap_or_else(|none| stop_at(record, none.device, &none.why.to_string()))
}

/// Goes on with all filesystems in `record` that are on disks, and with the
/// disks between them, in this `order`, and takes the inodes on those out of it.
/// Files that some of them are made of may be `in_memory`. There is no way back:
/// if that fails, the machine stops with the reason, and its disks are at rest.
pub fn all(record: &mut Record, order: Vec<Step>, in_memory: &memory::Arrived) -> OnDisks {
    let inodes = Arc::new(take(&mut record.disk_inodes));
    let record = &*record;
    let free = mm::stats().free_bytes;
    // A driver may take a while to find what the others are made of.
    record.lower_disks.iter().for_each(|disk| {
        wait_for(&disk.part, "what is made of");
    });
    let mut resumed = OnDisks::default();
    for step in order {
        match step {
            Step::Filesystem(at) => {
                let part = &record.disk_filesystems[at];
                let own = filesystem(part, &record.cairn_volumes, &inodes);
                resumed.filesystems.push((part.number, own));
            }
            Step::Mapped(at) => {
                let disk = &record.mapped_disks[at];
                let made = mapper::record::arrive(disk, record.targets_of(disk.device));
                let made = made.unwrap_or_else(|why| stop_at(record, disk.device, &why));
                resumed.made.extend(made);
            }
            Step::Loop(at) => {
                let disk = &record.loop_disks[at];
                let on = file_of(record, disk, &resumed, in_memory);
                let made = on.and_then(|on| loops::arrive(disk, on));
                let made = made.unwrap_or_else(|why| stop_at(record, disk.device, &why));
                resumed.made.extend(made);
            }
        }
    }
    let areas = record.swap_areas.iter();
    let of_areas = areas.filter_map(|area| area.disk.as_ref());
    of_areas.for_each(|part| wait_for(part, "the swap area on"));
    known::all_are_found();
    if !resumed.filesystems.is_empty() {
        let took = free.saturating_sub(mm::stats().free_bytes);
        log!(
            Info,
            "Epitaph goes on with {} filesystems, in {} of {} KiB",
            resumed.filesystems.len(),
            took / 1024,
            pages_to_mount(record) * PAGE_SIZE as u64 / 1024
        );
    }
    resumed
}

/// The file that `disk` is on, if it is on one.
fn file_of(
    record: &Record,
    disk: &LoopDisk,
    on_disks: &OnDisks,
    in_memory: &memory::Arrived,
) -> Result<Option<FileOn>, String> {
    let Some(LoopOn::File(file)) = disk.file.as_ref().map(|file| &file.on) else {
        return Ok(None);
    };
    let (number, inode) = inode_of_file(record, *file)?;
    let on_disk = || {
        let resumed = on_disks.with_number(number)?;
        Some(FileOn {
            inode: resumed.inode(inode)?,
            filesystem: resumed.mount()?,
        })
    };
    let of_memory = || {
        let arrived = in_memory.with_number(number)?;
        Some(FileOn {
            inode: arrived.inode(inode)?,
            filesystem: arrived.filesystem().clone(),
        })
    };
    let found = on_disk().or_else(of_memory);
    found.map(Some).ok_or_else(|| "its file is gone".into())
}

fn filesystem(
    part: &DiskFilesystem,
    volumes: &[CairnVolume],
    inodes: &Arc<Vec<DiskInodes>>,
) -> Resumed {
    let device = known::find(&part.disk.0, part.device);
    let resumed = device.and_then(|device| Resumed::new(device, part, volumes, inodes));
    resumed.unwrap_or_else(|why| {
        let disk = name_of(&part.disk.0, part.partition);
        fail(format_args!("cannot go on with the files of {disk}: {why}"))
    })
}

/// Stops the machine, as the disk `device` of `record` does not go on.
fn stop_at(record: &Record, device: u64, why: &str) -> ! {
    let disk = stack::name_in(record, device);
    fail(format_args!("cannot go on with the disk {disk}: {why}"))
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
