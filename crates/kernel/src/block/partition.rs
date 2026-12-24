//! The partitions of a disk: those its GPT or DOS table names, and those a
//! program adds and removes.

use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::{
    fmt::Write,
    sync::atomic::{AtomicBool, Ordering},
};

use abi::Errno;
use vfs::{Dev, WriteErrors};

use super::{
    file,
    names::{Number, Numbers},
    publish, withdraw, BlockDevice, Cache, PAGE_SECTORS, SECTOR_SIZE,
};
use crate::{
    device::{self, What},
    kprintln, log,
};

/// What a program does with a partition through `BLKPG`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Edit {
    Add,
    Remove,
    Resize,
}

/// What the disk says of a partition besides where it is.
#[derive(Clone)]
pub struct Partition {
    pub number: u32,
    pub label: String,
    /// GPT GUID or the disk signature and partition number of a DOS disk.
    pub uuid: String,
}

/// A filesystem UUID in the order its bytes appear on disk.
pub fn uuid(bytes: [u8; 16]) -> String {
    let mut text = String::with_capacity(36);
    for (at, byte) in bytes.iter().enumerate() {
        if matches!(at, 4 | 6 | 8 | 10) {
            text.push('-');
        }
        let _ = write!(text, "{byte:02x}");
    }
    text
}

impl Partition {
    pub(crate) fn dos_uuid(signature: u32, number: u32) -> String {
        if signature == 0 {
            return String::new();
        }
        format!("{signature:08x}-{number:02x}")
    }

    /// A GPT entry has its first three fields low byte first.
    pub(crate) fn gpt_uuid(mut guid: [u8; 16]) -> String {
        guid[..4].reverse();
        guid[4..6].reverse();
        guid[6..8].reverse();
        uuid(guid)
    }
}

impl BlockDevice {
    /// Changes a single partition, as parted and growpart do beside the table.
    /// One in use can only be resized, and goes on where it starts. A disk of
    /// the device mapper has none: a program makes one of those for each of its
    /// partitions. A disk in memory has none either.
    pub(super) fn edit_partition(
        &self,
        part: &abi::BlkpgPartition,
        edit: Edit,
    ) -> Result<(), Errno> {
        const MAX_PARTITIONS: i32 = 256;
        if !self.is_whole() || part.pno <= 0 {
            return Err(Errno::EINVAL);
        }
        let users = self.disk.users.lock();
        let entries = device::all();
        let number = part.pno as u32;
        let mut parent = None;
        let mut target = None;
        let mut overlap = false;
        let start = part.start as u64;
        let len = part.length as u64;
        if edit != Edit::Remove
            && (number >= MAX_PARTITIONS as u32
                || part.start < 0
                || part.length <= 0
                || part.start.checked_add(part.length).is_none()
                || start + len > self.bytes()
                || !(start | len).is_multiple_of(u64::from(self.disk.logical()))
                || self.disk.has_no_partitions())
        {
            return Err(Errno::EINVAL);
        }
        for entry in entries.iter() {
            let What::Block(child) = &entry.what else {
                continue;
            };
            if !Arc::ptr_eq(&self.disk, &child.disk) {
                continue;
            }
            let Some(extent) = &child.partition else {
                parent = Some(entry);
                continue;
            };
            if extent.number == number {
                target = Some((entry, child));
                continue;
            }
            let at = child.start * SECTOR_SIZE;
            // Who removes one need not say where it is.
            overlap |= edit != Edit::Remove && start < at + child.bytes() && at < start + len;
        }
        match (edit, target) {
            (Edit::Add, None) if !overlap => {
                let entry = Partition {
                    number,
                    uuid: String::new(),
                    label: String::new(),
                };
                let extent = Extent {
                    entry,
                    start: start / SECTOR_SIZE,
                    sectors: len / SECTOR_SIZE,
                };
                let child = partition(self, &mut Numbers::starting_at(self.dev), extent);
                publish(Some(parent.ok_or(Errno::ENXIO)?), child);
            }
            (Edit::Add, _) => return Err(Errno::EBUSY),
            (_, None) => return Err(Errno::ENXIO),
            (Edit::Remove, Some((entry, child))) => {
                if users.partitions.contains_key(&child.dev) {
                    return Err(Errno::EBUSY);
                }
                withdraw(entry);
            }
            (Edit::Resize, Some((_, child))) => {
                if start != child.start * SECTOR_SIZE {
                    return Err(Errno::EINVAL);
                }
                if overlap {
                    return Err(Errno::EBUSY);
                }
                child.resize(len / SECTOR_SIZE);
            }
        }
        Ok(())
    }

    /// Gives a partition a length of `sectors`.
    fn resize(&self, sectors: u64) {
        let old = self.sectors.swap(sectors, Ordering::AcqRel);
        // The page at the old end has zeros for what lies behind it.
        let changed = old.min(sectors) / PAGE_SECTORS..old.max(sectors).div_ceil(PAGE_SECTORS);
        self.cache.forget(changed);
    }

    /// Drops the partition devices and reads the table from disk again.
    /// An open partition keeps its number and extent until its last close.
    /// `EINVAL` for a disk that has none.
    pub(super) fn rescan(&self, users: &file::Users) -> Result<(), Errno> {
        if !self.is_whole() || self.disk.has_no_partitions() {
            return Err(Errno::EINVAL);
        }
        if !users.partitions.is_empty() {
            return Err(Errno::EBUSY);
        }
        let entries = device::all();
        let on = entries
            .iter()
            .find(
                |entry| matches!(&entry.what, What::Block(block) if core::ptr::eq(self, &**block)),
            )
            .ok_or(Errno::ENODEV)?
            .clone();
        for entry in entries.iter() {
            if entry
                .parent
                .as_ref()
                .is_some_and(|parent| Arc::ptr_eq(parent, &on))
            {
                withdraw(entry);
            }
        }
        // They give their numbers back.
        drop(entries);
        self.cache.drop_unused();
        let mut numbers = Numbers::starting_at(self.dev);
        if self.bytes() != 0 {
            for partition in partitions(self, &mut numbers) {
                publish(Some(&on), partition);
            }
        }
        Ok(())
    }
}

/// The name of partition `number` of the disk `disk`, which a `p` sets off
/// from a name that ends in a digit.
pub(crate) fn name_of(disk: &str, number: u32) -> String {
    match disk.ends_with(|last: char| last.is_ascii_digit()) {
        true => format!("{disk}p{number}"),
        false => format!("{disk}{number}"),
    }
}

/// A partition as a table has it, in sectors.
#[derive(Clone)]
pub(super) struct Extent {
    pub(super) entry: Partition,
    pub(super) start: u64,
    pub(super) sectors: u64,
}

impl Extent {
    /// One of `count` logical blocks of the disk `whole` from `first` on.
    fn new(whole: &BlockDevice, entry: Partition, first: u64, count: u64) -> Self {
        let per_sector = u64::from(whole.disk.logical()) / SECTOR_SIZE;
        Self {
            entry,
            start: first * per_sector,
            sectors: count * per_sector,
        }
    }

    pub(super) fn bytes(&self) -> u64 {
        self.sectors * SECTOR_SIZE
    }
}

/// The partition in `extent` of the disk `whole`, which gets one of its
/// `numbers`.
pub(super) fn partition(
    whole: &BlockDevice,
    numbers: &mut Numbers,
    extent: Extent,
) -> Arc<BlockDevice> {
    let name = name_of(&whole.name, extent.entry.number);
    let (start, sectors) = (extent.start, extent.sectors);
    kprintln!("Epitaph partition {name} start={start} sectors={sectors}");
    let number = numbers.of(extent.entry.number);
    device_of(whole, extent, name, number)
}

/// The partition for a look at what is on it. Nobody finds it.
pub(super) fn unnamed(whole: &BlockDevice, extent: &Extent) -> Arc<BlockDevice> {
    device_of(whole, extent.clone(), String::new(), Dev::default().into())
}

fn device_of(
    whole: &BlockDevice,
    extent: Extent,
    name: String,
    number: Number,
) -> Arc<BlockDevice> {
    let Extent {
        entry,
        start,
        sectors,
    } = extent;
    let Number { dev, minor } = number;
    Arc::new(BlockDevice {
        disk: whole.disk.clone(),
        name,
        dev,
        minor,
        start,
        sectors: sectors.into(),
        partition: Some(entry),
        removed: AtomicBool::new(false),
        swap: AtomicBool::new(false),
        protection: whole.protection.of_partition(),
        cache: Cache::new(),
        lost: WriteErrors::default(),
        stats: Some(Default::default()),
    })
}

/// The four primary entries of a DOS partition table. A protective MBR
/// alone does not make a damaged GPT into a disk with one partition.
fn primary(whole: &BlockDevice, sectors: u64) -> Vec<Extent> {
    const SIGNATURE: usize = 440;
    const TABLE: usize = 446;
    const ENTRY: usize = 16;
    const END: usize = 510;
    const GPT: u8 = 0xee;
    let mut boot = [0; SECTOR_SIZE as usize];
    if whole.bytes() < SECTOR_SIZE
        || whole.cache.read(whole, 0, &mut boot).is_err()
        || boot[END..] != [0x55, 0xaa]
    {
        return Vec::new();
    }
    let entries = boot[TABLE..END].as_chunks::<ENTRY>().0.iter();
    if entries
        .clone()
        .any(|entry| !matches!(entry[0], 0 | 0x80) || entry[4] == GPT)
    {
        return Vec::new();
    }
    let word = |bytes: &[u8]| {
        u32::from_le_bytes(bytes.try_into().expect("four bytes in a partition entry"))
    };
    let signature = word(&boot[SIGNATURE..SIGNATURE + 4]);
    entries
        .enumerate()
        .filter_map(|(index, entry)| {
            let first = u64::from(word(&entry[8..12]));
            let count = u64::from(word(&entry[12..16]));
            if entry[4] == 0 || count == 0 || first + count > sectors {
                return None;
            }
            let number = index as u32 + 1;
            let uuid = Partition::dos_uuid(signature, number);
            let entry = Partition {
                number,
                uuid,
                label: String::new(),
            };
            Some(Extent::new(whole, entry, first, count))
        })
        .collect()
}

/// The partitions of `whole`, numbered as Linux numbers them.
pub(super) fn partitions(whole: &BlockDevice, numbers: &mut Numbers) -> Vec<Arc<BlockDevice>> {
    let table = table(whole).into_iter();
    table
        .map(|extent| partition(whole, numbers, extent))
        .collect()
}

/// The partitions in the table on `whole`.
pub(super) fn table(whole: &BlockDevice) -> Vec<Extent> {
    let sector_size = whole.disk.logical() as usize;
    let per_sector = sector_size as u64 / SECTOR_SIZE;
    let sectors = whole.sectors() / per_sector;
    let table = gpt::read_partitions(sector_size, sectors, |lba, buf: &mut [u8]| {
        whole.cache.read(whole, lba * sector_size as u64, buf)
    });
    match table {
        Ok(Some(found)) => found
            .into_iter()
            .map(|part| {
                let sectors = part.sectors();
                let entry = Partition {
                    number: part.number,
                    label: char::decode_utf16(part.name)
                        .map(|char| char.unwrap_or(char::REPLACEMENT_CHARACTER))
                        .collect(),
                    uuid: Partition::gpt_uuid(part.unique_guid),
                };
                Extent::new(whole, entry, part.first_lba, sectors)
            })
            .collect(),
        Ok(None) => primary(whole, sectors),
        Err(err) => {
            log!(
                Warning,
                "Epitaph disk {} has an unreadable GPT: {err:?}",
                whole.name
            );
            Vec::new()
        }
    }
}
