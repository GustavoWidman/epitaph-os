//! Whether the disks that are made of files and of others have a table or a
//! file that the next kernel takes, and something below them.

use alloc::vec::Vec;

use super::{
    each, exists, find, list_of, mounts::check_place, overlay::data_at, rising, sort_by_key,
    Checked, NO_FILE,
};
use crate::{
    parts::{
        CryptKey, CryptOptions, CryptTarget, Faults, FlakeyTarget, FrameList, LoopDisk, LoopFile,
        LoopOn, LowerDisk, MappedDisk, MappedTable, MappedTarget, MemoryDisk, MemoryFrames,
        TargetKind, TargetPart, To,
    },
    section::Section,
    stack::{lower_first, MadeDisks, Step},
    Error, Record, Why, PAGE_SIZE,
};

const NO_DISK: &str = "no such disk";
/// The bytes of a sector.
const SECTOR: u64 = 512;
const PAGE_SECTORS: u64 = PAGE_SIZE as u64 / SECTOR;
/// The most sectors of a disk, whose bytes have to fit a file offset.
const MOST_SECTORS: u64 = i64::MAX as u64 / SECTOR;
/// The longest name and the longest UUID of a mapped disk.
const MOST_NAME: usize = 127;
const MOST_UUID: usize = 128;
/// The largest unit that is encrypted as one, and the largest block of a loop
/// disk.
const MOST_UNIT: u32 = 4096;
const MOST_BLOCK: u32 = 1 << 16;
/// `LO_FLAGS_*` for one that is read-only, that loses its file with the last
/// close, whose partitions are looked for, and that goes past the cache.
const LOOP_FLAGS: u32 = 1 | 4 | 8 | 16;
/// A disk has fewer partitions than this.
const PARTITIONS: u32 = 256;

pub fn check(record: &Record) -> Result<(), Error> {
    rising(&record.loop_disks, |disk| disk.device)?;
    rising(&record.mapped_disks, |disk| disk.device)?;
    rising(&record.lower_disks, |lower| lower.part.device)?;
    check_in_memory(record)?;
    let made = MadeDisks::of(record).map_err(|why| why.of(LoopDisk::NAME))?;
    if !made.are_apart() {
        return Err(Why::Value("a number that is two devices'").of(LoopDisk::NAME));
    }
    let is_sorted = |one: &MappedTarget, next: &MappedTarget| {
        (one.disk, one.is_next) <= (next.disk, next.is_next)
    };
    let is_made = |disk: &MemoryDisk| made.find(disk.device).is_some();
    if record.memory_disks.iter().any(is_made) {
        return Err(Why::Value("a number that is two devices'").of(MemoryDisk::NAME));
    }
    if !record.mapped_targets.is_sorted_by(is_sorted) {
        return Err(Why::Value("targets out of order").of(MappedTarget::NAME));
    }
    each(&record.lower_disks, |lower| {
        check_lower(record, lower, &made)
    })?;
    are_told_apart(&record.lower_disks).map_err(|why| why.of(LowerDisk::NAME))?;
    each(&record.mapped_disks, |disk| check_mapped(record, disk))?;
    each_once(&record.mapped_disks, |disk| &disk.name.0, "two of one name")?;
    each_once(&record.mapped_disks, |disk| &disk.uuid.0, "two of one UUID")?;
    let lengths = Lengths::of(record, made).map_err(|why| why.of(MappedTarget::NAME))?;
    each(&record.mapped_targets, |target| {
        let disks = &record.mapped_disks;
        exists(disks, |disk| disk.device, target.disk, NO_DISK)?;
        check_target(target, &lengths)
    })?;
    each(&record.loop_disks, |disk| {
        let on = disk.file.as_ref();
        on.map_or(Ok(()), |file| check_loop(disk, file, &lengths))
    })?;
    lower_first(record).map_err(|none| none.why.of("disks on each other"))?;
    Ok(())
}

/// The number of the filesystem that has the data of the open file `number`, and
/// that of their inode there. Those of a file of an overlay are in a layer.
pub fn inode_of_file(record: &Record, number: u32) -> Result<(u32, u64), &'static str> {
    let file = find(&record.files, |file| file.number, number).ok_or(NO_FILE)?;
    let To::Node(node) = &file.to else {
        return Err("on what is no file of a filesystem");
    };
    data_at(record, &node.place, node.is_from_below)
}

/// Whether the next kernel has the disk or partition `device` before any program
/// goes on.
pub fn has_disk(record: &Record, device: u64) -> bool {
    let has = |disk: &LoopDisk| {
        let partitions = disk.file.iter().flat_map(|file| &file.partitions);
        let mut partitions = partitions.map(|partition| partition.device);
        disk.device == device || partitions.any(|own| own == device)
    };
    (record.lower_disks.iter()).any(|lower| lower.part.device == device)
        || record.mapped_disks.iter().any(|disk| disk.device == device)
        || record.loop_disks.iter().any(has)
        || in_memory(record, device).is_some()
}

/// The disk in memory with the number `device`.
fn in_memory(record: &Record, device: u64) -> Option<&MemoryDisk> {
    find(&record.memory_disks, |disk| disk.device, device)
}

/// Whether the frames of disks in memory are in lists that those have.
fn check_in_memory(record: &Record) -> Result<(), Error> {
    rising(&record.memory_disks, |disk| disk.device)?;
    each(&record.memory_disks, |disk| match &disk.store {
        // It has no size.
        Some(store) if store.pages == 0 && disk.version() > 1 => match store.parts.is_empty() {
            true => Ok(()),
            false => Err("parts without a length"),
        },
        Some(store) if store.pages == 0 || store.pages > MOST_SECTORS / PAGE_SECTORS => {
            Err("no such length")
        }
        Some(store) if store.parts.is_empty() => Err("one without a part"),
        _ => Ok(()),
    })?;
    let frames = &record.memory_frames;
    if !frames.is_sorted_by_key(MemoryFrames::list_of) {
        return Err(Why::Value("lists out of order").of(MemoryFrames::NAME));
    }
    each(frames, |own| {
        let store = in_memory(record, own.disk).and_then(|disk| disk.store.as_ref());
        let parts = store.ok_or(NO_DISK)?.parts.len();
        if own.part as usize >= parts {
            return Err("no such part");
        }
        let uses = match own.list {
            FrameList::Objects(_) => 0,
            FrameList::Table | FrameList::Whole => own.frames.len(),
        };
        match own.uses.len() == uses {
            true => Ok(()),
            false => Err("not a use for each"),
        }
    })
}

/// The place among those on disks of the filesystem that the open file `number`
/// is in, or `None` if that is in memory.
pub(crate) fn filesystem_of_file(
    record: &Record,
    number: u32,
) -> Result<Option<usize>, &'static str> {
    let (filesystem, _) = inode_of_file(record, number)?;
    let on_disks = &record.disk_filesystems;
    if let Ok(at) = on_disks.binary_search_by_key(&filesystem, |at| at.number) {
        return Ok(Some(at));
    }
    match find(&record.memory_filesystems, |at| at.number, filesystem) {
        Some(_) => Ok(None),
        None => Err("on a file that is neither on a disk nor in memory"),
    }
}

fn check_lower(record: &Record, lower: &LowerDisk, made: &MadeDisks) -> Checked {
    let part = &lower.part;
    if made.find(part.device).is_some() || in_memory(record, part.device).is_some() {
        return Err("one that is made of others");
    }
    let is_whole = part.partition == 0;
    if is_whole != (part.device == part.disk) {
        return Err("a partition that is its disk");
    }
    match is_whole && part.is_protected {
        true => Err("a partition that is none"),
        false => Ok(()),
    }
}

/// Whether what each starts with tells it from all others, of which those are
/// taken for one another that have the same number on their disks.
fn are_told_apart(lowers: &[LowerDisk]) -> Result<(), Why> {
    let mut all = list_of(lowers.len())?;
    all.extend(
        lowers
            .iter()
            .map(|lower| (lower.part.partition, lower.first)),
    );
    sort_by_key(&mut all, |known| *known);
    match all.is_sorted_by(|one, next| one < next) {
        true => Ok(()),
        false => Err(Why::Value("two that start with the same")),
    }
}

fn check_mapped(record: &Record, disk: &MappedDisk) -> Checked {
    let is_name = |bytes: &[u8], most| bytes.len() <= most && !bytes.contains(&0);
    if disk.name.0.is_empty() || !is_name(&disk.name.0, MOST_NAME) {
        return Err("no such name");
    }
    if !is_name(&disk.uuid.0, MOST_UUID) {
        return Err("no such UUID");
    }
    if disk.sequence == 0 && (disk.table.is_some() || disk.next.is_some()) {
        return Err("a table on what is no device");
    }
    let targets = record.targets_of(disk.device);
    let own = targets.partition_point(|target| !target.is_next);
    let (own, next) = targets.split_at(own);
    check_table(&disk.table, own)?;
    check_table(&disk.next, next)?;
    let is_wiped = |target: &MappedTarget| matches!(&target.kind, TargetKind::Crypt(crypt) if matches!(crypt.key, CryptKey::Wiped(_)));
    // Only a disk that is suspended loses a key, and that of its own table.
    let in_use = if disk.is_suspended { next } else { targets };
    match in_use.iter().any(is_wiped) {
        true => Err("a table in use without its key"),
        false => Ok(()),
    }
}

/// Whether `targets` are those of `table`.
fn check_table(table: &Option<MappedTable>, targets: &[MappedTarget]) -> Checked {
    let count = table.as_ref().map_or(0, |table| table.targets as usize);
    if count != targets.len() || table.is_some() && count == 0 {
        return Err("a table without its targets");
    }
    let sectors = targets
        .iter()
        .try_fold(0u64, |all, target| all.checked_add(target.sectors));
    let is_full = |target: &MappedTarget| target.sectors != 0;
    match sectors.is_some_and(|all| all <= MOST_SECTORS) && targets.iter().all(is_full) {
        true => Ok(()),
        false => Err("a table of so many sectors"),
    }
}

/// Whether what `name` gives is one disk's, if it is not empty. There may be
/// very many.
fn each_once(
    disks: &[MappedDisk],
    name: impl Fn(&MappedDisk) -> &[u8],
    why: &'static str,
) -> Result<(), Error> {
    let names = disks.iter().map(name).filter(|name| !name.is_empty());
    let mut all = list_of(disks.len()).map_err(|why| why.of(MappedDisk::NAME))?;
    all.extend(names);
    sort_by_key(&mut all, |name| *name);
    match all.is_sorted_by(|one, next| one < next) {
        true => Ok(()),
        false => Err(Why::Value(why).of(MappedDisk::NAME)),
    }
}

/// How long the disks are that others may be on.
struct Lengths<'a> {
    record: &'a Record,
    made: MadeDisks,
    /// Of each mapped disk, in sectors. The next table counts from a resume on.
    mapped: Vec<u64>,
}

impl<'a> Lengths<'a> {
    fn of(record: &'a Record, made: MadeDisks) -> Result<Self, Why> {
        let mut mapped = list_of(record.mapped_disks.len())?;
        mapped.extend(record.mapped_disks.iter().map(|disk| {
            let targets = record.targets_of(disk.device).iter();
            let own = targets.take_while(|target| !target.is_next);
            own.fold(0u64, |all, target| all.saturating_add(target.sectors))
        }));
        Ok(Self {
            record,
            made,
            mapped,
        })
    }

    /// The sectors of the disk or partition `device`, which is there.
    fn sectors(&self, device: u64) -> Result<u64, &'static str> {
        Ok(match self.made.find(device) {
            Some(Step::Mapped(at)) => self.mapped[at],
            Some(Step::Loop(at)) => {
                let file = self.record.loop_disks[at].file.as_ref();
                file.map_or(0, |file| {
                    let mut partitions = file.partitions.iter();
                    let own = partitions.find(|partition| partition.device == device);
                    own.map_or(file.sectors, |partition| partition.sectors)
                })
            }
            Some(Step::Filesystem(_)) => 0,
            None => {
                if let Some(disk) = in_memory(self.record, device) {
                    let store = disk.store.as_ref();
                    return Ok(store.map_or(0, |store| store.pages * PAGE_SECTORS));
                }
                let lowers = &self.record.lower_disks;
                let lower = find(lowers, |lower| lower.part.device, device);
                lower.ok_or(NO_DISK)?.part.len / SECTOR
            }
        })
    }

    /// Whether `sectors` of them fit in what `part` is of.
    fn check(&self, part: &TargetPart, sectors: u64) -> Checked {
        let end = part.start.checked_add(sectors);
        let has = self.sectors(part.device)?;
        match end.is_some_and(|end| end <= has) {
            true => Ok(()),
            false => Err("sectors past the end of the disk below"),
        }
    }
}

fn check_target(target: &MappedTarget, lengths: &Lengths<'_>) -> Checked {
    if let Some(part) = target.kind.part() {
        lengths.check(part, target.sectors)?;
    }
    match &target.kind {
        TargetKind::Crypt(crypt) => check_crypt(crypt, target.sectors),
        TargetKind::Flakey(flakey) => check_flakey(flakey),
        TargetKind::Linear(_) | TargetKind::Zero | TargetKind::Error => Ok(()),
    }
}

fn check_crypt(crypt: &CryptTarget, sectors: u64) -> Checked {
    let len = match &crypt.key {
        CryptKey::Bytes(key) => key.0.len(),
        CryptKey::Ring(ring) if ring.kind.0.is_empty() || ring.name.0.is_empty() => {
            return Err("a key without a name");
        }
        CryptKey::Ring(ring) => ring.key.0.len(),
        CryptKey::Wiped(len) => *len as usize,
    };
    // Two of AES-128 or of AES-256.
    if !matches!(len, 32 | 64) {
        return Err("a key of no such length");
    }
    let unit = u64::from(crypt.unit) / SECTOR;
    if !is_block(crypt.unit, MOST_UNIT) || !sectors.is_multiple_of(unit) {
        return Err("no such unit");
    }
    let counts = crypt.options.contains(CryptOptions::COUNT_UNITS);
    match counts && !crypt.first.is_multiple_of(unit) {
        true => Err("a first number within a unit"),
        false => Ok(()),
    }
}

fn check_flakey(flakey: &FlakeyTarget) -> Checked {
    let both = Faults::WRITES_VANISH.with(Faults::WRITES_FAIL);
    if flakey.faults.contains(both) {
        return Err("writes that end in two ways");
    }
    match flakey.up.checked_add(flakey.down) {
        None | Some(0) => Err("no time at which it works or fails"),
        Some(_) => Ok(()),
    }
}

fn is_block(bytes: u32, most: u32) -> bool {
    bytes.is_power_of_two() && (SECTOR as u32..=most).contains(&bytes)
}

fn check_loop(disk: &LoopDisk, file: &LoopFile, lengths: &Lengths<'_>) -> Checked {
    if file.flags & !LOOP_FLAGS != 0 {
        return Err("no such flags");
    }
    if !is_block(file.block, MOST_BLOCK) {
        return Err("no such block");
    }
    let limit = i64::MAX as u64;
    if file.offset > limit || file.size_limit > limit || file.sectors > MOST_SECTORS {
        return Err("no such length");
    }
    if file.name.last() != Some(&0) {
        return Err("a name without an end");
    }
    let partitions = &file.partitions;
    let numbers = partitions.iter().map(|partition| partition.number);
    let is_number = |number: u32| (1..PARTITIONS).contains(&number);
    if !numbers.clone().is_sorted_by(|one, next| one < next) || !numbers.clone().all(is_number) {
        return Err("partitions out of order");
    }
    // The disk may have become shorter since.
    let fits = |start: u64, sectors: u64| {
        let end = start.checked_add(sectors);
        sectors != 0 && end.is_some_and(|end| end <= MOST_SECTORS)
    };
    if !partitions.iter().all(|own| fits(own.start, own.sectors)) {
        return Err("a partition past the end of all disks");
    }
    match &file.on {
        LoopOn::Device(on) if on.device == disk.device => Err("a disk on itself"),
        LoopOn::Device(on) => {
            lengths.sectors(on.device)?;
            check_place(lengths.record, &on.place).map(|_| ())
        }
        LoopOn::File(number) => filesystem_of_file(lengths.record, *number).map(|_| ()),
    }
}
