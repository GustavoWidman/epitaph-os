//! The disks that the last kernel had filesystems or swap areas on, or made
//! other disks of. Programs know each by a name and by numbers, which it gets
//! again, wherever it is found: by what is on it, and not by where it is.
//!
//! No disk ever gets another name. While drivers look for disks, those they
//! find are held back, and get their names once all are known. One that comes
//! later is looked at when it comes.

use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::{
    mem,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use abi::Errno;
use handover::parts::{CairnVolume, DiskFilesystem, DiskPart, DiskSettings, LowerDisk, SwapArea};
use vfs::Dev;

use super::{
    devices, introduce, loop_device,
    lower::{self, Start},
    mapper,
    names::{names_by_probing, Identity},
    partition::{self, Extent},
    settings, whole_disk, whole_of, zram, Backend, BlockDevice, Disk, Kind,
};
use crate::{
    device::Device, fail, fs::resume::Mark, kexec::memory::bytes_of, sched::WaitQueue, sync::Mutex,
    time,
};

/// How long a disk may take to show up, such as one on USB.
const PATIENCE: Duration = Duration::from_secs(10);

static KNOWN: Mutex<Option<Known>> = Mutex::new(None);
/// Another disk is there.
static FOUND: WaitQueue = WaitQueue::new();
/// The drivers look for the disks that are there from the start.
static IS_PROBING: AtomicBool = AtomicBool::new(true);

#[derive(Default)]
struct Known {
    /// Those that nobody has found.
    disks: Vec<KnownDisk>,
    /// Those that are found and that nothing but their first bytes tells from
    /// others.
    given: Vec<Given>,
    /// What drivers found, in that order.
    held_back: Vec<Found>,
}

/// A disk that a driver found.
pub(super) struct Found {
    pub(super) on: Arc<Device>,
    pub(super) kind: Kind,
    pub(super) disk: Disk,
    pub(super) is_probed: bool,
}

impl Known {
    /// Notes that `disk` is found.
    fn note(&mut self, disk: &KnownDisk) {
        if disk.may_have_copies() {
            self.given.push(Given {
                name: disk.name().into(),
                left: disk.left.clone(),
            });
        }
    }
}

/// A disk of the last kernel that is found, for a look at those that come later.
struct Given {
    name: String,
    left: Vec<Left>,
}

/// What a disk is called, and what `BLKROSET` made read-only.
pub(crate) struct Named {
    pub(super) identity: Identity,
    pub(super) is_protected: bool,
    pub(super) protected_partitions: Vec<u32>,
}

impl Named {
    /// What `BLKROSET` made read-only before the last kernel ended is so again,
    /// also where nobody had mounted anything.
    pub(super) fn protect(&mut self, left: &DiskSettings) {
        self.is_protected |= left.is_protected;
        self.protected_partitions
            .extend_from_slice(&left.protected_partitions);
    }

    #[cfg(feature = "ktest")]
    pub(crate) fn name(&self) -> &str {
        &self.identity.name
    }
}

impl From<Identity> for Named {
    fn from(identity: Identity) -> Self {
        Self {
            identity,
            is_protected: false,
            protected_partitions: Vec::new(),
        }
    }
}

/// A disk that the last kernel had.
pub(crate) struct KnownDisk {
    named: Named,
    left: Vec<Left>,
    /// The names of the disks that it might have been, and why each is another.
    not: Vec<(String, String)>,
}

/// A filesystem, a swap area or a part of another disk that was left on a disk.
#[derive(Clone)]
struct Left {
    /// 0 for the whole disk.
    partition: u32,
    len: u64,
    mark: Mark,
}

/// The same with what the last kernel said of the disk, as in
/// [`DiskFilesystem`].
struct Recorded<'a> {
    name: &'a [u8],
    disk: u64,
    is_disk_protected: bool,
    device: u64,
    is_protected: bool,
    left: Left,
}

impl<'a> Recorded<'a> {
    fn filesystem(part: &'a DiskFilesystem, volumes: &[CairnVolume]) -> Self {
        Self {
            name: &part.disk.0,
            disk: part.disk_device,
            is_disk_protected: part.is_disk_protected,
            device: part.device,
            is_protected: part.is_protected,
            left: Left {
                partition: part.partition,
                len: part.len,
                mark: Mark::of(part, volumes),
            },
        }
    }

    /// `None` for one that is a file.
    fn area(part: &'a SwapArea) -> Option<Self> {
        let on = part.disk.as_ref()?;
        Some(Self::with(on, Mark::Swap(part.header)))
    }

    fn lower(disk: &'a LowerDisk) -> Self {
        Self::with(&disk.part, Mark::First(disk.first))
    }

    fn with(on: &'a DiskPart, mark: Mark) -> Self {
        // Without `..`, as whoever adds a field has to see to it here.
        let DiskPart {
            name,
            disk,
            is_disk_protected,
            partition,
            device,
            is_protected,
            len,
        } = on;
        Self {
            name: &name.0,
            disk: *disk,
            is_disk_protected: *is_disk_protected,
            device: *device,
            is_protected: *is_protected,
            left: Left {
                partition: *partition,
                len: *len,
                mark,
            },
        }
    }

    /// Whether a driver finds it. The kernel makes the others by their numbers.
    fn is_found(&self) -> bool {
        let major = Dev::decode(self.disk).major;
        ![loop_device::MAJOR, mapper::MAJOR, zram::MAJOR].contains(&major)
    }
}

impl KnownDisk {
    /// The disks of `filesystems`, of which some are `volumes` of Cairn, of
    /// `areas` and those `below` others, whose names and numbers nobody else
    /// gets from here on. Those that are made of others are none of them.
    pub(crate) fn all_of(
        filesystems: &[DiskFilesystem],
        volumes: &[CairnVolume],
        areas: &[SwapArea],
        below: &[LowerDisk],
    ) -> Result<Vec<Self>, String> {
        let mut disks: Vec<Self> = Vec::new();
        let filesystems = filesystems.iter();
        let filesystems = filesystems.map(|part| Recorded::filesystem(part, volumes));
        let areas = areas.iter().filter_map(Recorded::area);
        let all = filesystems.chain(areas);
        let all = all.chain(below.iter().map(Recorded::lower));
        for part in all.filter(Recorded::is_found) {
            let name = String::from_utf8_lossy(part.name);
            let known = disks.iter().position(|disk| disk.name() == name);
            let at = match known {
                Some(at) => at,
                None => {
                    let dev = Dev::decode(part.disk);
                    let identity = Identity::known(&name, dev);
                    let identity = identity.ok_or_else(|| {
                        format!(
                            "no disk is {name} with the number {}:{}",
                            dev.major, dev.minor
                        )
                    })?;
                    disks.push(Self {
                        named: Named {
                            is_protected: part.is_disk_protected,
                            ..identity.into()
                        },
                        left: Vec::new(),
                        not: Vec::new(),
                    });
                    disks.len() - 1
                }
            };
            disks[at].add(part)?;
        }
        Ok(disks)
    }

    fn add(&mut self, part: Recorded<'_>) -> Result<(), String> {
        let partition = part.left.partition;
        if partition != 0 {
            let dev = Dev::decode(part.device);
            let numbers = &mut self.named.identity.numbers;
            if !numbers.keep(partition, dev) {
                let name = partition::name_of(self.name(), partition);
                return Err(format!("{name} cannot be {}:{}", dev.major, dev.minor));
            }
            if part.is_protected {
                self.named.protected_partitions.push(partition);
            }
        }
        self.left.push(part.left);
        Ok(())
    }

    pub(crate) fn name(&self) -> &str {
        &self.named.identity.name
    }

    /// Whether it is known by its first bytes. Whoever copies a disk copies
    /// those, and nobody writes them anew when the disk is used, so the name of
    /// one says nothing.
    fn may_have_copies(&self) -> bool {
        let mut left = self.left.iter();
        left.any(|left| matches!(left.mark, Mark::First(_)))
    }

    /// Notes that the disk called `name` is another one, and why.
    fn is_not(&mut self, name: &str, why: String) {
        self.not.push((name.into(), why));
    }

    /// Which disks are not it, for a message.
    pub(crate) fn others(&self) -> String {
        let mut text = String::new();
        for (name, why) in &self.not {
            text += if text.is_empty() { ": on " } else { ", on " };
            text += name;
            text += " ";
            text += why;
        }
        text
    }
}

/// A disk without a name, to look at what is on it.
pub(crate) struct Candidate {
    whole: Arc<BlockDevice>,
    table: Vec<Extent>,
    /// What it and its partitions start with, as far as that was read, and the
    /// CRC-32C of each.
    starts: Vec<(Start, Result<u32, Errno>)>,
    /// What it is called if it is none that the last kernel had.
    name: String,
}

impl Candidate {
    pub(crate) fn new(disk: &Disk, name: String) -> Option<Self> {
        let Backend::Hardware(driver) = &disk.driver else {
            return None;
        };
        let disk = Disk {
            name: name.clone(),
            driver: Backend::Hardware(driver.clone()),
            stats: Default::default(),
            index: None,
            origin: None,
            users: Default::default(),
            ahead: Default::default(),
            wwid: None,
            ..*disk
        };
        let whole = whole_disk(disk, Dev::default());
        Some(Self {
            table: partition::table(&whole),
            whole,
            starts: Vec::new(),
            name,
        })
    }

    /// Reads what each of the `candidates` starts with where some of what is
    /// `left` is known by that. All disks are at it at the same time.
    fn read_starts<'a>(
        candidates: &mut [Option<Self>],
        left: impl Iterator<Item = &'a Left> + Clone,
    ) {
        let asked = candidates.iter().flatten().map(|candidate| {
            let mut asked: Vec<Start> = Vec::new();
            for left in left.clone() {
                let device = candidate.device(left.partition);
                let device = device.ok().filter(|device| device.bytes() >= left.len);
                let (Mark::First(_), Some(device)) = (left.mark, device) else {
                    continue;
                };
                if !asked.iter().any(|start| start.is_of(&device, left.len)) {
                    asked.push(Start::ask(device, left.len));
                }
            }
            asked
        });
        let asked: Vec<_> = asked.collect();
        for (candidate, asked) in candidates.iter_mut().flatten().zip(asked) {
            let read = |mut start: Start| {
                let first = start.wait();
                (start, first)
            };
            candidate.starts = asked.into_iter().map(read).collect();
        }
    }

    /// The whole disk, which is number 0, or one of its partitions.
    fn device(&self, partition: u32) -> Result<Arc<BlockDevice>, String> {
        if partition == 0 {
            return Ok(self.whole.clone());
        }
        let mut extents = self.table.iter();
        let extent = extents.find(|extent| extent.entry.number == partition);
        let extent = extent.ok_or_else(|| format!("it has no partition {partition}"))?;
        Ok(partition::unnamed(&self.whole, extent))
    }

    /// Fails, with the reason, unless all that is `left` of a disk is here.
    fn has(&self, left: &[Left]) -> Result<(), String> {
        left.iter().try_for_each(|left| {
            let device = self.device(left.partition)?;
            let mut starts = self.starts.iter();
            let start = starts.find(|(start, _)| start.is_of(&device, left.len));
            match (left.mark, start) {
                (Mark::First(first), Some((_, found))) if device.bytes() >= left.len => {
                    lower::is_left(*found, first)
                }
                (mark, _) => mark.is_on(&device, left.len),
            }
        })
    }
}

/// Takes the disks out of `known` that are among `candidates`, and returns for
/// each of those which one it is. Of several with the same on them it is the
/// one that has the name anyway, unless that says nothing.
pub(crate) fn recognize(
    known: &mut Vec<KnownDisk>,
    candidates: &mut [Option<Candidate>],
) -> Result<Vec<Option<KnownDisk>>, String> {
    Candidate::read_starts(candidates, known.iter().flat_map(|disk| &disk.left));
    let mut given: Vec<Option<KnownDisk>> = candidates.iter().map(|_| None).collect();
    let mut left = Vec::new();
    for disk in mem::take(known) {
        let named = |candidate: &Option<Candidate>| {
            candidate
                .as_ref()
                .is_some_and(|candidate| candidate.name == disk.name())
        };
        let at = candidates.iter().position(named);
        let at = at.filter(|_| !disk.may_have_copies());
        let has_all = |at: &usize| {
            let candidate = candidates[*at].as_ref();
            candidate.is_some_and(|candidate| candidate.has(&disk.left).is_ok())
        };
        match at.filter(has_all) {
            Some(at) => given[at] = Some(disk),
            None => left.push(disk),
        }
    }
    for mut disk in left {
        let mut same = Vec::new();
        for (at, candidate) in candidates.iter().enumerate() {
            let Some(candidate) = candidate else {
                continue;
            };
            if given[at].is_some() && !disk.may_have_copies() {
                continue;
            }
            match candidate.has(&disk.left) {
                Ok(()) => same.push(at),
                Err(why) => disk.is_not(&candidate.name, why),
            }
        }
        match same[..] {
            [] => known.push(disk),
            [at] if given[at].is_none() => given[at] = Some(disk),
            _ => {
                let names = same.iter().filter_map(|&at| candidates[at].as_ref());
                let names: Vec<&str> = names.map(|disk| &disk.name[..]).collect();
                return Err(cannot_tell(disk.name(), &names));
            }
        }
    }
    Ok(given)
}

/// Why nobody can say which of the disks called `names` was `known`.
fn cannot_tell(known: &str, names: &[&str]) -> String {
    let (count, names) = (names.len(), names.join(", "));
    format!("{count} disks have what was on {known}: {names}")
}

/// Waits for the disks of `record`, which the last kernel left. Called before
/// the drivers look for any.
#[cfg(not(feature = "ktest"))]
pub(crate) fn expect(record: &handover::Record) -> Result<(), String> {
    let disks = KnownDisk::all_of(
        &record.disk_filesystems,
        &record.cairn_volumes,
        &record.swap_areas,
        &record.lower_disks,
    )?;
    if !disks.is_empty() {
        *KNOWN.lock() = Some(Known {
            disks,
            ..Known::default()
        });
    }
    Ok(())
}

/// What the disk that a driver found is called, or `None` if it gets its name
/// later.
pub(super) fn name(on: &Arc<Device>, kind: Kind, disk: Disk) -> Option<(Found, Named)> {
    let found = Found {
        on: on.clone(),
        kind,
        disk,
        is_probed: IS_PROBING.load(Ordering::Acquire),
    };
    let mut known = KNOWN.lock();
    let Some(waiting) = known.as_mut() else {
        return Some((found, kind.identity().into()));
    };
    if found.is_probed {
        waiting.held_back.push(found);
        return None;
    }
    let mut candidate = [Candidate::new(&found.disk, String::new())];
    let given = waiting.given.iter().flat_map(|given| &given.left);
    let left = waiting.disks.iter().flat_map(|disk| &disk.left);
    Candidate::read_starts(&mut candidate, given.chain(left));
    if let [Some(candidate)] = candidate {
        let is_there = |given: &&Given| candidate.has(&given.left).is_ok();
        if let Some(Given { name, .. }) = waiting.given.iter().find(is_there) {
            let why = cannot_tell(name, &[name, "one that came later"]);
            fail(format_args!("cannot go on with the disks: {why}"));
        }
        let is_it = |disk: &KnownDisk| candidate.has(&disk.left).is_ok();
        if let Some(at) = waiting.disks.iter().position(is_it) {
            let disk = waiting.disks.remove(at);
            waiting.note(&disk);
            return Some((found, disk.named));
        }
        let identity = kind.identity();
        for disk in &mut waiting.disks {
            if let Err(why) = candidate.has(&disk.left) {
                disk.is_not(&identity.name, why);
            }
        }
        return Some((found, identity.into()));
    }
    Some((found, kind.identity().into()))
}

/// Gives the disks that the drivers found their names, now that all are known
/// that were there from the start.
pub(crate) fn name_all() {
    IS_PROBING.store(false, Ordering::Release);
    let named = {
        let mut known = KNOWN.lock();
        let Some(waiting) = known.as_mut() else {
            return;
        };
        let held_back = mem::take(&mut waiting.held_back);
        let names = names_by_probing(held_back.iter().map(|found| found.kind));
        let candidates = held_back.iter().zip(names);
        let mut candidates: Vec<_> = candidates
            .map(|(found, name)| Candidate::new(&found.disk, name))
            .collect();
        let given = recognize(&mut waiting.disks, &mut candidates);
        let given = given.unwrap_or_else(|why| {
            fail(format_args!("cannot go on with the files: {why}"));
        });
        given.iter().flatten().for_each(|disk| waiting.note(disk));
        let kinds: Vec<Kind> = held_back.iter().map(|found| found.kind).collect();
        let named = name_each(&kinds, given, &waiting.disks);
        held_back.into_iter().zip(named).collect::<Vec<_>>()
    };
    for (found, named) in named {
        introduce(found, named);
    }
}

/// What disks of these `kinds` are called, of which some are `given` as those
/// that the last kernel had. Its others are `missing`, and keep their names.
pub(crate) fn name_each(
    kinds: &[Kind],
    given: Vec<Option<KnownDisk>>,
    missing: &[KnownDisk],
) -> Vec<Named> {
    let known = given.iter().flatten().chain(missing);
    let mut names: Vec<String> = known.map(|disk| disk.name().into()).collect();
    let named = kinds.iter().zip(given).map(|(kind, known)| {
        let other = || kind.identity_besides(&mut names).into();
        known.map_or_else(other, |it| it.named)
    });
    named.collect()
}

/// Another disk has its name.
pub(super) fn arrived() {
    FOUND.wake_all();
}

/// The disk or partition with the number `device`, on the disk called `name`,
/// which is waited for.
pub(crate) fn find(name: &[u8], device: u64) -> Result<Arc<BlockDevice>, String> {
    let dev = Dev::decode(device);
    let deadline = Some(time::now() + PATIENCE);
    let found = FOUND.wait_until_deadline(deadline, || super::device(dev));
    found.ok_or_else(|| {
        let known = KNOWN.lock();
        let mut disks = known.iter().flat_map(|known| &known.disks);
        let missing = disks.find(|disk| disk.name().as_bytes() == name);
        let others = missing.map(KnownDisk::others).unwrap_or_default();
        format!("no disk is it{others}")
    })
}

/// Lets go of what is only there to find disks. All that the last kernel left
/// something on are found.
pub(crate) fn all_are_found() {
    *KNOWN.lock() = None;
    settings::tell_of_missing();
}

/// Fails, with the reason, if another kernel would not find `device` where it
/// is on its disk, with `len` bytes at least: programs may have written another
/// table while it was in use. Nobody looks for a partition of a loop disk in a
/// table, as the record has where it is.
pub(crate) fn is_in_table(device: &BlockDevice, len: u64) -> Result<(), String> {
    let partition = device.partition.as_ref();
    let Some(partition) = partition.filter(|_| device.hardware().is_some()) else {
        return Ok(());
    };
    let number = partition.number;
    let whole = whole_of(device).ok_or("its disk is gone")?;
    whole.cache.drop_unused();
    let table = partition::table(&whole);
    let extent = table.iter().find(|extent| extent.entry.number == number);
    let extent = extent
        .ok_or_else(|| format!("the table on the disk has no partition {number} any more"))?;
    if extent.start != device.start {
        let (start, before) = (extent.start, device.start);
        return Err(format!(
            "the table on the disk has partition {number} at sector {start}, not {before}"
        ));
    }
    match extent.bytes() < len {
        true => {
            let bytes = extent.bytes();
            Err(format!(
                "the table on the disk gives partition {number} {bytes} bytes, not {len}"
            ))
        }
        false => Ok(()),
    }
}

/// Fails, with the reason, if another kernel could take the disk of another
/// device for that of `device`, which has `len` bytes and something at rest
/// that is known by `mark`. It finds two with the same on them, and has only
/// the names that it gives them. `asks` is called with the name of each disk
/// before that is read. A disk that is made of others has its number, which no
/// other one gets.
pub(crate) fn is_unmistakable(
    device: &BlockDevice,
    len: u64,
    mark: Mark,
    asks: impl Fn(&str),
) -> Result<(), String> {
    if device.hardware().is_none() {
        return Ok(());
    }
    let is_twin = |other: &&Arc<BlockDevice>| {
        is_beside(device, other) && {
            asks(&other.name);
            mark.is_on(other, len).is_ok()
        }
    };
    match devices().iter().find(is_twin) {
        Some(twin) if !gets_its_name_again(&device.disk) => {
            Err(format!("{} has the same on it", twin.name))
        }
        _ => Ok(()),
    }
}

/// Whether drivers found `other`, and it is what `device` is of another disk: the
/// same partition, or all of it.
pub(super) fn is_beside(device: &BlockDevice, other: &BlockDevice) -> bool {
    let number = |device: &BlockDevice| device.partition.as_ref().map(|at| at.number);
    !Arc::ptr_eq(&other.disk, &device.disk)
        && other.hardware().is_some()
        && number(other) == number(device)
}

/// What a record says of `device`.
pub(crate) fn recorded(device: &BlockDevice) -> Result<DiskPart, Errno> {
    let partition = device.partition.as_ref().map_or(0, |at| at.number);
    let whole = whole_of(device).ok_or(Errno::ENXIO)?;
    Ok(DiskPart {
        name: bytes_of(device.disk.name.as_bytes())?,
        disk: whole.dev.encode(),
        is_disk_protected: whole.is_protected(),
        partition,
        device: device.dev.encode(),
        is_protected: partition != 0 && device.is_protected(),
        len: device.bytes(),
    })
}

/// Whether the drivers of another kernel would lead to the name of `disk`.
fn gets_its_name_again(disk: &Arc<Disk>) -> bool {
    let mut probed: Vec<(Arc<Disk>, Kind)> = devices()
        .into_iter()
        .filter(|device| device.partition.is_none())
        .filter_map(|device| {
            let origin = device.disk.origin.as_ref()?;
            let kind = origin.kind;
            origin.is_probed.then(|| (device.disk.clone(), kind))
        })
        .collect();
    probed.sort_unstable_by_key(|(disk, _)| disk.sequence);
    let names = names_by_probing(probed.iter().map(|(_, kind)| *kind));
    let mut all = probed.iter().zip(names);
    all.any(|((other, _), name)| Arc::ptr_eq(other, disk) && name == disk.name)
}
