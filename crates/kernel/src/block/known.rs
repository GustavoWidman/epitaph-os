//! The disks that the last kernel had filesystems on. Programs know each by a
//! name and by numbers, which it gets again, wherever it is found: by what is
//! on it, and not by where it is.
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

use handover::parts::{DiskFilesystem, DiskSettings};
use vfs::Dev;

use super::{
    device, devices, introduce,
    names::{names_by_probing, Identity},
    partition::{self, Extent},
    settings, whole_disk, whole_of, Backend, BlockDevice, Disk, Kind,
};
use crate::{device::Device, fail, fs::resume::Mark, sched::WaitQueue, sync::Mutex, time};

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
    filesystems: Vec<Left>,
    /// The name of a disk that it might have been, and why that is another.
    not: Option<(String, String)>,
}

/// A filesystem that was left on a disk.
struct Left {
    /// 0 for the whole disk.
    partition: u32,
    len: u64,
    mark: Mark,
}

impl KnownDisk {
    /// The disks of `filesystems`, whose names and numbers nobody else gets
    /// from here on.
    pub(crate) fn all_of(filesystems: &[DiskFilesystem]) -> Result<Vec<Self>, String> {
        let mut disks: Vec<Self> = Vec::new();
        for filesystem in filesystems {
            let name = String::from_utf8_lossy(&filesystem.disk.0);
            let known = disks.iter().position(|disk| disk.name() == name);
            let at = match known {
                Some(at) => at,
                None => {
                    let dev = Dev::decode(filesystem.disk_device);
                    let identity = Identity::known(&name, dev);
                    let identity = identity.ok_or_else(|| {
                        format!(
                            "no disk is {name} with the number {}:{}",
                            dev.major, dev.minor
                        )
                    })?;
                    disks.push(Self {
                        named: Named {
                            is_protected: filesystem.is_disk_protected,
                            ..identity.into()
                        },
                        filesystems: Vec::new(),
                        not: None,
                    });
                    disks.len() - 1
                }
            };
            disks[at].add(filesystem)?;
        }
        Ok(disks)
    }

    fn add(&mut self, filesystem: &DiskFilesystem) -> Result<(), String> {
        let partition = filesystem.partition;
        if partition != 0 {
            let dev = Dev::decode(filesystem.device);
            let numbers = &mut self.named.identity.numbers;
            if !numbers.keep(partition, dev) {
                let name = partition::name_of(self.name(), partition);
                return Err(format!("{name} cannot be {}:{}", dev.major, dev.minor));
            }
            if filesystem.is_protected {
                self.named.protected_partitions.push(partition);
            }
        }
        self.filesystems.push(Left {
            partition,
            len: filesystem.len,
            mark: Mark::of(filesystem),
        });
        Ok(())
    }

    pub(crate) fn name(&self) -> &str {
        &self.named.identity.name
    }
}

/// A disk without a name, to look at what is on it.
pub(crate) struct Candidate {
    whole: Arc<BlockDevice>,
    table: Vec<Extent>,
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
            name,
        })
    }

    /// Fails, with the reason, unless all that was left on `known` is here.
    fn is(&self, known: &KnownDisk) -> Result<(), String> {
        known.filesystems.iter().try_for_each(|left| {
            let device = match left.partition {
                0 => self.whole.clone(),
                number => {
                    let mut extents = self.table.iter();
                    let extent = extents.find(|extent| extent.entry.number == number);
                    let extent = extent.ok_or_else(|| format!("it has no partition {number}"))?;
                    partition::unnamed(&self.whole, extent)
                }
            };
            left.mark.is_on(&device, left.len)
        })
    }
}

/// Takes the disks out of `known` that are among `candidates`, and returns for
/// each of those which one it is. Of several with the same on them it is the
/// one that has the name anyway.
pub(crate) fn recognize(
    known: &mut Vec<KnownDisk>,
    candidates: &[Option<Candidate>],
) -> Result<Vec<Option<KnownDisk>>, String> {
    let mut given: Vec<Option<KnownDisk>> = candidates.iter().map(|_| None).collect();
    let mut left = Vec::new();
    for mut disk in mem::take(known) {
        let named = |candidate: &Option<Candidate>| {
            candidate
                .as_ref()
                .is_some_and(|candidate| candidate.name == disk.name())
        };
        let at = candidates.iter().position(named);
        match at.and_then(|at| Some((at, candidates[at].as_ref()?.is(&disk)))) {
            Some((at, Ok(()))) => given[at] = Some(disk),
            Some((_, Err(why))) => {
                disk.not = Some((disk.name().into(), why));
                left.push(disk);
            }
            None => left.push(disk),
        }
    }
    for disk in left {
        let is_it = |(at, candidate): &(usize, &Option<Candidate>)| {
            let is = |candidate: &Candidate| candidate.is(&disk).is_ok();
            given[*at].is_none() && candidate.as_ref().is_some_and(is)
        };
        let same: Vec<usize> = candidates
            .iter()
            .enumerate()
            .filter(is_it)
            .map(|(at, _)| at)
            .collect();
        match same[..] {
            [] => known.push(disk),
            [at] => given[at] = Some(disk),
            _ => {
                let count = same.len();
                return Err(format!("{count} disks have what was on {}", disk.name()));
            }
        }
    }
    Ok(given)
}

/// Waits for the disks of `filesystems`, which the last kernel left. Called
/// before the drivers look for any.
#[cfg(not(feature = "ktest"))]
pub(crate) fn expect(filesystems: &[DiskFilesystem]) -> Result<(), String> {
    let disks = KnownDisk::all_of(filesystems)?;
    if !disks.is_empty() {
        *KNOWN.lock() = Some(Known {
            disks,
            held_back: Vec::new(),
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
    if let Some(candidate) = Candidate::new(&found.disk, String::new()) {
        let is_it = |disk: &KnownDisk| candidate.is(disk).is_ok();
        if let Some(at) = waiting.disks.iter().position(is_it) {
            return Some((found, waiting.disks.remove(at).named));
        }
        let identity = kind.identity();
        for disk in &mut waiting.disks {
            let why = candidate.is(disk).err();
            disk.not = why.map(|why| (identity.name.clone(), why));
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
        let candidates: Vec<_> = candidates
            .map(|(found, name)| Candidate::new(&found.disk, name))
            .collect();
        let given = recognize(&mut waiting.disks, &candidates);
        let given = given.unwrap_or_else(|why| {
            fail(format_args!("cannot go on with the files: {why}"));
        });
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

/// The disk or partition of `filesystem`, which is waited for.
pub(crate) fn find(filesystem: &DiskFilesystem) -> Result<Arc<BlockDevice>, String> {
    let dev = Dev::decode(filesystem.device);
    let deadline = Some(time::now() + PATIENCE);
    let found = FOUND.wait_until_deadline(deadline, || device(dev));
    found.ok_or_else(|| {
        let known = KNOWN.lock();
        let mut disks = known.iter().flat_map(|known| &known.disks);
        let missing = disks.find(|disk| disk.name().as_bytes() == filesystem.disk.0);
        match missing.and_then(|disk| disk.not.as_ref()) {
            Some((name, why)) => format!("no disk has them, and on {name} {why}"),
            None => "no disk has them".into(),
        }
    })
}

/// Lets go of what is only there to find disks. All that have filesystems are
/// found.
pub(crate) fn all_are_found() {
    *KNOWN.lock() = None;
    settings::tell_of_missing();
}

/// Fails, with the reason, if another kernel would not find `device` where it
/// is on its disk, with `len` bytes at least: programs may have written another
/// table while it was in use.
pub(crate) fn is_in_table(device: &BlockDevice, len: u64) -> Result<(), String> {
    let Some(partition) = &device.partition else {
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
/// device for that of `device`, which has `len` bytes and a filesystem
/// at rest that is known by `mark`. It
/// finds two with the same on them, and has only the names that it gives them.
/// `asks` is called with the name of each disk before that is read.
pub(crate) fn is_unmistakable(
    device: &BlockDevice,
    len: u64,
    mark: Mark,
    asks: impl Fn(&str),
) -> Result<(), String> {
    let number = |device: &BlockDevice| device.partition.as_ref().map(|at| at.number);
    let mut others = devices();
    others.retain(|other| {
        !Arc::ptr_eq(&other.disk, &device.disk)
            && matches!(other.disk.driver, Backend::Hardware(_))
            && number(other) == number(device)
    });
    let is_twin = |other: &&Arc<BlockDevice>| {
        asks(&other.name);
        mark.is_on(other, len).is_ok()
    };
    match others.iter().find(is_twin) {
        Some(twin) if !gets_its_name_again(&device.disk) => {
            Err(format!("{} has the same on it", twin.name))
        }
        _ => Ok(()),
    }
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
