//! In which order the next kernel makes the disks that are made of others, and
//! goes on with the filesystems between them.
//!
//! A loop disk needs the filesystem that has its file, a mapped disk those that
//! its targets are on, and a filesystem its disk. The kernel that leaves asks
//! for the order as well, while its programs can still go on.

use alloc::vec::Vec;

pub use crate::check::inode_of_file;
use crate::{
    check::{filesystem_of_file, find, list_of},
    parts::LoopOn,
    sort_by_key, Record, Why,
};

/// The most loop disks and mapped ones on top of each other.
pub const MOST_ON_EACH_OTHER: u32 = 6;

/// What the next kernel makes or goes on with, by its place in the record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Step {
    Loop(usize),
    Mapped(usize),
    Filesystem(usize),
}

/// Why there is no order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoOrder {
    /// The device number of the disk that has no place in it, or of the one
    /// that the filesystem is on. 0 if it is none's fault.
    pub device: u64,
    pub why: Why,
}

impl From<Why> for NoOrder {
    fn from(why: Why) -> Self {
        Self { device: 0, why }
    }
}

/// The disks of a record that are made of others, by the device numbers that
/// lead to them.
pub struct MadeDisks(Vec<(u64, Step)>);

impl MadeDisks {
    /// Those of `record`, whose loop disks and mapped ones are in the order of
    /// their device numbers.
    pub fn of(record: &Record) -> Result<Self, Why> {
        let loops = (0..).zip(&record.loop_disks).flat_map(|(at, disk)| {
            let partitions = disk.file.iter().flat_map(|file| &file.partitions);
            let partitions = partitions.map(|partition| partition.device);
            let devices = partitions.chain([disk.device]);
            devices.map(move |device| (device, Step::Loop(at)))
        });
        let mapped = (0..).zip(&record.mapped_disks);
        let mapped = mapped.map(|(at, disk)| (disk.device, Step::Mapped(at)));
        let all = loops.chain(mapped);
        let mut devices = list_of(all.clone().count())?;
        devices.extend(all);
        sort_by_key(&mut devices, |(device, _)| *device);
        Ok(Self(devices))
    }

    /// The disk that `device` is, or is a partition of. `None` for one that
    /// a driver finds.
    pub fn find(&self, device: u64) -> Option<Step> {
        find(&self.0, |(number, _)| *number, device).map(|(_, disk)| *disk)
    }

    /// Whether each number is one device's.
    pub(crate) fn are_apart(&self) -> bool {
        self.0.is_sorted_by(|(one, _), (next, _)| one < next)
    }
}

/// The disks and the filesystems of `record`, each after all that it is on.
/// None is on itself, and there are at most [so many](MOST_ON_EACH_OTHER) disks
/// between one and the hardware. What the next kernel reads on the way is on no
/// disk that waits for a program to resume it.
pub fn lower_first(record: &Record) -> Result<Vec<Step>, NoOrder> {
    let made = MadeDisks::of(record)?;
    let loops = record.loop_disks.len();
    let mapped = record.mapped_disks.len();
    let count = loops + mapped + record.disk_filesystems.len();
    let mut placed = Placed {
        made,
        record,
        loops,
        mapped,
        below: list_of(count)?,
    };
    placed.below.resize(count, None);
    let mut order = list_of(count)?;
    // Those that lie on others come first in a record.
    let filesystems = (0..record.disk_filesystems.len()).rev();
    let steps = (0..loops).map(Step::Loop);
    let steps = steps.chain((0..mapped).map(Step::Mapped));
    let steps = steps.chain(filesystems.map(Step::Filesystem));
    // Each round has all that is one deeper, if not more.
    while order.len() < count {
        let before = order.len();
        for step in steps.clone() {
            if placed.has(step).is_none() {
                if let Some(below) = placed.with(step)? {
                    placed.enter(step, below);
                    order.push(step);
                }
            }
        }
        if order.len() == before {
            let left = steps.clone().find(|step| placed.has(*step).is_none());
            let left = left.ok_or(Why::Value("no order"))?;
            return Err(placed.wrong(left, "it is on itself, or on one that is"));
        }
    }
    let areas = record.swap_areas.iter();
    for on in areas.filter_map(|area| area.disk.as_ref()) {
        if placed.has_device(on.device).is_none_or(|below| below.waits) {
            return Err(NoOrder {
                device: on.device,
                why: Why::Value("a swap area on it, and it is suspended"),
            });
        }
    }
    Ok(order)
}

/// What is between a disk and the hardware, with the disk itself.
#[derive(Clone, Copy, Default)]
struct Below {
    /// How many disks that are made of others.
    disks: u32,
    /// Whether one of those is suspended.
    waits: bool,
}

/// What has its place in the order.
struct Placed<'a> {
    record: &'a Record,
    made: MadeDisks,
    loops: usize,
    mapped: usize,
    /// For each that has its place: loop disks, mapped ones, filesystems.
    below: Vec<Option<Below>>,
}

impl Placed<'_> {
    fn index(&self, step: Step) -> usize {
        match step {
            Step::Loop(at) => at,
            Step::Mapped(at) => self.loops + at,
            Step::Filesystem(at) => self.loops + self.mapped + at,
        }
    }

    fn has(&self, step: Step) -> Option<Below> {
        self.below[self.index(step)]
    }

    fn enter(&mut self, step: Step, below: Below) {
        let index = self.index(step);
        self.below[index] = Some(below);
    }

    /// [`Placed::has`] for the disk that `device` is of. One that a driver
    /// finds is there before all others.
    fn has_device(&self, device: u64) -> Option<Below> {
        match self.made.find(device) {
            Some(disk) => self.has(disk),
            None => Some(Below::default()),
        }
    }

    /// What is below `step` and itself, or `None` if something of that has no
    /// place yet.
    fn with(&self, step: Step) -> Result<Option<Below>, NoOrder> {
        let Some(mut below) = self.below(step)? else {
            return Ok(None);
        };
        match step {
            Step::Filesystem(_) if below.waits => {
                return Err(self.wrong(step, "a filesystem on it, and it is suspended"));
            }
            Step::Filesystem(_) => return Ok(Some(below)),
            Step::Mapped(at) => below.waits |= self.record.mapped_disks[at].is_suspended,
            Step::Loop(_) => {}
        }
        below.disks += 1;
        match below.disks > MOST_ON_EACH_OTHER {
            true => Err(self.wrong(step, "too many disks below it")),
            false => Ok(Some(below)),
        }
    }

    fn below(&self, step: Step) -> Result<Option<Below>, NoOrder> {
        let record = self.record;
        match step {
            Step::Filesystem(at) => Ok(self.has_device(record.disk_filesystems[at].device)),
            Step::Mapped(at) => {
                let targets = record.targets_of(record.mapped_disks[at].device);
                let mut parts = targets.iter().filter_map(|target| target.kind.part());
                Ok(parts.try_fold(Below::default(), |all, part| {
                    let below = self.has_device(part.device)?;
                    Some(Below {
                        disks: all.disks.max(below.disks),
                        waits: all.waits || below.waits,
                    })
                }))
            }
            Step::Loop(at) => {
                let file = record.loop_disks[at].file.as_ref();
                match file.map(|file| &file.on) {
                    None => Ok(Some(Below::default())),
                    Some(LoopOn::Device(on)) => Ok(self.has_device(on.device)),
                    Some(LoopOn::File(file)) => {
                        let on = filesystem_of_file(record, *file);
                        match on.map_err(|why| self.wrong(step, why))? {
                            Some(filesystem) => Ok(self.has(Step::Filesystem(filesystem))),
                            // It is in memory.
                            None => Ok(Some(Below::default())),
                        }
                    }
                }
            }
        }
    }

    fn wrong(&self, step: Step, why: &'static str) -> NoOrder {
        let record = self.record;
        let device = match step {
            Step::Loop(at) => record.loop_disks[at].device,
            Step::Mapped(at) => record.mapped_disks[at].device,
            Step::Filesystem(at) => record.disk_filesystems[at].device,
        };
        NoOrder {
            device,
            why: Why::Value(why),
        }
    }
}
