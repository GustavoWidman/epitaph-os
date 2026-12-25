//! What disks and partitions are called, and their numbers. Of each kind the
//! lowest is given that nobody has. It is free again once nobody uses the
//! device any more, so a disk that is found again is what it was.

use alloc::{collections::BTreeSet, format, string::String};

use vfs::Dev;

use super::{Kind, EXTENDED_MAJOR, MINORS_PER_DISK, SCSI_MAJORS, VIRTIO_MAJOR};
use crate::sync::IrqSpinLock;

/// Numbers from 0 on, each for one at a time.
pub struct Ids(IrqSpinLock<BTreeSet<u32>>);

/// One of [`Ids`] while something has it.
pub struct Taken {
    ids: &'static Ids,
    index: u32,
}

impl Ids {
    pub const fn new() -> Self {
        Self(IrqSpinLock::new(BTreeSet::new()))
    }

    fn take(&'static self) -> Taken {
        let mut taken = self.0.lock();
        let mut in_turn = taken.iter().zip(0..);
        let gap = in_turn.find(|(&index, turn)| index != *turn);
        let index = gap.map_or(taken.len() as u32, |(_, turn)| turn);
        taken.insert(index);
        Taken { ids: self, index }
    }
}

impl Drop for Taken {
    fn drop(&mut self) {
        self.ids.0.lock().remove(&self.index);
    }
}

static VIRTIO_DISKS: Ids = Ids::new();
static SCSI_DISKS: Ids = Ids::new();
static OPTICAL: Ids = Ids::new();
static EXTENDED_MINORS: Ids = Ids::new();

/// The number of a device.
pub(crate) struct Number {
    pub(super) dev: Dev,
    pub(super) minor: Option<Taken>,
}

impl From<Dev> for Number {
    /// One that comes from the name of the device.
    fn from(dev: Dev) -> Self {
        Self { dev, minor: None }
    }
}

/// The numbers of a disk and its partitions.
pub(super) enum Numbers {
    /// A range of [`MINORS_PER_DISK`] minors that starts with the disk's.
    Range(Dev),
    /// An extended minor for each device.
    Extended,
}

impl Numbers {
    /// Those of a disk that is numbered `disk` itself.
    pub(super) fn starting_at(disk: Dev) -> Self {
        match disk.major {
            VIRTIO_MAJOR => Numbers::Range(disk),
            major if SCSI_MAJORS.contains(&major) => Numbers::Range(disk),
            _ => Numbers::Extended,
        }
    }

    /// The number of partition `partition`, or of the disk itself for 0.
    pub(super) fn of(&self, partition: u32) -> Number {
        match self {
            Numbers::Range(first) if partition < MINORS_PER_DISK => {
                Dev::new(first.major, first.minor + partition).into()
            }
            _ => {
                let minor = EXTENDED_MINORS.take();
                Number {
                    dev: Dev::new(EXTENDED_MAJOR, minor.index),
                    minor: Some(minor),
                }
            }
        }
    }
}

/// What a disk is called.
pub(super) struct Identity {
    pub(super) name: String,
    pub(super) numbers: Numbers,
    /// Its turn among the disks of its kind, if those are counted.
    pub(super) index: Option<Taken>,
}

impl Kind {
    /// The name and the numbers of the next disk of this kind, as Linux
    /// gives them.
    pub(super) fn identity(self) -> Identity {
        let ids = match self {
            Kind::Virtio => &VIRTIO_DISKS,
            Kind::Optical => &OPTICAL,
            Kind::Scsi => &SCSI_DISKS,
            Kind::Nvme {
                controller,
                namespace,
            } => {
                return Identity {
                    name: format!("nvme{controller}n{namespace}"),
                    numbers: Numbers::Extended,
                    index: None,
                }
            }
        };
        let index = ids.take();
        Identity {
            name: self.name_of(index.index),
            numbers: self.numbers_of(index.index),
            index: Some(index),
        }
    }

    fn name_of(self, index: u32) -> String {
        match self {
            Kind::Virtio => format!("vd{}", letters(index)),
            Kind::Scsi => format!("sd{}", letters(index)),
            Kind::Optical => format!("sr{index}"),
            Kind::Nvme { .. } => unreachable!("its controller names it"),
        }
    }

    fn numbers_of(self, index: u32) -> Numbers {
        let first = index % 16 * MINORS_PER_DISK;
        match self {
            Kind::Virtio => Numbers::Range(Dev::new(VIRTIO_MAJOR, index * MINORS_PER_DISK)),
            Kind::Optical => Numbers::Range(Dev::new(11, index)),
            Kind::Scsi => match SCSI_MAJORS.get(index as usize / 16) {
                Some(&major) => Numbers::Range(Dev::new(major, first)),
                None => Numbers::Extended,
            },
            Kind::Nvme { .. } => Numbers::Extended,
        }
    }
}

/// `a` to `z`, then `aa` and on: the name of the disk numbered `index`.
fn letters(mut index: u32) -> String {
    let mut name = String::new();
    loop {
        name.insert(0, char::from(b'a' + (index % 26) as u8));
        if index < 26 {
            return name;
        }
        index = index / 26 - 1;
    }
}
