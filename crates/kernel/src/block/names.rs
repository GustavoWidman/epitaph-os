//! What disks and partitions are called, and their numbers. Of each kind the
//! lowest is given that nobody has. It is free again once nobody uses the
//! device any more, so a disk that is found again is what it was.

use alloc::{
    collections::BTreeSet,
    format,
    string::{String, ToString},
    vec::Vec,
};

use vfs::Dev;

use super::{Kind, EXTENDED_MAJOR, MINORS_PER_DISK, OPTICAL_MAJOR, SCSI_MAJORS, VIRTIO_MAJOR};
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

    /// `index` itself, if nobody has it.
    fn take_this(&'static self, index: u32) -> Option<Taken> {
        let is_free = self.0.lock().insert(index);
        is_free.then_some(Taken { ids: self, index })
    }
}

impl Drop for Taken {
    fn drop(&mut self) {
        self.ids.0.lock().remove(&self.index);
    }
}

static VIRTIO_DISKS: Ids = Ids::new();
static SCSI_DISKS: Ids = Ids::new();
static OPTICAL_DISKS: Ids = Ids::new();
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
pub(super) struct Numbers {
    /// Where a range of [`MINORS_PER_DISK`] minors starts, with the disk's. The
    /// other devices have an extended minor each.
    first: Option<Dev>,
    /// Some that are given already, by partition.
    kept: Vec<(u32, Number)>,
}

impl Numbers {
    /// Those of a disk that is numbered `disk` itself.
    pub(super) fn starting_at(disk: Dev) -> Self {
        let has_range = disk.major == VIRTIO_MAJOR || SCSI_MAJORS.contains(&disk.major);
        has_range.then_some(disk).into()
    }

    /// Gives partition `partition`, or the disk itself for 0, the number `dev`
    /// once it is there. `false` if it cannot have that.
    pub(super) fn keep(&mut self, partition: u32, dev: Dev) -> bool {
        if let Some(number) = self.in_range(partition) {
            return number == dev;
        }
        let minor = match dev.major {
            EXTENDED_MAJOR => EXTENDED_MINORS.take_this(dev.minor),
            _ => None,
        };
        let is_free = minor.is_some();
        if is_free {
            self.kept.push((partition, Number { dev, minor }));
        }
        is_free
    }

    fn in_range(&self, partition: u32) -> Option<Dev> {
        let first = self.first.filter(|_| partition < MINORS_PER_DISK)?;
        Some(Dev::new(first.major, first.minor + partition))
    }

    /// The number of partition `partition`, or of the disk itself for 0.
    pub(super) fn of(&mut self, partition: u32) -> Number {
        if let Some(number) = self.in_range(partition) {
            return number.into();
        }
        let mut kept = self.kept.iter();
        if let Some(at) = kept.position(|(number, _)| *number == partition) {
            return self.kept.swap_remove(at).1;
        }
        let minor = EXTENDED_MINORS.take();
        Number {
            dev: Dev::new(EXTENDED_MAJOR, minor.index),
            minor: Some(minor),
        }
    }
}

impl From<Option<Dev>> for Numbers {
    fn from(first: Option<Dev>) -> Self {
        Self {
            first,
            kept: Vec::new(),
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

impl Identity {
    /// That of the disk `name` with the number `dev`, for one that is not there
    /// yet. `None` if no disk has these two, or another one has.
    pub(super) fn known(name: &str, dev: Dev) -> Option<Self> {
        for family in [&VIRTIO, &SCSI, &OPTICAL] {
            let Some(index) = family.index_of(name) else {
                continue;
            };
            let mut identity = family.identity(family.ids.take_this(index)?);
            let has_it = identity.numbers.keep(0, dev);
            return has_it.then_some(identity);
        }
        let mut numbers = Numbers::from(None);
        let is_nvme = name.starts_with("nvme") && numbers.keep(0, dev);
        is_nvme.then(|| Self {
            name: name.into(),
            numbers,
            index: None,
        })
    }
}

/// Disks that are counted together.
struct Family {
    ids: &'static Ids,
    prefix: &'static str,
    /// What follows it in the name of the disk of an index.
    suffix: fn(u32) -> String,
    /// The first number of that disk, if it does not have extended ones.
    first: fn(u32) -> Option<Dev>,
}

static VIRTIO: Family = Family {
    ids: &VIRTIO_DISKS,
    prefix: "vd",
    suffix: letters,
    first: |index| Some(Dev::new(VIRTIO_MAJOR, index * MINORS_PER_DISK)),
};
static SCSI: Family = Family {
    ids: &SCSI_DISKS,
    prefix: "sd",
    suffix: letters,
    first: |index| {
        let major = SCSI_MAJORS.get(index as usize / 16)?;
        Some(Dev::new(*major, index % 16 * MINORS_PER_DISK))
    },
};
static OPTICAL: Family = Family {
    ids: &OPTICAL_DISKS,
    prefix: "sr",
    suffix: |index| index.to_string(),
    first: |index| Some(Dev::new(OPTICAL_MAJOR, index)),
};

impl Family {
    fn name(&self, index: u32) -> String {
        format!("{}{}", self.prefix, (self.suffix)(index))
    }

    fn index_of(&self, name: &str) -> Option<u32> {
        let suffix = name.strip_prefix(self.prefix)?;
        let index = match suffix.parse() {
            Ok(index) => index,
            Err(_) => index_of_letters(suffix)?,
        };
        (self.name(index) == name).then_some(index)
    }

    fn identity(&self, index: Taken) -> Identity {
        Identity {
            name: self.name(index.index),
            numbers: (self.first)(index.index).into(),
            index: Some(index),
        }
    }
}

impl Kind {
    /// `None` for one whose controller names it.
    fn family(self) -> Option<&'static Family> {
        match self {
            Kind::Virtio => Some(&VIRTIO),
            Kind::Optical => Some(&OPTICAL),
            Kind::Scsi => Some(&SCSI),
            Kind::Nvme { .. } => None,
        }
    }

    /// The name and the numbers of the next disk of this kind, as Linux
    /// gives them.
    pub(super) fn identity(self) -> Identity {
        match self {
            Kind::Nvme {
                controller,
                namespace,
            } => Identity {
                name: format!("nvme{controller}n{namespace}"),
                numbers: None.into(),
                index: None,
            },
            _ => {
                let family = self.family().expect("a disk that is counted");
                family.identity(family.ids.take())
            }
        }
    }
}

impl Kind {
    /// [`Kind::identity`] of a disk that has none of `names`, which others get
    /// or have, and adds its own. Those that are counted need no look at them.
    pub(super) fn identity_besides(mut self, names: &mut Vec<String>) -> Identity {
        loop {
            let identity = self.identity();
            match &mut self {
                Kind::Nvme { controller, .. } if names.contains(&identity.name) => {
                    *controller += 1;
                }
                _ => {
                    names.push(identity.name.clone());
                    return identity;
                }
            }
        }
    }
}

/// What disks of these `kinds` are called if no others are there and drivers
/// find them in this order.
pub(super) fn names_by_probing(kinds: impl Iterator<Item = Kind>) -> Vec<String> {
    let mut before: Vec<Kind> = Vec::new();
    let name = |kind: Kind| {
        let index = before.iter().filter(|other| **other == kind).count();
        before.push(kind);
        match kind {
            Kind::Nvme {
                controller,
                namespace,
            } => format!("nvme{controller}n{namespace}"),
            _ => kind
                .family()
                .expect("a disk that is counted")
                .name(index as u32),
        }
    };
    kinds.map(name).collect()
}

fn index_of_letters(name: &str) -> Option<u32> {
    let mut index = 0u32;
    for letter in name.bytes() {
        let digit = u32::from(letter.checked_sub(b'a').filter(|at| *at < 26)?) + 1;
        index = index.checked_mul(26)?.checked_add(digit)?;
    }
    index.checked_sub(1)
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
