//! Whether whoever makes the user namespaces of a record in their order finds
//! the one around each, and can translate each id in both directions.

use alloc::vec::Vec;

use super::{each, find, list_of, rising, Checked};
use crate::{
    parts::{Extent, Kind, Namespace, UserNamespace, View, DEEPEST, INITIAL, MOST_EXTENTS},
    section::Section,
    sort_by_key, Error, Record, Why,
};

const CLONE_NEWTIME: u64 = 0x80;
const CLONE_NEWNS: u64 = 0x2_0000;
const CLONE_NEWCGROUP: u64 = 0x200_0000;
const CLONE_NEWUTS: u64 = 0x400_0000;
const CLONE_NEWIPC: u64 = 0x800_0000;
const CLONE_NEWUSER: u64 = 0x1000_0000;
const CLONE_NEWPID: u64 = 0x2000_0000;
const CLONE_NEWNET: u64 = 0x4000_0000;

pub fn check(record: &Record) -> Result<(), Error> {
    rising(&record.user_namespaces, |own| own.number)?;
    each(&record.user_namespaces, |own| check_one(record, own))?;
    rising(&record.namespaces, |own| own.number)?;
    each(&record.namespaces, |own| {
        exists(record, own.owner)?;
        is_given(record, own.inode)
    })?;
    rising(&record.views, |own| own.number)?;
    each(&record.views, |own| check_view(record, own))?;
    check_once(record).map_err(|why| why.of(Namespace::NAME))
}

/// Whether no two namespaces have one inode.
fn check_once(record: &Record) -> Result<(), Why> {
    let users = record.user_namespaces.iter().map(|own| own.inode);
    let others = record.namespaces.iter().map(|own| own.inode);
    let mut inodes = list_of(record.user_namespaces.len() + record.namespaces.len())?;
    inodes.extend(users.chain(others));
    sort_by_key(&mut inodes, |inode| *inode);
    match inodes.is_sorted_by(|one, next| one < next) {
        true => Ok(()),
        false => Err(Why::Value("an inode that is there twice")),
    }
}

/// What a namespace is one of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Of {
    Users,
    Names,
    Mounts,
    /// Of these the next kernel has only its own.
    Others(u64),
}

impl Of {
    /// The `CLONE_NEW*` that asks for one.
    pub fn flag(self) -> u64 {
        match self {
            Of::Users => CLONE_NEWUSER,
            Of::Names => CLONE_NEWUTS,
            Of::Mounts => CLONE_NEWNS,
            Of::Others(flag) => flag,
        }
    }
}

/// The inodes of those that every machine starts with.
const FIRST: [(u64, Of); 8] = [
    (0xefff_fff8, Of::Mounts),
    (0xefff_fff9, Of::Others(CLONE_NEWNET)),
    (0xefff_fffa, Of::Others(CLONE_NEWTIME)),
    (0xefff_fffb, Of::Others(CLONE_NEWCGROUP)),
    (0xefff_fffc, Of::Others(CLONE_NEWPID)),
    (0xefff_fffd, Of::Users),
    (0xefff_fffe, Of::Names),
    (0xefff_ffff, Of::Others(CLONE_NEWIPC)),
];

/// The inode of the one of this `kind` that `number` stands for.
pub fn inode_of(record: &Record, kind: u64, number: u32) -> Option<u64> {
    if number == INITIAL {
        let mut first = FIRST.iter();
        return first.find_map(|(inode, of)| (of.flag() == kind).then_some(*inode));
    }
    match kind {
        CLONE_NEWUSER => get(record, number).map(|own| own.inode),
        _ => find(&record.namespaces, |own| own.number, number).map(|own| own.inode),
    }
}

/// The namespaces of a record by their inodes, which rise.
pub struct ByInode(Vec<(u64, Of, u32)>);

impl ByInode {
    /// The kind and the number of the one with this `inode`.
    pub fn get(&self, inode: u64) -> Option<(Of, u32)> {
        let at = self.0.binary_search_by_key(&inode, |(own, _, _)| *own);
        let (_, kind, number) = self.0[at.ok()?];
        Some((kind, number))
    }
}

pub fn by_inode(record: &Record) -> Result<ByInode, Why> {
    let count = FIRST.len() + record.user_namespaces.len() + record.namespaces.len();
    let mut all = list_of(count)?;
    all.extend(FIRST.map(|(inode, of)| (inode, of, INITIAL)));
    let users = record.user_namespaces.iter();
    all.extend(users.map(|own| (own.inode, Of::Users, own.number)));
    all.extend(record.namespaces.iter().map(|own| {
        let of = match own.kind {
            Kind::Names(_) => Of::Names,
            Kind::Mounts => Of::Mounts,
        };
        (own.inode, of, own.number)
    }));
    sort_by_key(&mut all, |(inode, _, _)| *inode);
    Ok(ByInode(all))
}

/// Whether the machine has given a namespace this `inode`.
fn is_given(record: &Record, inode: u64) -> Checked {
    match inode < record.machine.next_namespace {
        true => Ok(()),
        false => Err("an inode that is yet to come"),
    }
}

fn check_view(record: &Record, own: &View) -> Checked {
    is_there(record, CLONE_NEWUTS, own.names)?;
    is_there(record, CLONE_NEWNS, own.mounts)
}

/// Whether `number` stands for a namespace of the kind that this `CLONE_NEW*`
/// asks for.
pub fn is_there(record: &Record, kind: u64, number: u32) -> Checked {
    match kind {
        CLONE_NEWUSER => exists(record, number),
        CLONE_NEWUTS => is_of_kind(record, number, |own| matches!(own, Kind::Names(_))),
        CLONE_NEWNS => is_of_kind(record, number, |own| *own == Kind::Mounts),
        CLONE_NEWCGROUP | CLONE_NEWIPC | CLONE_NEWNET | CLONE_NEWPID | CLONE_NEWTIME => {
            is_of_kind(record, number, |_| false)
        }
        _ => Err("no such kind of namespaces"),
    }
}

/// Whether `number` stands for a namespace of the right kind.
pub fn is_of_kind(record: &Record, number: u32, is_right: impl Fn(&Kind) -> bool) -> Checked {
    let own = find(&record.namespaces, |at| at.number, number);
    match number == INITIAL || own.is_some_and(|own| is_right(&own.kind)) {
        true => Ok(()),
        false => Err("no such namespace"),
    }
}

/// Whether `number` stands for one.
pub fn exists(record: &Record, number: u32) -> Checked {
    match number == INITIAL || get(record, number).is_some() {
        true => Ok(()),
        false => Err("no such user namespace"),
    }
}

/// Whether `number` stands for one that has users and groups.
pub fn with_maps(record: &Record, number: u32) -> Checked {
    let own = get(record, number).ok_or("no such user namespace")?;
    match own.users.is_some() && own.groups.is_some() {
        true => Ok(()),
        false => Err("a user namespace without users or groups"),
    }
}

fn get(record: &Record, number: u32) -> Option<&UserNamespace> {
    find(&record.user_namespaces, |own| own.number, number)
}

fn check_one(record: &Record, own: &UserNamespace) -> Checked {
    is_given(record, own.inode)?;
    if own.parent >= own.number {
        return Err("one before its parent");
    }
    exists(record, own.parent)?;
    let mut around = own;
    let mut depth = 1;
    while let Some(parent) = get(record, around.parent) {
        around = parent;
        depth += 1;
        // Each number is lower than the last, so there is an end.
        if depth > DEEPEST {
            return Err("one that is too deep");
        }
    }
    own.users.iter().try_for_each(|map| check_map(map))?;
    own.groups.iter().try_for_each(|map| check_map(map))
}

fn check_map(map: &[Extent]) -> Checked {
    if !(1..=MOST_EXTENTS).contains(&map.len()) {
        return Err("no such number of extents");
    }
    for (at, extent) in map.iter().enumerate() {
        // The highest number is nobody's id.
        let fits = |first: u32| first.checked_add(extent.count).is_some();
        if extent.count == 0 || !fits(extent.inside) || !fits(extent.outside) {
            return Err("ids that there are not");
        }
        if map[..at].iter().any(|other| overlap(extent, other)) {
            return Err("an id that is mapped twice");
        }
    }
    Ok(())
}

/// Whether two extents, whose ends are ids, share one on either side.
fn overlap(one: &Extent, other: &Extent) -> bool {
    let meet = |a: u32, b: u32| a < b + other.count && b < a + one.count;
    meet(one.inside, other.inside) || meet(one.outside, other.outside)
}
