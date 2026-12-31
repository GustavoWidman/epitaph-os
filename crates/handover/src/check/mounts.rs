//! Whether mounts make a tree, and what they show is there.

use alloc::vec::Vec;
use core::iter;

use super::{
    each, find,
    fuse::is_fuse,
    groups, list_of,
    namespaces::{self, ByInode, Of},
    nfs::is_nfs,
    overlay::is_overlay,
    rising, Checked,
};
use crate::{
    order::sort_by_key,
    parts::{
        Group, KernelFilesystem, Kind, Made, Mount, MountedFilesystem, NamedFile, NamespaceFile,
        NextNumbers, Place, Shows, To, TreeHolder, VariableFile, CONTROL_GROUPS, DEVICES, INITIAL,
        NAMESPACES, NFS_CONTROL, PIPES, PROCESSES, VARIABLES,
    },
    section::Section,
    Error, Record, Why,
};

/// All `MNT_*` of a mount that `statfs` shows.
const FLAGS: u32 = 0x3c0f;
/// What the kernel makes itself is one of these.
const CHARACTER: u32 = 0o2;
const DIRECTORY: u32 = 0o4;
const REGULAR: u32 = 0o10;
const LINK: u32 = 0o12;
/// Whoever has a tree of mounts can only name what is in it.
const O_PATH: u32 = 0o1000_0000;
const NO_FILESYSTEM: &str = "no such filesystem";
const NO_FILE: &str = "no such file";

pub fn check(record: &Record) -> Result<(), Error> {
    rising(&record.kernel_filesystems, |at| at.number)?;
    each(&record.kernel_filesystems, |at| {
        match is_disk_or_memory(record, at.number) {
            true => Err("the number of another filesystem"),
            false => check_shown(record, at),
        }
    })?;
    each(&record.variable_files, |file| check_variable(record, file))?;
    let rise = |one: &VariableFile, next: &VariableFile| {
        (one.filesystem, &one.name.0) < (next.filesystem, &next.name.0)
    };
    if !record.variable_files.is_sorted_by(rise) {
        return Err(Why::Value("files out of order").of(VariableFile::NAME));
    }
    rising(&record.mounted_filesystems, |at| at.number)?;
    each(&record.mounted_filesystems, |at| {
        let is_made = find(&record.kernel_filesystems, |own| own.number, at.filesystem);
        let has = is_made.is_some() || is_disk_or_memory(record, at.filesystem);
        has.then_some(()).ok_or(NO_FILESYSTEM)?;
        namespaces::exists(record, at.owner)
    })?;
    rising(&record.named_files, |file| file.number)?;
    let all = namespaces::by_inode(record).map_err(|why| why.of(NamedFile::NAME))?;
    each(&record.named_files, |file| check_file(record, file, &all))?;
    check_apart(record)?;
    rising(&record.mounts, |mount| mount.number)?;
    each(&record.mounts, |mount| check_mount(record, mount))?;
    check_once(record)?;
    check_trees(record).map_err(|why| why.of(Mount::NAME))?;
    each(&record.mounts, |mount| keeps_newer(record, mount, &all))?;
    each(record.next_numbers.as_slice(), |next| {
        check_next(record, next)
    })
}

fn check_shown(record: &Record, at: &KernelFilesystem) -> Checked {
    match at.shows {
        Shows::All => Ok(()),
        Shows::Processes(number) if at.kind.0 == PROCESSES && number != INITIAL => {
            let is_right = |own: &Kind| matches!(own, Kind::Numbers(_));
            namespaces::is_of_kind(record, number, is_right)
        }
        Shows::Interfaces(number)
            if matches!(&at.kind.0[..], DEVICES | NFS_CONTROL) && number != INITIAL =>
        {
            namespaces::is_of_kind(record, number, |own| *own == Kind::Net)
        }
        Shows::Groups(group) if at.kind.0 == CONTROL_GROUPS && group != Group::ROOT => {
            groups::is_there(record, group)
        }
        _ => Err("one that shows what others of its kind do not"),
    }
}

fn check_variable(record: &Record, file: &VariableFile) -> Checked {
    let at = find(&record.kernel_filesystems, |at| at.number, file.filesystem);
    at.filter(|at| at.kind.0 == VARIABLES)
        .ok_or(NO_FILESYSTEM)?;
    if file.mode & !0o7777 != 0 {
        return Err("no such permissions");
    }
    match file.is_immutable && file.name.0.is_empty() {
        true => Err("a directory that nobody may change"),
        false => Ok(()),
    }
}

/// Whether a filesystem of a disk or in memory has this number.
fn is_disk_or_memory(record: &Record, number: u32) -> bool {
    find(&record.disk_filesystems, |at| at.number, number).is_some()
        || find(&record.memory_filesystems, |at| at.number, number).is_some()
}

/// Whether the next kernel finds the files of the filesystem by their inode
/// numbers.
pub fn keeps_numbers(record: &Record, number: u32) -> bool {
    let made = find(&record.kernel_filesystems, |at| at.number, number);
    let has_fixed = |at: &KernelFilesystem| matches!(&at.kind.0[..], CONTROL_GROUPS | PIPES);
    made.is_some_and(|at| has_fixed(at) || is_overlay(at)) || is_disk_or_memory(record, number)
}

/// Whether a server has the files of the filesystem, and the record those that
/// somebody has.
fn is_served(at: &KernelFilesystem) -> bool {
    is_nfs(at) || is_fuse(at)
}

/// Whether a server has the files of the filesystem with this number.
pub fn is_elsewhere(record: &Record, number: u32) -> bool {
    let made = find(&record.kernel_filesystems, |at| at.number, number);
    made.is_some_and(is_served)
}

/// Whether the next kernel finds a file of the filesystem that has no place in
/// the record, by its inode number or among the files of a server.
pub fn has_file_again(record: &Record, number: u32) -> bool {
    keeps_numbers(record, number) || is_elsewhere(record, number)
}

/// Whether the kernel makes the files of the filesystem itself. Those of an
/// overlay are in its layers, and others at a server.
fn is_made(record: &Record, number: u32) -> bool {
    let made = find(&record.kernel_filesystems, |at| at.number, number);
    made.is_some_and(|at| !is_overlay(at) && !is_served(at))
}

fn mounted(record: &Record, number: u32) -> Result<&MountedFilesystem, &'static str> {
    find(&record.mounted_filesystems, |at| at.number, number).ok_or(NO_FILESYSTEM)
}

/// The filesystem that `number`, one of the mounted ones, is.
pub fn filesystem_of(record: &Record, number: u32) -> Result<u32, &'static str> {
    Ok(mounted(record, number)?.filesystem)
}

fn named(record: &Record, number: u32) -> Result<&NamedFile, &'static str> {
    find(&record.named_files, |at| at.number, number).ok_or(NO_FILE)
}

/// Whether there is a file with this number, which no process has to be there
/// for.
pub fn exists(record: &Record, number: u32) -> Checked {
    let file = named(record, number)?;
    let is_of_process = file.made.as_ref().is_some_and(|made| made.is_of_process);
    match is_of_process && !file.is_gone {
        true => Err("a file of a process"),
        false => Ok(()),
    }
}

fn check_file(record: &Record, file: &NamedFile, all: &ByInode) -> Checked {
    let mounted = mounted(record, file.mounted)?;
    if file.is_of_namespace() {
        let at = find(
            &record.kernel_filesystems,
            |at| at.number,
            mounted.filesystem,
        );
        if at.is_none_or(|at| at.kind.0 != NAMESPACES) || file.is_gone || file.made.is_some() {
            return Err("a name without a directory");
        }
        let own = file.inode.and_then(|inode| all.get(inode));
        return own.map(drop).ok_or("a file of no such namespace");
    }
    let is_made = is_made(record, mounted.filesystem);
    if file.inode.is_none() != is_made || file.made.is_some() != is_made {
        return Err("an inode where there is none, or none");
    }
    let is_kind = |made: &Made| match made.mode >> 12 {
        CHARACTER => true,
        kind => matches!(kind, DIRECTORY | REGULAR | LINK) && made.device == 0,
    };
    if !file.made.as_ref().is_none_or(is_kind) {
        return Err("no such mode");
    }
    if file.made.as_ref().is_some_and(|made| made.is_removed) && !file.is_gone {
        return Err("a file that is removed and there");
    }
    let name = &file.name.0[..];
    if file.directory == 0 {
        return match file.is_gone {
            false => Ok(()),
            true => Err("a filesystem without a root"),
        };
    }
    // That of a `memfd` is whatever a program says.
    let may_have_slash = mounted.internal.is_some() && file.is_gone;
    let is_of_none = |byte: &u8| *byte == 0 || (*byte == b'/' && !may_have_slash);
    if matches!(name, b"" | b"." | b"..") || name.iter().any(is_of_none) {
        return Err("no such name");
    }
    if file.directory >= file.number {
        return Err("a file before its directory");
    }
    let directory = named(record, file.directory)?;
    if directory.mounted != file.mounted {
        return Err("a directory of another filesystem");
    }
    match directory.is_gone && !file.is_gone {
        true => Err("a name in a directory that is gone"),
        false => Ok(()),
    }
}

/// Whether the trees that are in no namespace have numbers that no namespace
/// has.
fn check_apart(record: &Record) -> Result<(), Error> {
    rising(&record.apart_trees, |tree| tree.number)?;
    let last = record.namespaces.last().map_or(INITIAL, |own| own.number);
    each(&record.apart_trees, |tree| match tree.number > last {
        true => namespaces::exists(record, tree.owner),
        false => Err("the number of a namespace"),
    })
}

fn is_apart(record: &Record, number: u32) -> bool {
    find(&record.apart_trees, |tree| tree.number, number).is_some()
}

/// Whether an open file has each tree that is in no namespace, and only one
/// has it.
pub fn check_holders(record: &Record) -> Result<(), Error> {
    rising(&record.tree_holders, |holder| holder.file)?;
    each(&record.tree_holders, |holder| {
        let file = find(&record.files, |file| file.number, holder.file).ok_or(NO_FILE)?;
        match file.to {
            To::Node(_) if file.flags & O_PATH != 0 => Ok(()),
            _ => Err("a file that has no tree"),
        }
    })?;
    let wrong = |why: Why| why.of(TreeHolder::NAME);
    let mut held = list_of(record.tree_holders.len()).map_err(wrong)?;
    held.extend(record.tree_holders.iter().map(|holder| holder.tree));
    sort_by_key(&mut held, |tree| *tree);
    let trees = record.apart_trees.iter().map(|tree| tree.number);
    match held.into_iter().eq(trees) {
        true => Ok(()),
        false => Err(wrong(Why::Value("a tree without one holder"))),
    }
}

fn check_mount(record: &Record, mount: &Mount) -> Checked {
    let shown = mounted(record, mount.mounted)?;
    if shown.internal.is_some() {
        return Err("a mount of an internal filesystem");
    }
    let root = named(record, mount.root)?;
    if root.mounted != mount.mounted {
        return Err("a file of another filesystem");
    }
    // The mounts are there before the processes.
    let at = mount.place.iter().map(|place| place.file);
    for file in at.chain([mount.root]) {
        let file = named(record, file)?;
        if !file.is_gone && file.made.as_ref().is_some_and(|made| made.is_of_process) {
            return Err("a file of a process");
        }
    }
    if mount.owners != INITIAL {
        namespaces::with_maps(record, mount.owners)?;
    }
    if (mount.flags | mount.kept_flags) & !FLAGS != 0 {
        return Err("no such flags");
    }
    // Who hears from a group is in a later one, so nobody follows a ring.
    if mount.peers != 0 && (mount.is_unbindable || mount.peers <= mount.master) {
        return Err("no such propagation");
    }
    if let Some(tree) = mount.tree.filter(|tree| !is_apart(record, *tree)) {
        namespaces::is_of_kind(record, tree, |kind| *kind == Kind::Mounts)?;
    }
    if mount.is_internal && (mount.tree.is_some() || mount.place.is_some()) {
        return Err("an internal mount in a tree");
    }
    let Some(place) = &mount.place else {
        return Ok(());
    };
    if place.mount >= mount.number {
        return Err("a mount before the one below");
    }
    let below = check_place(record, place)?.ok_or("no such mount")?;
    match below.tree.is_some() && below.tree == mount.tree {
        true => Ok(()),
        false => Err("a place out of the tree"),
    }
}

/// Whether the mount shows no namespace of mounts that is as old as the one it
/// is in: one that kept itself, through others or not, would never go. No mount
/// shows a tree that is in no namespace, so such a one may keep any.
fn keeps_newer(record: &Record, mount: &Mount, all: &ByInode) -> Checked {
    let tree = mount.tree.unwrap_or(INITIAL);
    if is_apart(record, tree) {
        return Ok(());
    }
    let root = named(record, mount.root)?;
    let inode = root.inode.filter(|_| root.is_of_namespace());
    match inode.and_then(|inode| all.get(inode)) {
        Some((Of::Mounts, kept)) if kept <= tree => Err("a namespace that keeps an older one"),
        _ => Ok(()),
    }
}

/// The filesystem of what is at `place`, and its number there, by which all its
/// names lead to one file.
pub fn inode_at(record: &Record, place: &Place) -> Result<(u32, u64), &'static str> {
    let file = named(record, place.file)?;
    let filesystem = mounted(record, file.mounted)?.filesystem;
    let inode = file.inode.ok_or("a file that the kernel makes itself")?;
    Ok((filesystem, inode))
}

/// Whether what is at `place` is the file of the same namespace as `own`.
pub fn is_file_of(record: &Record, own: &NamespaceFile, place: &Place) -> Checked {
    let file = named(record, place.file)?;
    let inode = file.inode.filter(|_| file.is_of_namespace());
    match inode == namespaces::inode_of(record, own.kind, own.namespace) && inode.is_some() {
        true => Ok(()),
        false => Err("a file of another namespace"),
    }
}

/// Whether each tree has one bottom, and the first tree that of the machine.
fn check_trees(record: &Record) -> Result<(), Why> {
    let Some(first) = record.mounts.first() else {
        return Ok(());
    };
    let bottoms = record.mounts.iter().filter(|mount| mount.place.is_none());
    let mut trees = list_of(record.mounts.len())?;
    trees.extend(bottoms.filter_map(|mount| mount.tree));
    sort_by_key(&mut trees, |tree| *tree);
    let of_mounts = record
        .namespaces
        .iter()
        .filter(|own| own.kind == Kind::Mounts);
    let apart = record.apart_trees.iter().map(|tree| tree.number);
    let wanted = iter::once(INITIAL).chain(of_mounts.map(|own| own.number));
    let wanted = wanted.chain(apart);
    match first.tree == Some(INITIAL) && trees.into_iter().eq(wanted) {
        true => Ok(()),
        false => Err(Why::Value("a tree without one bottom")),
    }
}

/// Whether the place is there. Returns its mount if it has one.
pub fn check_place<'a>(
    record: &'a Record,
    place: &Place,
) -> Result<Option<&'a Mount>, &'static str> {
    let file = named(record, place.file)?;
    if place.mount == 0 {
        return match mounted(record, file.mounted)?.internal.is_some() {
            true => Ok(None),
            false => Err("no such mount"),
        };
    }
    let mount = find(&record.mounts, |at| at.number, place.mount).ok_or("no such mount")?;
    match mount.mounted == file.mounted {
        true => Ok(Some(mount)),
        false => Err("a file of another filesystem"),
    }
}

/// The ids of the mounts that nobody sees.
fn internal_ids(record: &Record) -> impl Iterator<Item = u64> + Clone + '_ {
    let mounted = record.mounted_filesystems.iter();
    let next = record.next_numbers.iter();
    mounted
        .filter_map(|mounted| mounted.internal)
        .chain(next.filter_map(|next| next.namespace_files))
}

/// Whether no two mounts have one id or one place.
fn check_once(record: &Record) -> Result<(), Error> {
    let wrong = |why: Why| why.of(Mount::NAME);
    let internal = internal_ids(record);
    let count = record.mounts.len() + internal.clone().count();
    let mut ids: Vec<u64> = list_of(count).map_err(wrong)?;
    ids.extend(record.mounts.iter().map(|mount| mount.id).chain(internal));
    sort_by_key(&mut ids, |id| *id);
    if ids.first() == Some(&0) || !ids.is_sorted_by(|one, next| one < next) {
        return Err(wrong(Why::Value("an id that is there twice")));
    }
    let mut places = list_of(record.mounts.len()).map_err(wrong)?;
    let taken = record
        .mounts
        .iter()
        .filter_map(|mount| mount.place.as_ref());
    places.extend(taken.map(|place| (place.mount, place.file)));
    sort_by_key(&mut places, |place| *place);
    match places.is_sorted_by(|one, next| one < next) {
        true => Ok(()),
        false => Err(wrong(Why::Value("two mounts in one place"))),
    }
}

fn check_next(record: &Record, next: &NextNumbers) -> Checked {
    let is_free = |mount: &Mount| {
        mount.id < next.mount && mount.peers < next.group && mount.master < next.group
    };
    let are_free = internal_ids(record).all(|id| id < next.mount);
    match record.mounts.iter().all(is_free) && are_free {
        true => Ok(()),
        false => Err("a number that is taken"),
    }
}
