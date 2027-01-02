#![allow(dead_code)]

#[path = "../../../../vfs/tests/all/common/mod.rs"]
pub mod world;

use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc,
    },
};

use abi::{AtFlags, OpenFlags, AT_FDCWD};
use overlay::{options::Asked, Around, Arrived, Overlay};
use vfs::{AclKind, Dev, FileSystem, FileType, Host, Inode, Path, Result};
pub use world::World;

/// Parses `options` as `mount` does.
pub fn asked(world: &World, options: &str) -> Result<Asked> {
    let find = |path: &[u8]| {
        world
            .vfs
            .lookup(&world.caller(), AT_FDCWD, path, AtFlags::empty())
    };
    Asked::parse(options.as_bytes(), &find)
}

pub fn overlay(world: &World, options: &str) -> Result<Arc<Overlay>> {
    static DEVICES: AtomicU32 = AtomicU32::new(1000);
    let mut new_dev = || Dev::new(0, DEVICES.fetch_add(1, Ordering::Relaxed));
    let host: Arc<dyn Host> = world.clock.clone();
    Overlay::new(
        asked(world, options)?,
        &world.cred,
        &world.mounts,
        host,
        &mut new_dev,
    )
}

/// Mounts an overlay with `options` at `at`.
pub fn mount(world: &World, at: &str, options: &str) -> Result<Arc<Overlay>> {
    let overlay = overlay(world, options)?;
    let place = world.lookup(at)?;
    world
        .mounts
        .mount(&place, overlay.clone(), vfs::MountFlags::default())?;
    Ok(overlay)
}

pub fn unmount(world: &World, at: &str) {
    let place = world.lookup(at).unwrap();
    world.mounts.unmount(place, false).unwrap();
}

/// Has the next kernel go on with the overlay at `at`, which nobody else has:
/// takes it apart, unmounts it, and mounts what is made again from that. Gives
/// the files that were `held`.
pub fn go_on(
    world: &World,
    at: &str,
    overlay: Arc<Overlay>,
    held: Vec<Arc<dyn Inode>>,
) -> (Arc<Overlay>, Vec<Arc<dyn Inode>>) {
    let layers: Vec<Path> = overlay.layers().cloned().collect();
    let mounts: Vec<u32> = (1..).take(layers.len()).collect();
    let mut needed: BTreeMap<(usize, u64), Arc<dyn Inode>> = BTreeMap::new();
    let mut needs = |layer: usize, inode: &Arc<dyn Inode>| {
        needed.insert((layer, inode.kept_number()), inode.clone());
        Ok(())
    };
    let files = overlay.leave_files(7, held.iter(), &mut needs).unwrap();
    let part = overlay.leave(7, 1, &mounts).unwrap();
    let all = || files.iter().flat_map(|section| &section.files);
    let mut names: Vec<_> = all().filter(|file| file.directory != 0).collect();
    names.sort_by_key(|file| (file.directory, &file.name.0));
    let is_same = |one: &&_, next: &&_| {
        let name = |file: &handover::parts::OverlayFile| (file.directory, file.name.clone());
        name(one) != name(next)
    };
    assert!(names.is_sorted_by(is_same), "a name that is there twice");
    let mut copies: Vec<u64> = all().filter_map(|file| file.upper).collect();
    copies.sort_unstable();
    assert!(copies.is_sorted_by(|one, next| one < next));

    let around = Around {
        dev: overlay.dev(),
        options: overlay.options(),
        mounter: overlay.mounter().clone(),
        host: world.clock.clone(),
        layers,
    };
    let numbers: Vec<u64> = held.iter().map(|inode| inode.kept_number()).collect();
    drop(held);
    let old = Arc::downgrade(&overlay);
    drop(overlay);
    unmount(world, at);
    assert!(old.upgrade().is_none(), "somebody has the overlay");

    let find = |layer: usize, number: u64| needed.get(&(layer, number)).cloned();
    let arrived = Arrived::build(&part, &files, around, &find).unwrap();
    let place = world.lookup(at).unwrap();
    let overlay = arrived.overlay().clone();
    world
        .mounts
        .mount(&place, overlay.clone(), vfs::MountFlags::default())
        .unwrap();
    // Nothing is lost on the way.
    let files_again = numbers.iter().map(|number| arrived.file(*number).unwrap());
    let files_again: Vec<_> = files_again.collect();
    let mut needs = |_: usize, _: &Arc<dyn Inode>| Ok(());
    let again = overlay.leave_files(7, files_again.iter(), &mut needs);
    assert_eq!(again.unwrap(), files);
    assert_eq!(overlay.leave(7, 1, &mounts).unwrap(), part);
    (overlay, files_again)
}

/// The number of each file below `root` but for directories, and the places of
/// the names in those.
pub fn numbers(world: &World, root: &str) -> BTreeMap<String, (u64, u64)> {
    let mut all = BTreeMap::new();
    let mut left = vec![String::new()];
    while let Some(dir) = left.pop() {
        let fd = world
            .open(&format!("{root}{dir}"), OpenFlags::O_DIRECTORY, 0)
            .unwrap();
        loop {
            let some = world::getdents(&world.file(fd), 4096).unwrap();
            if some.is_empty() {
                break;
            }
            for entry in some {
                if matches!(&entry.name[..], "." | "..") {
                    continue;
                }
                let path = format!("{dir}/{}", entry.name);
                all.insert(format!("{path} in the list"), (0, entry.off as u64));
                let stat = world.lstat(&format!("{root}{path}")).unwrap();
                match FileType::from_mode(stat.mode) {
                    Some(FileType::Directory) => left.push(path),
                    _ => drop(all.insert(path, (stat.dev, stat.ino))),
                }
            }
        }
        world.files.close(fd).unwrap();
    }
    all
}

/// Makes the directories `names`.
pub fn mkdirs(world: &World, names: &[&str]) {
    for name in names {
        world.mkdir(name).unwrap();
    }
}

pub fn getxattr(world: &World, path: &str, name: &str) -> Result<Vec<u8>> {
    let at = world.vfs.lookup(
        &world.caller(),
        AT_FDCWD,
        path.as_bytes(),
        AtFlags::AT_SYMLINK_NOFOLLOW,
    )?;
    attribute(world, &at, name.as_bytes())
}

/// Attribute `name` of the file, which may be an access control list.
fn attribute(world: &World, at: &Path, name: &[u8]) -> Result<Vec<u8>> {
    match AclKind::of_xattr(name) {
        Some(kind) => at.acl(&world.cred, kind),
        None => at.inode().getxattr(name),
    }
}

pub fn setxattr(world: &World, path: &str, name: &str, value: &[u8]) -> Result<()> {
    let (at, name) = (at(world, path), name.as_bytes());
    match AclKind::of_xattr(name) {
        Some(kind) => at.set_acl(&world.cred, kind, value),
        None => at.inode().setxattr(name, value, 0),
    }
}

pub const ACCESS_ACL: &str = "system.posix_acl_access";
pub const DEFAULT_ACL: &str = "system.posix_acl_default";

/// An access control list that gives everyone what `mode` says, and user and
/// group `id` all that `mask` lets them.
pub fn acl(mode: u16, id: u32, mask: u16) -> Vec<u8> {
    let entries = [
        (1, mode >> 6 & 7, u32::MAX),
        (2, 7, id),
        (4, mode >> 3 & 7, u32::MAX),
        (8, 7, id),
        (16, mask, u32::MAX),
        (32, mode & 7, u32::MAX),
    ];
    let mut value = 2u32.to_le_bytes().to_vec();
    for (tag, perm, id) in entries {
        value.extend(u16::to_le_bytes(tag));
        value.extend(u16::to_le_bytes(perm));
        value.extend(u32::to_le_bytes(id));
    }
    value
}

/// The file at `path`, which may be a link.
pub fn at(world: &World, path: &str) -> Path {
    let flags = AtFlags::AT_SYMLINK_NOFOLLOW;
    let found = world
        .vfs
        .lookup(&world.caller(), AT_FDCWD, path.as_bytes(), flags);
    found.unwrap()
}

/// What can be told of a file apart from its number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    pub mode: u32,
    pub uid: u32,
    pub rdev: u64,
    pub mtime: i64,
    /// The number of names, but for a directory.
    pub nlink: u32,
    /// The contents of a file, the target of a link.
    pub data: Vec<u8>,
    pub xattrs: BTreeMap<Vec<u8>, Vec<u8>>,
}

/// Everything below `root`, by path.
pub fn survey(world: &World, root: &str) -> BTreeMap<String, Seen> {
    let mut all = BTreeMap::new();
    let mut left = vec![String::new()];
    while let Some(dir) = left.pop() {
        let mut names = world.list(&format!("{root}{dir}"));
        names.retain(|name| name != "." && name != "..");
        let count = names.len();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), count, "an entry of {dir} is listed twice");
        for name in names {
            let path = format!("{dir}/{name}");
            let full = format!("{root}{path}");
            let stat = world
                .lstat(&full)
                .unwrap_or_else(|err| panic!("{full} is listed, but: {err:?}"));
            let is_dir = stat.mode & 0o170000 == 0o040000;
            let data = match stat.mode & 0o170000 {
                0o100000 => world.read_file(&full).unwrap(),
                0o120000 => at(world, &full).readlink().unwrap(),
                _ => Vec::new(),
            };
            let file = at(world, &full);
            let names = file.inode().listxattr().unwrap();
            let names = names
                .split(|&byte| byte == 0)
                .filter(|name| !name.is_empty());
            let xattrs = names.map(|name| (name.to_vec(), attribute(world, &file, name).unwrap()));
            let seen = Seen {
                mode: stat.mode,
                uid: stat.uid,
                rdev: stat.rdev,
                mtime: if is_dir { 0 } else { stat.mtime.tv_sec },
                nlink: if is_dir { 0 } else { stat.nlink },
                data,
                xattrs: xattrs.collect(),
            };
            if is_dir {
                left.push(path.clone());
            }
            all.insert(path, seen);
        }
    }
    all
}

/// Writes `data` at `offset` of the file at `path`.
pub fn write_at(world: &World, path: &str, data: &[u8], offset: u64) -> Result<()> {
    let fd = world.open(path, OpenFlags::O_WRONLY, 0)?;
    let written = world.file(fd).pwrite(data, offset as i64);
    world.files.close(fd).unwrap();
    written.map(drop)
}

pub fn mounted(overlay: &Overlay) -> String {
    overlay.options()
}
