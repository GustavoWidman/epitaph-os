#![allow(dead_code)]

#[path = "../../../vfs/tests/common/mod.rs"]
pub mod world;

use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc,
    },
};

use abi::{AtFlags, OpenFlags, AT_FDCWD};
use overlay::{options::Asked, Overlay};
use vfs::{Dev, FileSystem, Host, Path, Result};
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
    let host: &dyn Host = &*world.clock;
    Overlay::new(asked(world, options)?, &world.cred, host, &mut new_dev)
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
    at.inode().getxattr(name.as_bytes())
}

pub fn setxattr(world: &World, path: &str, name: &str, value: &[u8]) -> Result<()> {
    at(world, path).inode().setxattr(name.as_bytes(), value, 0)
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
            let inode = at(world, &full).inode().clone();
            let names = inode.listxattr().unwrap();
            let names = names
                .split(|&byte| byte == 0)
                .filter(|name| !name.is_empty());
            let xattrs = names.map(|name| (name.to_vec(), inode.getxattr(name).unwrap()));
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
