//! Mounts whose files have the owners of a user namespace.

use crate::common;

use std::sync::Arc;

use abi::{AtFlags, AT_FDCWD};
use common::*;
use cred::{IdKind, UserNs};
use vfs::{Access, Cred, Errno, Path, Result, S_ISGID};

/// A user namespace whose ids from 0 on are those from `first` on outside.
fn owners(first: u32) -> UserNs {
    let root = Cred::root();
    let member = root.enter_new_user_ns(7).unwrap();
    let map = format!("0 {first} 1000");
    for kind in [IdKind::User, IdKind::Group] {
        member
            .user_ns
            .set_map(kind, map.as_bytes(), &root, &root)
            .unwrap();
    }
    member.user_ns
}

/// Gives the files below `from` the owners in `owners` at `to`.
fn mount(world: &World, from: &str, to: &str, owners: &UserNs) -> Result<()> {
    let (root, apart) = world.mounts.copy_apart(&world.lookup(from)?, false)?;
    apart.set_flags(&root, false, Some((owners, &world.cred)), |flags| flags)?;
    world.mounts.move_mount(&root, &world.lookup(to)?)
}

fn owner(path: &Path) -> (u32, u32) {
    let meta = path.metadata();
    (meta.uid, meta.gid)
}

/// `/files` with files of the users 0, 5 and 5000, and `/mnt` where user 0
/// of them is user 10000.
fn world() -> World {
    let world = World::new();
    for dir in ["/files", "/mnt"] {
        world.mkdir(dir).unwrap();
    }
    let files = world.lookup("/files").unwrap();
    world
        .mounts
        .mount(&files, world.tmpfs(9), vfs::MountFlags::default())
        .unwrap();
    for uid in [0, 5, 5000] {
        let path = format!("/files/{uid}");
        world.write_file(&path, b"data");
        let file = world.lookup(&path).unwrap();
        file.chown(&world.cred, Some(uid), Some(uid)).unwrap();
        file.chmod(&world.cred, 0o600).unwrap();
    }
    mount(&world, "/files", "/mnt", &owners(10_000)).unwrap();
    world
}

#[test]
fn files_show_and_keep_the_owners_of_the_mount() {
    let world = world();
    assert_eq!(owner(&world.lookup("/mnt").unwrap()), (10_000, 10_000));
    let file = world.lookup("/mnt/5").unwrap();
    assert_eq!(owner(&file), (10_005, 10_005));
    assert_eq!(world.stat("/mnt/5").unwrap().uid, 10_005);
    assert_eq!(file.access(&user(10_005), Access::WRITE), Ok(()));
    assert_eq!(file.access(&user(5), Access::READ), Err(Errno::EACCES));

    file.chown(&world.cred, Some(10_007), None).unwrap();
    assert_eq!(owner(&file), (10_007, 10_005));
    assert_eq!(owner(&world.lookup("/files/5").unwrap()), (7, 5));
    let outside = file.chown(&world.cred, Some(7), None);
    assert_eq!(outside, Err(Errno::EOVERFLOW));
}

#[test]
fn new_files_belong_to_the_user_the_filesystem_knows() {
    let world = world();
    let dir = world.lookup("/mnt").unwrap();
    dir.chmod(&world.cred, 0o777).unwrap();
    let make = |cred: &Cred, path: &str| {
        let caller = world.as_user(cred);
        world.vfs.mkdirat(&caller, AT_FDCWD, path.as_bytes(), 0o755)
    };
    assert_eq!(make(&user(10_042), "/mnt/new"), Ok(()));
    assert_eq!(owner(&world.lookup("/mnt/new").unwrap()), (10_042, 10_042));
    assert_eq!(owner(&world.lookup("/files/new").unwrap()), (42, 42));
    assert_eq!(make(&user(42), "/mnt/other"), Err(Errno::EOVERFLOW));
    assert_eq!(make(&world.cred, "/mnt/other"), Err(Errno::EOVERFLOW));

    // The group of a set-group-ID directory goes to what is made in it.
    dir.chmod(&world.cred, 0o777 | S_ISGID).unwrap();
    assert_eq!(make(&user(10_042), "/mnt/group"), Ok(()));
    assert_eq!(owner(&world.lookup("/files/group").unwrap()), (42, 0));
}

#[test]
fn only_the_owner_that_the_mount_shows_gets_in() {
    let world = world();
    world.mkdir("/files/own").unwrap();
    world.mkdir("/files/own/dir").unwrap();
    world.write_file("/files/own/dir/file", b"data");
    let own = world.lookup("/files/own").unwrap();
    own.chown(&world.cred, Some(5), Some(5)).unwrap();
    own.chmod(&world.cred, 0o700).unwrap();
    let look = |uid: u32, path: &str| {
        let cred = user(uid);
        let caller = world.as_user(&cred);
        let found = world
            .vfs
            .lookup(&caller, AT_FDCWD, path.as_bytes(), AtFlags::empty());
        found.map(drop)
    };
    let (there, here) = ("/files/own/dir/file", "/mnt/own/dir/file");
    for _ in 0..2 {
        assert_eq!(look(5, there), Ok(()));
        assert_eq!(look(10_005, there), Err(Errno::EACCES));
        assert_eq!(look(5, here), Err(Errno::EACCES));
        assert_eq!(look(10_005, here), Ok(()));
    }
}

#[test]
fn a_file_of_nobody_does_not_change() {
    let world = world();
    let file = world.lookup("/mnt/5000").unwrap();
    assert_eq!(owner(&file), (u32::MAX, u32::MAX));
    // Privileges are over files whose owner has a name.
    assert_eq!(file.access(&world.cred, Access::READ), Err(Errno::EACCES));
    assert_eq!(file.access(&world.cred, Access::WRITE), Err(Errno::EACCES));
    assert_eq!(file.chmod(&world.cred, 0o644), Err(Errno::EOVERFLOW));
    assert_eq!(world.unlink("/mnt/5000"), Err(Errno::EOVERFLOW));
    assert_eq!(
        world.rename("/mnt/5000", "/mnt/x", 0),
        Err(Errno::EOVERFLOW)
    );
    // A new owner with a name is one.
    let taken = file.chown(&world.cred, Some(10_001), Some(10_001));
    assert_eq!(taken, Ok(()));
    assert_eq!(owner(&world.lookup("/files/5000").unwrap()), (1, 1));
}

#[test]
fn a_mount_takes_owners_once_and_before_others_see_it() {
    let world = world();
    let root = Arc::new(Cred::root());
    let given = owners(20_000);
    let give = |path: &str| {
        let at = world.lookup(path).unwrap();
        let owners = Some((&given, &*root));
        world.mounts.set_flags(&at, false, owners, |flags| flags)
    };
    assert_eq!(give("/mnt"), Err(Errno::EPERM));
    assert_eq!(give("/files"), Err(Errno::EINVAL));
    // Copies have the owners of what they are copies of.
    let copy = mount(&world, "/mnt", "/files", &given);
    assert_eq!(copy, Err(Errno::EPERM));
    let mnt = world.lookup("/mnt").unwrap();
    let files = world.lookup("/files").unwrap();
    world.mounts.bind(&mnt, &files, false).unwrap();
    assert_eq!(world.stat("/files/5").unwrap().uid, 10_005);

    // A namespace without both maps has no owners to give.
    for mapped in [None, Some(IdKind::User), Some(IdKind::Group)] {
        let half = root.enter_new_user_ns(8).unwrap().user_ns;
        if let Some(kind) = mapped {
            half.set_map(kind, b"0 10000 1000", &root, &root).unwrap();
        }
        let copy = mount(&world, "/", "/files", &half);
        assert_eq!(copy, Err(Errno::EINVAL), "with a map of {mapped:?}");
    }

    // Only who rules over the filesystem gives its files others.
    let (at, apart) = world
        .mounts
        .copy_apart(&world.lookup("/").unwrap(), false)
        .unwrap();
    let lesser = user(1000);
    let given = apart.set_flags(&at, false, Some((&given, &lesser)), |flags| flags);
    assert_eq!(given, Err(Errno::EPERM));
}
