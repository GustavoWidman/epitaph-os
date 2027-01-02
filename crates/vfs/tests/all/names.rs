//! The table of names under threads that change what it knows: each looks at
//! its own changes at once, while others ask for the same names and push
//! them out of the table.

use crate::common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

use abi::{AtFlags, AT_FDCWD};
use common::{user, World};
use vfs::{Cred, Errno, MountFlags, Result, SetAttr};

const ROUNDS: usize = 3000;

/// Ends the threads that look, also when the test fails.
struct Over<'a>(&'a AtomicBool);

impl Drop for Over<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// Runs `changes` while two threads do `looks` over and over.
fn while_others_look(looks: impl Fn() + Sync, changes: impl FnOnce()) {
    let over = AtomicBool::new(false);
    thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                while !over.load(Ordering::Relaxed) {
                    looks();
                }
            });
        }
        let _over = Over(&over);
        changes();
    });
}

fn size(world: &World, path: &str) -> Result<i64> {
    world.stat(path).map(|stat| stat.size)
}

#[test]
fn what_one_makes_and_removes_is_so_at_once() {
    let world = World::new();
    world.mkdir("/dir").unwrap();
    let look = || match size(&world, "/dir/file") {
        Ok(0) | Err(Errno::ENOENT) => {}
        other => panic!("{other:?}"),
    };
    while_others_look(look, || {
        for _ in 0..ROUNDS {
            world.write_file("/dir/file", b"");
            assert_eq!(size(&world, "/dir/file"), Ok(0));
            world.rename("/dir/file", "/dir/other", 0).unwrap();
            assert_eq!(size(&world, "/dir/file"), Err(Errno::ENOENT));
            assert_eq!(size(&world, "/dir/other"), Ok(0));
            world.link("/dir/other", "/dir/file").unwrap();
            assert_eq!(size(&world, "/dir/file"), Ok(0));
            world.unlink("/dir/file").unwrap();
            assert_eq!(size(&world, "/dir/file"), Err(Errno::ENOENT));
            world.unlink("/dir/other").unwrap();
            assert_eq!(size(&world, "/dir/other"), Err(Errno::ENOENT));
        }
    });
}

/// `/a/moved` and `/b/moved` swap places with all below them, and each has
/// a file of its own size.
#[test]
fn what_is_below_moves_along() {
    let world = World::new();
    for (dir, data) in [("/a", "1"), ("/b", "22")] {
        world.mkdir(dir).unwrap();
        world.mkdir(&format!("{dir}/moved")).unwrap();
        world.mkdir(&format!("{dir}/moved/deep")).unwrap();
        world.write_file(&format!("{dir}/moved/deep/file"), data.as_bytes());
    }
    let sizes = || ["/a", "/b"].map(|dir| size(&world, &format!("{dir}/moved/deep/file")));
    let look = || {
        for size in sizes() {
            assert!(matches!(size, Ok(1 | 2)), "{size:?}");
        }
    };
    while_others_look(look, || {
        for round in 0..ROUNDS {
            world
                .rename("/a/moved", "/b/moved", vfs::RENAME_EXCHANGE)
                .unwrap();
            let want = if round % 2 == 0 {
                [Ok(2), Ok(1)]
            } else {
                [Ok(1), Ok(2)]
            };
            assert_eq!(sizes(), want);
        }
    });
}

/// Directories come and go, and no walk through one ends in another.
#[test]
fn no_walk_ends_in_a_directory_made_later() {
    let world = World::new();
    let file = |dir: usize| format!("/{dir}/below/file");
    let looks = || {
        for dir in 1..4 {
            match size(&world, &file(dir)) {
                Ok(0) | Err(Errno::ENOENT) => {}
                found => assert_eq!(found, Ok(dir as i64)),
            }
        }
    };
    while_others_look(looks, || {
        thread::scope(|scope| {
            for dir in 1..4 {
                let world = &world;
                scope.spawn(move || {
                    for _ in 0..ROUNDS {
                        world.mkdir(&format!("/{dir}")).unwrap();
                        world.mkdir(&format!("/{dir}/below")).unwrap();
                        world.write_file(&file(dir), &vec![0; dir]);
                        assert_eq!(size(world, &file(dir)), Ok(dir as i64));
                        world.unlink(&file(dir)).unwrap();
                        world.rmdir(&format!("/{dir}/below")).unwrap();
                        world.rmdir(&format!("/{dir}")).unwrap();
                        assert_eq!(size(world, &file(dir)), Err(Errno::ENOENT));
                    }
                });
            }
        });
    });
}

#[test]
fn who_may_search_a_directory_is_so_at_once() {
    let world = World::new();
    world.mkdir("/outer").unwrap();
    world.mkdir("/outer/inner").unwrap();
    world.write_file("/outer/inner/file", b"");
    let look = |cred: &Cred| {
        let caller = world.as_user(cred);
        let found = world
            .vfs
            .lookup(&caller, AT_FDCWD, b"/outer/inner/file", AtFlags::empty());
        found.map(drop)
    };
    let (owner, stranger) = (user(1000), user(1001));
    let outer = world.lookup("/outer").unwrap();
    let change = |perm| {
        let attr = SetAttr {
            perm: Some(perm),
            uid: Some(1000),
            ..SetAttr::default()
        };
        outer.inode().setattr(&attr).unwrap();
    };
    let others = || match look(&stranger) {
        Ok(()) | Err(Errno::EACCES) => {}
        other => panic!("{other:?}"),
    };
    while_others_look(others, || {
        for _ in 0..ROUNDS {
            change(0o755);
            assert_eq!(look(&stranger), Ok(()));
            assert_eq!(look(&owner), Ok(()));
            change(0o700);
            assert_eq!(look(&stranger), Err(Errno::EACCES));
            assert_eq!(look(&owner), Ok(()));
            change(0o055);
            assert_eq!(look(&stranger), Ok(()));
            assert_eq!(look(&owner), Err(Errno::EACCES));
        }
    });
}

/// Each mount of a filesystem knows a directory by a dentry of its own.
#[test]
fn a_directory_moved_through_one_mount_is_at_its_new_place_in_the_other() {
    let world = World::new();
    let tmpfs = world.tmpfs(9);
    for dir in ["/a", "/b"] {
        world.mkdir(dir).unwrap();
        let at = world.lookup(dir).unwrap();
        let flags = MountFlags::default();
        world.mounts.mount(&at, tmpfs.clone(), flags).unwrap();
    }
    world.mkdir("/a/old").unwrap();
    world.mkdir("/a/old/sub").unwrap();
    world.write_file("/a/old/sub/file", b"");
    assert_eq!(size(&world, "/b/old/sub/file"), Ok(0));
    world.rename("/a/old", "/a/new", 0).unwrap();
    assert_eq!(size(&world, "/b/old/sub/file"), Err(Errno::ENOENT));
    assert_eq!(size(&world, "/b/new/sub/file"), Ok(0));
    world.chdir("/b/new/sub").unwrap();
    assert_eq!(world.fs.getcwd().unwrap(), b"/b/new/sub");
    world.chdir("/").unwrap();

    // What comes to the place it left takes it out of the table.
    world.mkdir("/a/old").unwrap();
    assert_eq!(size(&world, "/b/old/sub/file"), Err(Errno::ENOENT));
    let inode = |path: &str| Arc::downgrade(world.lookup(path).unwrap().inode());
    let file = inode("/b/new/sub/file");
    for dir in ["/a", "/b"] {
        let at = world.lookup(dir).unwrap();
        world.mounts.unmount(at, false).unwrap();
    }
    drop(tmpfs);
    assert!(file.upgrade().is_none(), "held after the last unmount");
}

/// More names than the table has room for, so that they go from bucket to
/// bucket while they change.
#[test]
fn a_name_that_makes_room_for_others_changes_at_once() {
    const FILES: usize = 600;
    let world = World::new();
    world.mkdir("/full").unwrap();
    let path = |number: usize| format!("/full/file-{number}");
    let other = |number: usize| format!("/full/other-{number}");
    (0..FILES).for_each(|number| world.write_file(&path(number), b""));
    let look = || {
        for number in 0..FILES {
            for path in [path(number), other(number)] {
                match size(&world, &path) {
                    Ok(0) | Err(Errno::ENOENT) => {}
                    other => panic!("{other:?}"),
                }
            }
        }
    };
    while_others_look(look, || {
        for round in 0..ROUNDS {
            let number = round * 7 % FILES;
            let (from, to) = (path(number), other(number));
            for (from, to) in [(&from, &to), (&to, &from)] {
                world.rename(from, to, 0).unwrap();
                assert_eq!(size(&world, from), Err(Errno::ENOENT));
                assert_eq!(size(&world, to), Ok(0));
            }
        }
    });
}
