//! Open counts and lease checks across the views of an overlay file.
mod common;

use std::sync::Arc;

use abi::{AtFlags, Errno, OpenFlags, AT_FDCWD};
use common::{at, mkdirs, mount, World};
use vfs::{
    Caller, Dev, FdTable, FileSystem, FileType, FileUsage, Inode, Metadata, Result, SetAttr,
    TimeSet,
};

const OPTIONS: &str = "lowerdir=/l,upperdir=/u,workdir=/w,index=off";
const READ: OpenFlags = OpenFlags::O_RDONLY;
const WRITE: OpenFlags = OpenFlags::O_WRONLY;

fn world() -> World {
    let world = World::new();
    mkdirs(&world, &["/l", "/u", "/w", "/m"]);
    world.write_file("/l/f", b"lower");
    world.write_file("/u/g", b"upper");
    mount(&world, "/m", OPTIONS).unwrap();
    world
}

// Stand in for the kernel's lease table. A read lease refuses writers
// while a count probe lets all opens through.
fn read_lease(_: &Arc<dyn Inode>, write: bool, _: bool) -> Result<()> {
    if write {
        Err(Errno::EAGAIN)
    } else {
        Ok(())
    }
}

fn allow(_: &Arc<dyn Inode>, _: bool, _: bool) -> Result<()> {
    Ok(())
}

fn exclusive(world: &World, name: &str) -> Result<()> {
    FileUsage::check_lease(at(world, name).inode(), true, allow)
}

#[test]
fn counts_move_and_close_on_the_current_layer() {
    let world = world();
    let lower = world.open("/l/f", READ, 0).unwrap();
    let before = world.open("/m/f", READ, 0).unwrap();
    assert_eq!(exclusive(&world, "/l/f"), Err(Errno::EAGAIN));
    at(&world, "/m/f").chmod(&world.cred, 0o600).unwrap();
    exclusive(&world, "/l/f").unwrap();
    let upper = world.open("/u/f", READ, 0).unwrap();
    assert_eq!(exclusive(&world, "/u/f"), Err(Errno::EAGAIN));
    world.files.close(before).unwrap();
    exclusive(&world, "/u/f").unwrap();
    for _ in 0..3 {
        let writer = world.open("/m/f", WRITE, 0).unwrap();
        assert_eq!(
            FileUsage::check_lease(at(&world, "/u/f").inode(), false, allow),
            Err(Errno::EAGAIN)
        );
        world.files.close(writer).unwrap();
        exclusive(&world, "/u/f").unwrap();
    }
    world.files.close(upper).unwrap();
    world.files.close(lower).unwrap();
}

#[test]
fn failed_opens_leave_neither_a_count_nor_an_upper_file() {
    let world = world();
    let held = world.open("/m/f", READ, 0).unwrap();
    let path = at(&world, "/m/f");
    FileUsage::check_lease(path.inode(), false, read_lease).unwrap();
    assert_eq!(
        world.open("/m/f", WRITE | OpenFlags::O_NONBLOCK, 0),
        Err(Errno::EAGAIN)
    );
    assert_eq!(world.stat("/u/f").err(), Some(Errno::ENOENT));
    exclusive(&world, "/m/f").unwrap();
    world.files.close(held).unwrap();
    let writer = world.open("/m/f", WRITE, 0).unwrap();
    exclusive(&world, "/u/f").unwrap();
    world.files.close(writer).unwrap();
}

#[test]
fn two_mounts_share_the_upper_counts_and_checks() {
    let world = world();
    mkdirs(&world, &["/w2", "/m2"]);
    mount(
        &world,
        "/m2",
        "lowerdir=/l,upperdir=/u,workdir=/w2,index=off",
    )
    .unwrap();
    let held = world.open("/m/g", READ, 0).unwrap();
    let other = world.open("/m2/g", WRITE, 0).unwrap();
    let file = at(&world, "/m/g");
    assert_eq!(
        FileUsage::check_lease(file.inode(), false, read_lease),
        Err(Errno::EAGAIN)
    );
    assert_eq!(exclusive(&world, "/m/g"), Err(Errno::EAGAIN));
    world.files.close(other).unwrap();
    FileUsage::check_lease(file.inode(), false, read_lease).unwrap();
    assert_eq!(world.open("/m2/g", WRITE, 0), Err(Errno::EAGAIN));
    assert_eq!(world.open("/u/g", WRITE, 0), Err(Errno::EAGAIN));
    exclusive(&world, "/m/g").unwrap();
    world.files.close(held).unwrap();
}

#[test]
fn copy_up_keeps_the_lease_and_does_not_break_the_lower() {
    for peer in [false, true] {
        for op in [
            "chmod", "chown", "times", "xattr", "rename", "link", "truncate", "open",
        ] {
            let world = world();
            let direct = world.open("/l/f", READ, 0).unwrap();
            FileUsage::check_lease(at(&world, "/l/f").inode(), false, read_lease).unwrap();
            let held = world.open("/m/f", READ, 0).unwrap();
            // truncate by name conflicts with a lease on the overlay,
            // unlike a lease on the lower from which it copies.
            if op != "truncate" {
                FileUsage::check_lease(at(&world, "/m/f").inode(), false, read_lease).unwrap();
            }
            let files = FdTable::new(32);
            let caller = Caller {
                files: if peer { &files } else { &world.files },
                ..world.caller()
            };
            let vfs = &world.vfs;
            let path = vfs
                .lookup(&caller, AT_FDCWD, b"/m/f", AtFlags::empty())
                .unwrap();
            match op {
                "chmod" => path.chmod(caller.cred, 0o600).unwrap(),
                "chown" => path.chown(caller.cred, None, Some(1)).unwrap(),
                "times" => path
                    .set_times(caller.cred, Some(TimeSet::Now), Some(TimeSet::Now))
                    .unwrap(),
                "xattr" => path.inode().setxattr(b"user.test", b"ok", 0).unwrap(),
                "rename" => vfs
                    .renameat2(&caller, AT_FDCWD, b"/m/f", AT_FDCWD, b"/m/new", 0)
                    .unwrap(),
                "link" => vfs
                    .linkat(
                        &caller,
                        AT_FDCWD,
                        b"/m/f",
                        AT_FDCWD,
                        b"/m/new",
                        AtFlags::empty(),
                    )
                    .unwrap(),
                "truncate" => path.truncate(caller.cred, 0).unwrap(),
                "open" => {
                    let fd = vfs
                        .openat(&caller, AT_FDCWD, b"/m/f", READ | OpenFlags::O_TRUNC, 0)
                        .unwrap();
                    caller.files.close(fd).unwrap();
                }
                _ => unreachable!(),
            }
            let (merged, upper) = if op == "rename" {
                ("/m/new", "/u/new")
            } else {
                ("/m/f", "/u/f")
            };
            assert_eq!(world.stat("/l/f").unwrap().size, 5);
            let size = if matches!(op, "truncate" | "open") {
                0
            } else {
                5
            };
            assert_eq!(world.stat(upper).unwrap().size, size);
            if op != "truncate" {
                for name in [merged, upper] {
                    assert_eq!(
                        world.open(name, WRITE, 0),
                        Err(Errno::EAGAIN),
                        "{op} {name} peer={peer}"
                    );
                }
            }
            world.files.close(held).unwrap();
            let writer = world.open(upper, WRITE, 0).unwrap();
            world.files.close(writer).unwrap();
            assert_eq!(world.open("/l/f", WRITE, 0), Err(Errno::EAGAIN));
            world.files.close(direct).unwrap();
        }
    }
}

#[test]
fn a_layer_without_open_counts_uses_the_overlay_hook() {
    struct Lower;
    struct File;
    impl FileSystem for Lower {
        fn root(&self) -> Arc<dyn Inode> {
            Arc::new(Lower)
        }
        fn dev(&self) -> Dev {
            Dev::new(0, 830)
        }
        fn name(&self) -> &'static str {
            "lower"
        }
    }
    impl Inode for Lower {
        fn metadata(&self) -> Metadata {
            Metadata::kept_by_kernel(1, FileType::Directory, 0o755)
        }
        fn setattr(&self, _: &SetAttr) -> Result<()> {
            Err(Errno::EROFS)
        }
        fn lookup(&self, name: &[u8]) -> Result<Arc<dyn Inode>> {
            if name == b"f" {
                Ok(Arc::new(File))
            } else {
                Err(Errno::ENOENT)
            }
        }
    }
    impl Inode for File {
        fn metadata(&self) -> Metadata {
            Metadata::kept_by_kernel(2, FileType::Regular, 0o644)
        }
        fn setattr(&self, _: &SetAttr) -> Result<()> {
            Err(Errno::EROFS)
        }
    }
    let world = World::new();
    mkdirs(&world, &["/l", "/u", "/w", "/m"]);
    world
        .mounts
        .mount(
            &at(&world, "/l"),
            Arc::new(Lower),
            vfs::MountFlags::default(),
        )
        .unwrap();
    mount(&world, "/m", OPTIONS).unwrap();
    let fd = world.open("/m/f", READ, 0).unwrap();
    let path = at(&world, "/m/f");
    assert!(path.inode().backing().unwrap().usage().is_none());
    FileUsage::check_lease(path.inode(), false, read_lease).unwrap();
    assert_eq!(world.open("/m/f", WRITE, 0), Err(Errno::EAGAIN));
    world.files.close(fd).unwrap();
}
