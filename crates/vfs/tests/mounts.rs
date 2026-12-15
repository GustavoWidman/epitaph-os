mod common;

use abi::{AtFlags, AT_FDCWD};
use common::*;
use vfs::{Dev, Errno, FsContext, MountFlags};

/// A root with `/mnt` holding a second tmpfs that has `/mnt/sub/file`.
fn mounted() -> World {
    let world = World::new();
    world.mkdir("/mnt").unwrap();
    world.write_file("/mnt/hidden", b"under the mount");
    world.write_file("/top", b"top");
    let at = world.lookup("/mnt").unwrap();
    world
        .vfs
        .mount(&at, world.tmpfs(2), MountFlags::default())
        .unwrap();
    world.mkdir("/mnt/sub").unwrap();
    world.write_file("/mnt/sub/file", b"in the mount");
    world
}

#[test]
fn a_mount_covers_its_directory() {
    let world = mounted();
    assert_eq!(world.stat("/mnt/hidden").err(), Some(Errno::ENOENT));
    assert_eq!(world.read_file("/mnt/sub/file").unwrap(), b"in the mount");
    assert_eq!(world.stat("/mnt").unwrap().dev, Dev::new(0, 2).encode());
    assert_eq!(world.stat("/top").unwrap().dev, Dev::new(0, 1).encode());
    assert_ne!(
        world.lookup("/mnt").unwrap().mount_id(),
        world.lookup("/").unwrap().mount_id()
    );
    assert_eq!(
        world.lookup("/mnt/sub/file").unwrap().statx().stx_mnt_id,
        world.lookup("/mnt").unwrap().mount_id()
    );
}

#[test]
fn dotdot_climbs_out_of_a_mount() {
    let world = mounted();
    assert_eq!(world.read_file("/mnt/../top").unwrap(), b"top");
    assert_eq!(world.read_file("/mnt/sub/../../top").unwrap(), b"top");
    world.chdir("/mnt").unwrap();
    assert_eq!(world.read_file("../top").unwrap(), b"top");
    assert_eq!(world.stat("..").unwrap().ino, world.stat("/").unwrap().ino);
}

#[test]
fn getcwd_names_paths_across_mounts() {
    let world = mounted();
    world.chdir("/mnt/sub").unwrap();
    assert_eq!(world.fs.getcwd().unwrap(), b"/mnt/sub");
    world.chdir("/").unwrap();
    assert_eq!(world.fs.getcwd().unwrap(), b"/");
    world.chdir("/mnt").unwrap();
    assert_eq!(world.fs.getcwd().unwrap(), b"/mnt");
}

#[test]
fn stacked_mounts_show_the_newest() {
    let world = mounted();
    let at = world.lookup("/mnt").unwrap();
    world
        .vfs
        .mount(&at, world.tmpfs(3), MountFlags::default())
        .unwrap();
    assert_eq!(world.stat("/mnt/sub").err(), Some(Errno::ENOENT));
    assert_eq!(world.stat("/mnt").unwrap().dev, Dev::new(0, 3).encode());
    assert_eq!(world.read_file("/mnt/../top").unwrap(), b"top");
}

#[test]
fn chroot_cannot_be_escaped_with_dotdot() {
    let world = World::new();
    world.mkdir("/jail").unwrap();
    world.mkdir("/jail/etc").unwrap();
    world.write_file("/jail/etc/passwd", b"inside");
    world.mkdir("/etc").unwrap();
    world.write_file("/etc/passwd", b"outside");
    world.symlink("/etc/passwd", "/jail/abs").unwrap();
    world
        .symlink("../../../etc/passwd", "/jail/etc/rel")
        .unwrap();

    let jail = world.lookup("/jail").unwrap();
    world.fs.chroot(&world.cred, jail).unwrap();
    world.chdir("/").unwrap();
    assert_eq!(world.read_file("/etc/passwd").unwrap(), b"inside");
    assert_eq!(world.read_file("../../etc/passwd").unwrap(), b"inside");
    assert_eq!(world.read_file("/../etc/passwd").unwrap(), b"inside");
    assert_eq!(world.read_file("/abs").unwrap(), b"inside");
    assert_eq!(world.read_file("/etc/rel").unwrap(), b"inside");
    assert_eq!(world.fs.getcwd().unwrap(), b"/");
    assert_eq!(world.stat("/..").unwrap().ino, world.stat("/").unwrap().ino);
}

#[test]
fn only_root_may_chroot() {
    let world = World::new();
    world.mkdir("/jail").unwrap();
    let jail = world.lookup("/jail").unwrap();
    assert_eq!(world.fs.chroot(&user(1000), jail), Err(Errno::EPERM));
}

#[test]
fn a_working_directory_outside_the_root_is_unreachable() {
    let world = World::new();
    world.mkdir("/jail").unwrap();
    world.mkdir("/out").unwrap();
    world.chdir("/out").unwrap();
    let jail = world.lookup("/jail").unwrap();
    world.fs.chroot(&world.cred, jail).unwrap();
    assert_eq!(world.fs.getcwd().unwrap(), b"(unreachable)/out");
}

#[test]
fn renames_and_links_do_not_cross_mounts() {
    let world = mounted();
    assert_eq!(world.rename("/top", "/mnt/top", 0), Err(Errno::EXDEV));
    assert_eq!(world.rename("/mnt/sub/file", "/file", 0), Err(Errno::EXDEV));
    assert_eq!(world.link("/top", "/mnt/top"), Err(Errno::EXDEV));
    assert_eq!(world.read_file("/top").unwrap(), b"top");
}

#[test]
fn a_mountpoint_is_busy() {
    let world = mounted();
    assert_eq!(world.rmdir("/mnt"), Err(Errno::EBUSY));
    assert_eq!(world.rename("/mnt", "/elsewhere", 0), Err(Errno::EBUSY));
}

#[test]
fn an_open_file_names_its_path() {
    let world = mounted();
    let fd = world.open("/mnt/sub/file", RDONLY, 0).unwrap();
    let file = world.file(fd);
    let root = world.fs.root();
    assert_eq!(file.path().unwrap().name_from(&root), b"/mnt/sub/file");
    world.rename("/mnt/sub", "/mnt/moved", 0).unwrap();
    assert_eq!(file.path().unwrap().name_from(&root), b"/mnt/moved/file");
    assert!(!file.path().unwrap().is_unlinked());
    world.unlink("/mnt/moved/file").unwrap();
    assert!(file.path().unwrap().is_unlinked());
}

#[test]
fn getcwd_follows_renames_and_fails_once_removed() {
    let world = World::new();
    world.mkdir("/a").unwrap();
    world.mkdir("/a/b").unwrap();
    world.chdir("/a/b").unwrap();
    world.rename("/a", "/c", 0).unwrap();
    assert_eq!(world.fs.getcwd().unwrap(), b"/c/b");
    world.rmdir("/c/b").unwrap();
    assert_eq!(world.fs.getcwd(), Err(Errno::ENOENT));
    // Creating in a removed working directory fails.
    assert_eq!(
        world.open("new", CREAT | WRONLY, 0o644).err(),
        Some(Errno::ENOENT)
    );
    assert_eq!(world.read_file("../../a").err(), Some(Errno::ENOENT));
}

#[test]
fn forked_contexts_are_independent_and_shared_ones_are_not() {
    let world = World::new();
    world.mkdir("/a").unwrap();
    let child = FsContext::new(world.vfs.root());
    let forked = world.fs.fork();
    let a = world.lookup("/a").unwrap();
    forked.chdir(&world.cred, a).unwrap();
    forked.set_umask(0o077);
    assert_eq!(world.fs.getcwd().unwrap(), b"/");
    assert_eq!(world.fs.umask(), 0o022);
    assert_eq!(forked.getcwd().unwrap(), b"/a");
    assert_eq!(child.getcwd().unwrap(), b"/");

    let file = world.lookup("/").unwrap();
    world.write_file("/f", b"");
    let f = world.lookup("/f").unwrap();
    assert_eq!(forked.chdir(&world.cred, f), Err(Errno::ENOTDIR));
    assert!(forked.chdir(&world.cred, file).is_ok());
}

#[test]
fn mounting_needs_a_directory() {
    let world = World::new();
    world.write_file("/f", b"");
    let f = world.lookup("/f").unwrap();
    assert_eq!(
        world
            .vfs
            .mount(&f, world.tmpfs(2), MountFlags::default())
            .err(),
        Some(Errno::ENOTDIR)
    );
    let lstat = world
        .vfs
        .lookup(
            &world.caller(),
            AT_FDCWD,
            b"/f",
            AtFlags::AT_SYMLINK_NOFOLLOW,
        )
        .unwrap();
    assert!(!lstat.is_dir());
}
