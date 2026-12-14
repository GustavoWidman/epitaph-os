mod common;

use std::sync::atomic::Ordering;

use abi::{OpenFlags, AT_FDCWD};
use common::*;
use vfs::{Errno, FdTable, Whence};

/// A world with `/null`, whose driver counts releases, and `/f`.
fn world() -> World {
    let world = World::new();
    world
        .vfs
        .mknodat(&world.caller(), AT_FDCWD, b"/null", 0o020666, NULL_DEV)
        .unwrap();
    world.write_file("/f", b"0123456789");
    world
}

fn releases(world: &World) -> usize {
    world.special.releases.load(Ordering::Relaxed)
}

#[test]
fn descriptors_are_allocated_lowest_first() {
    let world = world();
    let fds: Vec<_> = (0..4)
        .map(|_| world.open("/f", RDONLY, 0).unwrap())
        .collect();
    assert_eq!(fds, [0, 1, 2, 3]);
    world.files.close(1).unwrap();
    world.files.close(2).unwrap();
    assert_eq!(world.open("/f", RDONLY, 0), Ok(1));
    assert_eq!(world.open("/f", RDONLY, 0), Ok(2));
    assert_eq!(world.open("/f", RDONLY, 0), Ok(4));
    assert_eq!(world.files.close(9), Err(Errno::EBADF));
    assert_eq!(world.files.close(-1), Err(Errno::EBADF));
    assert_eq!(world.files.get(9).err(), Some(Errno::EBADF));
}

#[test]
fn freed_descriptors_below_the_open_ones_come_back_first() {
    let world = world();
    for fd in 0..8 {
        assert_eq!(world.open("/f", RDONLY, 0), Ok(fd));
    }
    assert_eq!(world.files.dup_min(0, 20, false), Ok(20));
    assert_eq!(
        world.open("/f", RDONLY, 0),
        Ok(8),
        "dup_min left 8..20 free"
    );
    world.files.close_range(2, 4, false).unwrap();
    assert_eq!(world.open("/f", RDONLY, 0), Ok(2));
    world.files.close(0).unwrap();
    assert_eq!(world.open("/f", RDONLY, 0), Ok(0));
    assert_eq!(world.open("/f", RDONLY, 0), Ok(3));
    assert_eq!(world.files.dup2(0, 5), Ok(5));
    world.files.set_cloexec(1, true).unwrap();
    world.files.close_on_exec();
    assert_eq!(world.open("/f", RDONLY, 0), Ok(1));
    assert_eq!(world.open("/f", RDONLY, 0), Ok(4));
    assert_eq!(world.open("/f", RDONLY, 0), Ok(9));
}

#[test]
fn dup_shares_the_open_file_description() {
    let world = world();
    let fd = world.open("/f", RDONLY, 0).unwrap();
    let copy = world.files.dup(fd).unwrap();
    assert_eq!(copy, fd + 1);
    let mut buf = [0; 4];
    world.file(fd).read(&mut buf).unwrap();
    assert_eq!(world.file(copy).seek(0, Whence::Cur), Ok(4));
    world.file(copy).set_status_flags(OpenFlags::O_NONBLOCK);
    assert!(world.file(fd).nonblocking());
    // The descriptor flag is per descriptor.
    world.files.set_cloexec(fd, true).unwrap();
    assert_eq!(world.files.cloexec(copy), Ok(false));
}

#[test]
fn dup2_semantics() {
    let world = world();
    let file = world.open("/f", RDONLY, 0).unwrap();
    let null = world.open("/null", RDWR, 0).unwrap();
    assert_eq!(world.files.dup2(file, file), Ok(file));
    assert_eq!(world.files.dup2(7, 7), Err(Errno::EBADF));
    assert_eq!(world.files.dup2(7, file), Err(Errno::EBADF));
    world.files.set_cloexec(null, true).unwrap();
    // Replacing a descriptor closes what it held.
    assert_eq!(world.files.dup2(file, null), Ok(null));
    assert_eq!(releases(&world), 1);
    assert_eq!(world.files.cloexec(null), Ok(false));
    assert_eq!(world.files.dup2(file, 100), Ok(100));
    assert_eq!(world.files.dup2(file, 1024), Err(Errno::EBADF));
    assert_eq!(world.files.dup2(file, -1), Err(Errno::EBADF));
    // A gap below a dup2 target stays free.
    assert_eq!(world.open("/f", RDONLY, 0), Ok(2));
}

#[test]
fn dup3_semantics() {
    let world = world();
    let fd = world.open("/f", RDONLY, 0).unwrap();
    assert_eq!(
        world.files.dup3(fd, fd, OpenFlags::empty()),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        world.files.dup3(fd, 5, OpenFlags::O_NONBLOCK),
        Err(Errno::EINVAL)
    );
    assert_eq!(world.files.dup3(fd, 5, OpenFlags::O_CLOEXEC), Ok(5));
    assert_eq!(world.files.cloexec(5), Ok(true));
    assert_eq!(
        world.files.dup3(9, 6, OpenFlags::empty()),
        Err(Errno::EBADF)
    );
}

#[test]
fn f_dupfd_takes_a_minimum() {
    let world = world();
    let fd = world.open("/f", RDONLY, 0).unwrap();
    assert_eq!(world.files.dup_min(fd, 10, false), Ok(10));
    assert_eq!(world.files.dup_min(fd, 10, true), Ok(11));
    assert_eq!(world.files.cloexec(11), Ok(true));
    assert_eq!(world.files.dup_min(fd, 0, false), Ok(1));
    assert_eq!(world.files.dup_min(fd, -1, false), Err(Errno::EINVAL));
    assert_eq!(world.files.dup_min(fd, 1024, false), Err(Errno::EINVAL));
}

#[test]
fn the_nofile_limit_caps_descriptors() {
    let world = world();
    world.files.set_limit(3);
    for fd in 0..3 {
        assert_eq!(world.open("/f", RDONLY, 0), Ok(fd));
    }
    assert_eq!(world.open("/f", RDONLY, 0), Err(Errno::EMFILE));
    assert_eq!(world.files.dup(0), Err(Errno::EMFILE));
    assert_eq!(world.files.dup_min(0, 2, false), Err(Errno::EMFILE));
    assert_eq!(world.files.limit(), 3);
}

#[test]
fn close_on_exec_closes_only_marked_descriptors() {
    let world = world();
    let kept = world.open("/null", RDONLY, 0).unwrap();
    let closed = world
        .open("/null", RDONLY | OpenFlags::O_CLOEXEC, 0)
        .unwrap();
    assert_eq!(world.files.cloexec(closed), Ok(true));
    world.files.close_on_exec();
    assert!(world.files.get(kept).is_ok());
    assert_eq!(world.files.get(closed).err(), Some(Errno::EBADF));
    assert_eq!(releases(&world), 1);
}

#[test]
fn a_forked_table_is_separate_but_shares_descriptions() {
    let world = world();
    let fd = world.open("/null", RDONLY, 0).unwrap();
    let file = world.open("/f", RDONLY, 0).unwrap();
    let child: FdTable = world.files.fork();
    child.close(fd).unwrap();
    assert!(world.files.get(fd).is_ok());
    assert_eq!(releases(&world), 0);
    child.get(file).unwrap().read(&mut [0; 3]).unwrap();
    assert_eq!(world.file(file).seek(0, Whence::Cur), Ok(3));
    assert_eq!(child.insert(world.file(file), false), Ok(fd));
    world.files.close(fd).unwrap();
    assert_eq!(releases(&world), 1);
}
