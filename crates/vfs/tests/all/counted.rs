//! How many dentries there are, and inodes that watches hold. All tests of a
//! process share the counts, so this one is alone.

use crate::common;

use abi::{FanFlags, FanMarkFlags, FanMask, WatchMask};
use common::{World, RDONLY};
use vfs::notify::{held_inodes, Extent, Group, Instance};
use vfs::{dentries, dentries_in_use};

#[test]
fn whatever_is_in_use_counts_until_it_is_let_go() {
    let world = World::new();
    world.mkdir("/dir").unwrap();
    world.write_file("/dir/file", b"");
    // The table of names holds some of its own.
    world.vfs.forget_dentries();
    let (names, inodes) = (dentries(), held_inodes());

    let path = world.lookup("/dir/file").unwrap();
    assert_eq!(dentries(), names + 2, "the file and its directory");
    let same = world.lookup("/dir/file").unwrap();
    assert_eq!(dentries(), names + 2, "a name that is there already");

    let instance = Instance::new(1, || {}).unwrap();
    let watch = instance.watch(&path, WatchMask::IN_ALL_EVENTS).unwrap();
    assert_eq!(held_inodes(), inodes + 1);
    instance.unwatch(watch).unwrap();
    assert_eq!(held_inodes(), inodes, "a watch that ended holds nothing");
    instance.watch(&path, WatchMask::IN_ALL_EVENTS).unwrap();
    drop(instance);
    assert_eq!(
        held_inodes(),
        inodes,
        "nor does one of an instance that is gone"
    );

    let group = Group::new(1, FanFlags(0), || {}).unwrap();
    let (whole, add) = (Extent::File, FanMarkFlags(0));
    group
        .mark(&path, whole, FanMask::FAN_OPEN, add, None)
        .unwrap();
    assert_eq!(held_inodes(), inodes + 1);
    drop(group);
    assert_eq!(held_inodes(), inodes, "nor does a mark of a group");

    drop((path, same));
    world.vfs.forget_dentries();
    assert_eq!(dentries(), names, "nobody uses a name any more");

    names_that_nobody_uses_could_go(&world);
}

/// A file that only the table of names has is not in use, and is while it is
/// open or mounted. Its directory counts as long as the table has it.
fn names_that_nobody_uses_could_go(world: &World) {
    world.write_file("/dir/other", b"");
    world.vfs.forget_dentries();
    let names = dentries();
    assert_eq!(dentries_in_use(), names, "the table is empty");

    drop(world.lookup("/dir/file").unwrap());
    assert_eq!(dentries(), names + 2, "the table keeps both");
    assert_eq!(dentries_in_use(), names + 1, "a file that nobody uses");
    let open = world.open("/dir/file", RDONLY, 0).unwrap();
    assert_eq!(dentries_in_use(), names + 2, "an open file");
    world.files.close(open).unwrap();
    assert_eq!(dentries_in_use(), names + 1, "a file that was closed");

    let [from, to] = ["/dir/file", "/dir/other"].map(|path| world.lookup(path).unwrap());
    world.mounts.bind(&from, &to, false).unwrap();
    drop((from, to));
    drop(world.lookup("/dir/file").unwrap());
    assert_eq!(dentries_in_use(), names + 3, "a mount of a file on another");

    world.vfs.forget_dentries();
    assert_eq!(dentries_in_use(), dentries(), "the table is empty again");
}
