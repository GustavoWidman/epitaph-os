//! How many dentries there are, and inodes that watches hold. All tests of a
//! process share the counts, so this one is alone.

mod common;

use abi::{FanFlags, FanMarkFlags, FanMask, WatchMask};
use common::World;
use vfs::dentries;
use vfs::notify::{held_inodes, Extent, Group, Instance};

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
}
