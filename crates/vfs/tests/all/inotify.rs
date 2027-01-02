//! The watches of inotify: what they hear, when they end, what they count
//! and what they keep alive. `user::inotify` checks the events of each
//! operation against Linux.

use crate::common;
use crate::record;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use abi::{InotifyEvent, Pod, WatchMask};
use common::World;
use handover::parts::{Heard, Watcher, Watches};
use handover::{Record, Why};
use record::empty_record;
use vfs::notify::{self, Happened, Instance, LIMITS};
use vfs::{Errno, FileSystem, MountFlags};

const ALL: WatchMask = WatchMask::IN_ALL_EVENTS;

fn instance(user: u32) -> Instance {
    Instance::new(user, || {}).unwrap()
}

/// The events `instance` holds: watch, mask, cookie and name.
fn events(instance: &Instance) -> Vec<(i32, WatchMask, u32, String)> {
    let mut buf = [0; 4096];
    let mut events = Vec::new();
    while let Some(len) = instance.read(&mut buf) {
        let mut rest = &buf[..len.unwrap()];
        while !rest.is_empty() {
            let (head, tail) = rest.split_at(size_of::<InotifyEvent>());
            let head = InotifyEvent::read_from(head).unwrap();
            let (name, tail) = tail.split_at(head.len as usize);
            let name = String::from_utf8(name.to_vec()).unwrap();
            let name = name.trim_end_matches('\0').to_owned();
            events.push((head.wd, WatchMask(head.mask), head.cookie, name));
            rest = tail;
        }
    }
    events
}

fn masks(instance: &Instance) -> Vec<u32> {
    events(instance).iter().map(|event| event.1 .0).collect()
}

#[test]
fn a_file_goes_once_the_watches_on_it_heard_it_end() {
    let world = World::new();
    world.write_file("/file", b"data");
    let instance = instance(1);
    let path = world.lookup("/file").unwrap();
    let wd = instance.watch(&path, ALL).unwrap();
    let inode = Arc::downgrade(path.inode());
    world.unlink("/file").unwrap();
    assert_eq!(masks(&instance), [WatchMask::IN_ATTRIB.0]);
    assert!(inode.upgrade().is_some(), "the path holds the file");

    drop(path);
    let ended = [WatchMask::IN_DELETE_SELF.0, WatchMask::IN_IGNORED.0];
    assert_eq!(masks(&instance), ended);
    assert!(inode.upgrade().is_none(), "the watch kept the file");
    assert_eq!(instance.unwatch(wd), Err(Errno::EINVAL));
}

#[test]
fn a_watch_keeps_its_file_until_the_instance_goes() {
    let world = World::new();
    let tmpfs = world.tmpfs(9);
    let filesystem = Arc::downgrade(&tmpfs);
    world.mkdir("/mnt").unwrap();
    let at = world.lookup("/mnt").unwrap();
    world
        .mounts
        .mount(&at, tmpfs, MountFlags::default())
        .unwrap();
    world.write_file("/mnt/file", b"data");

    let (closed, open) = (instance(2), instance(2));
    let file = Arc::downgrade(world.lookup("/mnt/file").unwrap().inode());
    let watch = |instance: &Instance| {
        for name in ["/mnt", "/mnt/file"] {
            let path = world.lookup(name).unwrap();
            instance.watch(&path, WatchMask::IN_OPEN).unwrap();
        }
    };
    watch(&open);
    let holders = file.strong_count();
    watch(&closed);
    assert_eq!(file.strong_count(), holders + 1);
    drop(closed);
    assert_eq!(file.strong_count(), holders, "a closed instance held on");
    let root = world.lookup("/mnt").unwrap();
    world.mounts.unmount(root, false).unwrap();
    let mut heard = masks(&open);
    heard.sort_unstable();
    let (end, gone) = (WatchMask::IN_UNMOUNT, WatchMask::IN_IGNORED);
    let of_root = end | WatchMask::IN_ISDIR;
    assert_eq!(heard, [end.0, gone.0, gone.0, of_root.0]);
    assert!(file.upgrade().is_none(), "a watch kept the file");
    assert!(
        filesystem.upgrade().is_none(),
        "a watch kept the filesystem"
    );
}

#[test]
fn filesystems_come_once_for_all_watches_in_a_row() {
    let world = World::new();
    let tmpfs = world.tmpfs(9);
    let (first, second) = (world.lookup("/").unwrap().filesystem().dev(), tmpfs.dev());
    world.mkdir("/mnt").unwrap();
    let at = world.lookup("/mnt").unwrap();
    let mounted = world.mounts.mount(&at, tmpfs, MountFlags::default());
    mounted.unwrap();
    let instance = instance(3);
    let watch = |name: &str| {
        world.write_file(name, b"data");
        let path = world.lookup(name).unwrap();
        instance.watch(&path, WatchMask::IN_OPEN).unwrap();
    };
    let found = || {
        let mut found = Vec::new();
        let ended = instance.visit_filesystems(|own| {
            found.push(own.dev());
            Ok::<_, ()>(())
        });
        ended.unwrap();
        found
    };
    assert_eq!(found(), []);
    // More than are looked at in one turn, and once as many as in two.
    (0..32).for_each(|number| watch(&format!("/{number}")));
    assert_eq!(found(), [first]);
    (32..40).for_each(|number| watch(&format!("/{number}")));
    assert_eq!(found(), [first]);
    watch("/mnt/file");
    assert_eq!(found(), [first, second]);
    watch("/last");
    assert_eq!(found(), [first, second, first]);
    let mut asked = 0;
    let ended = instance.visit_filesystems(|_| {
        asked += 1;
        Err(asked)
    });
    assert_eq!(ended, Err(1));
}

#[test]
fn every_operation_wakes_a_reader_once() {
    let world = World::new();
    world.mkdir("/dir").unwrap();
    let woken = Arc::new(AtomicUsize::new(0));
    let count = woken.clone();
    let instance = Instance::new(3, move || {
        count.fetch_add(1, Ordering::Relaxed);
    })
    .unwrap();
    let dir = world.lookup("/dir").unwrap();
    instance.watch(&dir, WatchMask::IN_CREATE).unwrap();
    world.write_file("/dir/a", b"data");
    world.mkdir("/dir/b").unwrap();
    assert_eq!(woken.load(Ordering::Relaxed), 2);
    assert_eq!(instance.pending(), 2 * 32);
    let mut none = [0; 8];
    assert_eq!(instance.read(&mut none), Some(Err(Errno::EINVAL)));
    assert_eq!(events(&instance).len(), 2);
    assert_eq!(instance.pending(), 0);
}

#[test]
fn a_rename_gives_its_halves_a_cookie_of_their_own() {
    let world = World::new();
    world.write_file("/a", b"");
    world.write_file("/b", b"");
    let instance = instance(4);
    let moves = WatchMask::IN_MOVED_FROM | WatchMask::IN_MOVED_TO;
    let root = world.lookup("/").unwrap();
    instance.watch(&root, moves).unwrap();
    world.rename("/a", "/c", 0).unwrap();
    world.rename("/b", "/d", 0).unwrap();
    let events = events(&instance);
    let cookies: Vec<u32> = events.iter().map(|event| event.2).collect();
    assert_eq!(cookies.len(), 4);
    assert_eq!(cookies[0], cookies[1]);
    assert_eq!(cookies[2], cookies[3]);
    assert_ne!(cookies[0], cookies[2]);
    assert_ne!(cookies[0], 0);
}

#[test]
fn each_user_has_limits_of_its_own() {
    let limit = LIMITS.user_instances.load(Ordering::Relaxed);
    let mut instances: Vec<Instance> = (0..limit).map(|_| instance(6)).collect();
    let refused = Instance::new(6, || {}).err();
    assert_eq!(refused, Some(Errno::EMFILE));
    instance(7);
    instances.pop();
    instance(6);
}

#[test]
fn unread_events_take_a_bounded_share_of_memory() {
    let world = World::new();
    world.mkdir("/dir").unwrap();
    let dir = world.lookup("/dir").unwrap();
    let watching = |user| {
        let instance = instance(user);
        instance.watch(&dir, WatchMask::IN_CREATE).unwrap();
        instance
    };
    // The names differ, or the events would be one.
    let make = |events: usize| {
        for number in 0..events {
            let name = format!("{number:0255}");
            let created = WatchMask::IN_CREATE;
            notify::tell(created, || {
                Happened::in_directory(&**dir.inode(), name.as_bytes())
            });
        }
    };
    let queued = LIMITS.queued_events.load(Ordering::Relaxed) as usize;
    let event = size_of::<InotifyEvent>() + 256;
    let many: Vec<_> = (0..20).map(|_| watching(60)).collect();
    let other = watching(61);
    make(queued);
    assert_eq!(other.pending(), queued * event, "a limit of its own");
    let held = |instance: &Instance| instance.pending() / event;
    let all: usize = many.iter().map(held).sum();
    assert!(all < 20 * queued && all * 256 < 80 << 20, "{all} events");
    let late = watching(60);
    make(1000);
    assert!(late.pending() > 0, "the others left it nothing");
    let full = events(&many[0]);
    assert_eq!(full.last().unwrap().1, WatchMask::IN_Q_OVERFLOW);

    // What is read and what goes with its instance makes room.
    drop(many);
    events(&late);
    make(queued);
    assert_eq!(late.pending(), queued * event);
}

/// What `instance` leaves as the file 7, with all files of the filesystem 3.
fn left(instance: &Instance) -> (Watcher, Record) {
    let mut record = empty_record();
    let watcher = instance.recorded(7, |_, _| Ok(3), &mut record).unwrap();
    (watcher, record)
}

/// The same instance once more, from the record.
fn next(world: &World, (watcher, record): (Watcher, Record)) -> Instance {
    let next = Instance::go_on(&watcher, || {});
    let mounts = &world.mounts;
    for own in &record.watches {
        assert_eq!(own.file, 7);
        next.take_watches(own, &mut |filesystem, inode| {
            assert_eq!(filesystem, 3);
            let root = mounts.root();
            let names = ["/", "/dir", "/file", "/other"];
            let paths = names.iter().filter_map(|name| world.lookup(name).ok());
            let mut inodes = paths.map(|path| path.inode().clone());
            let inode = inodes.find(|at| at.metadata().ino == inode);
            Ok((root.filesystem().clone(), inode.ok_or(Why::Value("none"))?))
        })
        .unwrap();
    }
    let mut heard = record.heard.iter();
    heard.try_for_each(|own| next.take_events(own)).unwrap();
    next
}

fn fdinfo(instance: &Instance) -> String {
    let mut text = String::new();
    instance.fdinfo(&mut text).unwrap();
    text
}

#[test]
fn another_kernel_goes_on_with_an_instance() {
    let world = World::new();
    world.mkdir("/dir").unwrap();
    world.write_file("/file", b"data");
    world.write_file("/other", b"data");
    let instance = instance(21);
    let watch = |name, mask| {
        let path = world.lookup(name).unwrap();
        instance.watch(&path, mask).unwrap()
    };
    let gone = watch("/other", ALL);
    let dir = watch("/dir", ALL | WatchMask::IN_EXCL_UNLINK);
    let once = watch("/file", WatchMask::IN_ATTRIB | WatchMask::IN_ONESHOT);
    instance.unwatch(gone).unwrap();
    world.write_file("/dir/a", b"");
    world.rename("/dir/a", "/dir/b", 0).unwrap();
    let shown = fdinfo(&instance);
    let pending = instance.pending();

    let mut left = left(&instance);
    assert_eq!(left.0.last, once);
    // As if the last kernel had seen more renames than this one.
    const LATE: u32 = 1 << 30;
    let events_left = left.1.heard.iter_mut().flat_map(|own| &mut own.events);
    let renames = events_left.filter(|event| event.cookie != 0);
    renames.for_each(|event| event.cookie += LATE);
    let mut heard = events(&instance);
    let renames = heard.iter_mut().filter(|event| event.2 != 0);
    renames.for_each(|event| event.2 += LATE);
    drop(instance);
    let next = next(&world, left);
    assert_eq!(fdinfo(&next), shown);
    assert_eq!(next.pending(), pending);
    assert_eq!(events(&next), heard);
    assert_eq!(next.pending(), 0);

    // It hears as before, a descriptor is not given out twice, and a watch for
    // one event ends with that.
    world.write_file("/dir/c", b"");
    assert!(events(&next).iter().all(|event| event.0 == dir));
    world
        .lookup("/file")
        .unwrap()
        .chmod(&world.cred, 0o600)
        .unwrap();
    let ends = [WatchMask::IN_ATTRIB.0, WatchMask::IN_IGNORED.0];
    assert_eq!(masks(&next), ends);
    let other = world.lookup("/other").unwrap();
    assert_eq!(next.watch(&other, ALL), Ok(once + 1));
    // A rename from here on has a cookie of its own.
    let cookies = heard.iter().map(|event| event.2);
    let last = cookies.max().unwrap();
    assert!(last > LATE);
    world.rename("/dir/b", "/dir/d", 0).unwrap();
    assert!(events(&next).iter().all(|event| event.2 > last));
}

/// The event that says that some were dropped is there once until somebody
/// reads it, under whichever kernel.
#[test]
fn an_instance_that_overflowed_goes_on_with_that() {
    let world = World::new();
    world.mkdir("/dir").unwrap();
    let instance = instance(22);
    let dir = world.lookup("/dir").unwrap();
    let wd = instance.watch(&dir, WatchMask::IN_CREATE).unwrap();
    let mut left = left(&instance);
    left.0.limit = 2;
    let small = next(&world, left);
    let create = |names: &[&str]| {
        for name in names {
            world.write_file(&format!("/dir/{name}"), b"");
        }
    };
    create(&["a", "b", "c", "d"]);
    let next = next(&world, self::left(&small));
    drop(small);
    create(&["e"]);
    let (made, lost) = (WatchMask::IN_CREATE, WatchMask::IN_Q_OVERFLOW);
    let event = |wd, mask, name: &str| (wd, mask, 0, name.to_owned());
    let first = [
        event(wd, made, "a"),
        event(wd, made, "b"),
        event(-1, lost, ""),
    ];
    assert_eq!(events(&next), first);
    create(&["f", "g", "h"]);
    let more = [
        event(wd, made, "f"),
        event(wd, made, "g"),
        event(-1, lost, ""),
    ];
    assert_eq!(events(&next), more);
}

/// A section has a most of bytes.
#[test]
fn many_watches_and_events_go_to_several_sections() {
    let world = World::new();
    let instance = instance(24);
    LIMITS.user_watches.fetch_max(1 << 20, Ordering::Relaxed);
    let root = world.lookup("/").unwrap();
    instance.watch(&root, WatchMask::IN_CREATE).unwrap();
    for at in 0..Watches::MOST {
        let name = format!("/{at}");
        world.write_file(&name, b"");
        let file = world.lookup(&name).unwrap();
        instance.watch(&file, WatchMask::IN_ATTRIB).unwrap();
    }
    let (_, record) = left(&instance);
    let watches: Vec<usize> = record.watches.iter().map(|own| own.watches.len()).collect();
    assert_eq!(watches, [Watches::MOST, 1]);
    let events = record.heard.iter().map(|own| own.events.len());
    assert!(events.clone().all(|len| len <= Heard::MOST));
    let event = size_of::<InotifyEvent>() + 16;
    assert_eq!(events.sum::<usize>(), instance.pending().div_ceil(event));
}

/// Nothing of an instance is left out in silence.
#[test]
fn a_watch_on_what_is_gone_is_refused() {
    let world = World::new();
    let instance = instance(25);
    world.write_file("/file", b"");
    let file = world.lookup("/file").unwrap();
    let watch = instance.watch(&file, WatchMask::IN_ATTRIB).unwrap();
    let (watcher, record) = left(&instance);
    let next = Instance::go_on(&watcher, || {});
    let mut file_of = |_, _| Ok((world.tmpfs(77) as _, file.inode().clone()));
    next.take_watches(&record.watches[0], &mut file_of).unwrap();
    let recorded = next.recorded(7, |_, _| Ok(3), &mut empty_record());
    assert_eq!(recorded.err(), Some(Why::Value("its filesystem is gone")));
    next.unwatch(watch).unwrap();
    assert!(next.recorded(7, |_, _| Ok(3), &mut empty_record()).is_ok());
}

/// More than are looked at in one go, and more than a user may have.
#[test]
fn as_many_watches_go_on_as_there_were() {
    let world = World::new();
    let instance = instance(23);
    let names: Vec<String> = (0..200).map(|at| format!("/{at}")).collect();
    for name in &names {
        world.write_file(name, b"");
        let file = world.lookup(name).unwrap();
        instance.watch(&file, WatchMask::IN_ATTRIB).unwrap();
    }
    let (watcher, record) = left(&instance);
    let [own] = &record.watches[..] else {
        panic!("one instance has one section");
    };
    let descriptors = own.watches.iter().map(|watch| watch.descriptor);
    assert!(descriptors.eq(1..=200));
    let next = Instance::go_on(&watcher, || {});
    let root = world.mounts.root();
    let inode = |ino| {
        let mut paths = names.iter().map(|name| world.lookup(name).unwrap());
        let path = paths.find(|path| path.metadata().ino == ino);
        path.unwrap().inode().clone()
    };
    let take = |own: &Watches| {
        next.take_watches(own, &mut |_, ino| {
            Ok((root.filesystem().clone(), inode(ino)))
        })
    };
    take(own).unwrap();
    assert_eq!(fdinfo(&next), fdinfo(&instance));
    let mut twice = own.clone();
    twice.watches.truncate(1);
    twice.watches[0].descriptor = 300;
    assert_eq!(take(&twice), Err(Why::Value("two watches on one file")));
}
