//! The watches of inotify: what they hear, when they end, what they count
//! and what they keep alive. `user::inotify` checks the events of each
//! operation against Linux.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use abi::{InotifyEvent, Pod, WatchMask};
use common::World;
use vfs::notify::{self, Happened, Instance, LIMITS};
use vfs::{Errno, MountFlags};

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
