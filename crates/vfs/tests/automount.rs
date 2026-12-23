//! Mounts that have something mounted on them once somebody comes.

mod common;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use abi::{resolve::*, AtFlags, OpenFlags, AT_FDCWD};
use common::*;
use cred::NsKind;
use vfs::tmpfs::Tmpfs;
use vfs::{Automount, Dev, Errno, FileSystem, Inode, MountFlags, MountNs, NameLock, OpenChecks};
use vfs::{Path, Result};

/// Mounts a tmpfs on its root for whoever asks, or does what it is told.
struct Trigger {
    under: Arc<Tmpfs>,
    mounts: Arc<MountNs>,
    root: Mutex<Option<Path>>,
    inside: Arc<Tmpfs>,
    is_lazy: AtomicBool,
    fails: Mutex<Option<Errno>>,
    arrived: AtomicUsize,
    asked: AtomicUsize,
}

impl Automount for Trigger {
    fn arrive(&self, root: &Path, wants: bool) -> Result<bool> {
        self.arrived.fetch_add(1, Ordering::Relaxed);
        if root.is_covered() {
            return Ok(false);
        }
        if !wants {
            return Ok(true);
        }
        self.asked.fetch_add(1, Ordering::Relaxed);
        if let Some(err) = *self.fails.lock().unwrap() {
            return Err(err);
        }
        if !self.is_lazy.load(Ordering::Relaxed) {
            let root = self.root.lock().unwrap().clone().unwrap();
            self.mounts
                .mount(&root, self.inside.clone(), MountFlags::default())?;
        }
        Ok(false)
    }
}

impl FileSystem for Trigger {
    fn root(&self) -> Arc<dyn Inode> {
        self.under.root()
    }

    fn name_lock(&self) -> Option<&NameLock> {
        self.under.name_lock()
    }

    fn dev(&self) -> Dev {
        self.under.dev()
    }

    fn name(&self) -> &'static str {
        "trigger"
    }

    fn automount(&self) -> Option<&dyn Automount> {
        Some(self)
    }
}

impl Trigger {
    fn asked(&self) -> usize {
        self.asked.load(Ordering::Relaxed)
    }

    /// Whether the call had something mounted. Takes it away again.
    fn is_asked_by<T>(&self, call: impl FnOnce() -> T) -> bool {
        let before = self.asked();
        drop(call());
        let root = self.root.lock().unwrap().clone().unwrap();
        if root.is_covered() {
            self.mounts.unmount(root, true).unwrap();
        }
        self.asked() > before
    }
}

/// A root with a trigger at `/auto`, for a tmpfs that holds `file` and `dir`.
fn waiting() -> (World, Arc<Trigger>) {
    let world = World::new();
    world.mkdir("/auto").unwrap();
    world.symlink("/auto", "/link").unwrap();
    world.symlink("auto/dir", "/deep").unwrap();
    let at = world.lookup("/auto").unwrap();
    let inside = world.tmpfs(3);
    world
        .mounts
        .mount(&at, inside.clone(), MountFlags::default())
        .unwrap();
    world.write_file("/auto/file", b"inside");
    world.mkdir("/auto/dir").unwrap();
    let top = world.lookup("/auto").unwrap();
    world.mounts.unmount(top, false).unwrap();

    let trigger = Arc::new(Trigger {
        under: world.tmpfs(2),
        mounts: world.mounts.clone(),
        root: Mutex::default(),
        inside,
        is_lazy: AtomicBool::new(false),
        fails: Mutex::default(),
        arrived: AtomicUsize::new(0),
        asked: AtomicUsize::new(0),
    });
    world
        .mounts
        .mount(&at, trigger.clone(), MountFlags::default())
        .unwrap();
    let root = world.lookup("/auto").unwrap();
    assert_eq!(root.stat().dev, Dev::new(0, 2).encode());
    *trigger.root.lock().unwrap() = Some(root);
    assert_eq!(trigger.asked(), 0);
    (world, trigger)
}

fn visit(world: &World, path: &str, flags: AtFlags) -> Result<Path> {
    world
        .vfs
        .visit(&world.caller(), AT_FDCWD, path.as_bytes(), flags)
}

fn open_within(world: &World, path: &str, rules: u64) -> Result<()> {
    let checks = OpenChecks {
        resolve: rules,
        ..OpenChecks::default()
    };
    let caller = world.caller();
    let opened = world
        .vfs
        .open_within(&caller, AT_FDCWD, path.as_bytes(), RDONLY, 0, checks);
    opened.map(drop)
}

#[test]
fn a_name_below_has_it_mounted_once() {
    let (world, trigger) = waiting();
    assert_eq!(world.read_file("/auto/file").unwrap(), b"inside");
    assert_eq!(world.stat("/auto").unwrap().dev, Dev::new(0, 3).encode());
    world.stat("/auto/dir").unwrap();
    assert_eq!(world.list("/auto"), [".", "..", "file", "dir"]);
    assert_eq!(trigger.asked(), 1);
}

#[test]
fn every_way_through_has_it_mounted() {
    let (world, trigger) = waiting();
    for path in ["/auto/file", "/auto/.", "/auto/", "/link/file", "/deep"] {
        // The table of names knows none of the way, and then some.
        for _ in 0..3 {
            assert!(trigger.is_asked_by(|| world.stat(path).unwrap()), "{path}");
        }
    }
    assert!(trigger.is_asked_by(|| world.mkdir("/auto/new").unwrap()));
    assert!(trigger.is_asked_by(|| world.stat("/auto/..").unwrap()));
}

#[test]
fn a_look_at_the_mount_itself_does_not() {
    let (world, trigger) = waiting();
    for path in ["/auto", "/link"] {
        for _ in 0..3 {
            assert!(!trigger.is_asked_by(|| world.stat(path).unwrap()), "{path}");
            assert!(!trigger.is_asked_by(|| world.lstat(path).unwrap()));
        }
    }
    let path = OpenFlags::O_PATH;
    assert!(!trigger.is_asked_by(|| world.open("/auto", path, 0).unwrap()));
    assert!(!trigger.is_asked_by(|| world.open("/auto", path | OpenFlags::O_NOFOLLOW, 0)));
    world.chdir("/auto").unwrap();
    assert!(!trigger.is_asked_by(|| world.stat(".").unwrap()));
}

#[test]
fn a_visit_or_an_open_does() {
    let (world, trigger) = waiting();
    let directory = OpenFlags::O_DIRECTORY;
    for path in ["/auto", "/link"] {
        for _ in 0..3 {
            let empty = AtFlags::empty();
            assert!(trigger.is_asked_by(|| visit(&world, path, empty).unwrap()));
            assert!(trigger.is_asked_by(|| world.open(path, RDONLY, 0).unwrap()));
            assert!(trigger.is_asked_by(|| world.open(path, OpenFlags::O_PATH | directory, 0)));
        }
    }
    let creates = CREAT | WRONLY;
    assert!(trigger.is_asked_by(|| world.open("/auto", creates, 0o644)));
    let nofollow = AtFlags::AT_SYMLINK_NOFOLLOW;
    assert!(trigger.is_asked_by(|| visit(&world, "/auto", nofollow).unwrap()));
    assert!(!trigger.is_asked_by(|| visit(&world, "/link", nofollow).unwrap()));
}

/// Such a call may hold locks, and must not wait for anybody.
#[test]
fn a_change_of_the_name_does_not_arrive() {
    let (world, trigger) = waiting();
    world.write_file("/other", b"");
    let before = trigger.arrived.load(Ordering::Relaxed);
    assert_eq!(world.mkdir("/auto").err(), Some(Errno::EEXIST));
    assert_eq!(world.rmdir("/auto").err(), Some(Errno::EBUSY));
    assert_eq!(world.rename("/auto", "/new", 0).err(), Some(Errno::EBUSY));
    assert!(world.rename("/other", "/auto", 0).is_err());
    assert_eq!(world.link("/other", "/auto").err(), Some(Errno::EEXIST));
    assert_eq!(trigger.arrived.load(Ordering::Relaxed), before);
}

#[test]
fn an_error_ends_the_walk() {
    let (world, trigger) = waiting();
    *trigger.fails.lock().unwrap() = Some(Errno::ENODEV);
    assert_eq!(world.stat("/auto/file").err(), Some(Errno::ENODEV));
    assert_eq!(world.open("/auto", RDONLY, 0).err(), Some(Errno::ENODEV));
    world.stat("/auto").unwrap();
    assert_eq!(trigger.asked(), 2);
}

#[test]
fn asking_in_vain_ends_like_a_ring_of_links() {
    let (world, trigger) = waiting();
    trigger.is_lazy.store(true, Ordering::Relaxed);
    assert_eq!(world.stat("/auto/file").err(), Some(Errno::ELOOP));
    assert_eq!(trigger.asked(), 41);
}

#[test]
fn rules_that_keep_a_walk_on_its_mount_ask_nobody() {
    let (world, trigger) = waiting();
    for path in ["/auto/file", "/auto"] {
        let opened = open_within(&world, path, RESOLVE_NO_XDEV);
        assert_eq!(opened.err(), Some(Errno::EXDEV));
    }
    assert_eq!(trigger.asked(), 0);
    assert_eq!(
        open_within(&world, "/auto/file", RESOLVE_BENEATH).err(),
        Some(Errno::EXDEV)
    );
    assert!(trigger.is_asked_by(|| open_within(&world, "auto/file", RESOLVE_BENEATH).unwrap()));
    assert!(trigger.is_asked_by(|| open_within(&world, "/link/file", RESOLVE_IN_ROOT).unwrap()));
}

#[test]
fn a_mount_is_used_while_somebody_is_in_it() {
    let (world, trigger) = waiting();
    let root = trigger.root.lock().unwrap().clone().unwrap();
    assert!(!root.is_covered() && !root.is_used_above());

    let file = world.open("/auto/file", RDONLY, 0).unwrap();
    assert!(root.is_covered() && root.is_used_above());
    world.files.close(file).unwrap();
    assert!(!root.is_used_above());

    // Something mounted further in is in use, or not.
    let dir = world.lookup("/auto/dir").unwrap();
    let further = world.tmpfs(4);
    world
        .mounts
        .mount(&dir, further, MountFlags::default())
        .unwrap();
    drop(dir);
    assert!(!root.is_used_above());
    world.chdir("/auto/dir").unwrap();
    assert!(root.is_used_above());
    world.chdir("/").unwrap();
    assert!(!root.is_used_above());
}

#[test]
fn a_copy_of_the_namespace_asks_and_uses_too() {
    let (world, trigger) = waiting();
    let top = world.lookup("/").unwrap();
    let shared = vfs::Propagation::Shared;
    world.mounts.set_propagation(&top, shared, true).unwrap();
    let owner = world.cred.user_ns.clone();
    let counted = owner.count(NsKind::Mount, 0).unwrap();
    let fs = world.fs.fork();
    let _copy = world.mounts.copy(owner, 99, counted, &fs);
    let caller = vfs::Caller {
        fs: &fs,
        ..world.caller()
    };
    let there = |path: &str| {
        world
            .vfs
            .lookup(&caller, AT_FDCWD, path.as_bytes(), AtFlags::empty())
    };
    there("/auto/file").unwrap();
    assert_eq!(trigger.asked(), 1);
    // It was mounted for both.
    world.stat("/auto/file").unwrap();
    assert_eq!(trigger.asked(), 1);

    let root = trigger.root.lock().unwrap().clone().unwrap();
    assert!(!root.is_used_above());
    let inside = there("/auto/dir").unwrap();
    assert!(root.is_used_above());
    drop(inside);
    assert!(!root.is_used_above());
}
