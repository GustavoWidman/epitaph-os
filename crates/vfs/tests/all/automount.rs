//! Mounts that have something mounted on them once somebody comes.

use crate::common;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use abi::{resolve::*, AtFlags, OpenFlags, Timespec, AT_FDCWD};
use common::*;
use cred::NsKind;
use vfs::tmpfs::Tmpfs;
use vfs::{
    Acls, DirEntry, Host, Metadata, NameLock, NewNode, NodeKind, Path, Result, SetAttr, Way,
};
use vfs::{Automount, Dev, Errno, FileSystem, Inode, MountFlags, MountNs, OpenChecks};

/// A directory that awaits visitors, or in which each name does.
struct Place {
    inode: Arc<dyn Inode>,
    is_shelf: bool,
    names: Mutex<BTreeMap<Vec<u8>, Arc<Place>>>,
}

impl Place {
    fn new(inode: Arc<dyn Inode>, is_shelf: bool) -> Arc<Place> {
        Arc::new(Place {
            inode,
            is_shelf,
            names: Mutex::default(),
        })
    }
}

impl Inode for Place {
    fn metadata(&self) -> Metadata {
        self.inode.metadata()
    }

    fn setattr(&self, attr: &SetAttr) -> Result<()> {
        self.inode.setattr(attr)
    }

    fn awaits_visitors(&self) -> bool {
        !self.is_shelf
    }

    fn lookup(&self, name: &[u8]) -> Result<Arc<dyn Inode>> {
        let names = self.names.lock().unwrap();
        Ok(names.get(name).ok_or(Errno::ENOENT)?.clone())
    }

    fn create(&self, name: &[u8], node: NewNode<'_>) -> Result<Arc<dyn Inode>> {
        let made = Place::new(self.inode.create(name, node)?, false);
        let mut names = self.names.lock().unwrap();
        names.insert(name.to_vec(), made.clone());
        Ok(made)
    }

    fn rmdir(&self, name: &[u8]) -> Result<()> {
        self.inode.rmdir(name)?;
        self.names.lock().unwrap().remove(name);
        Ok(())
    }

    fn readdir(&self, cookie: u64, emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> Result<()> {
        self.inode.readdir(cookie, emit)
    }
}

/// Mounts a tmpfs on its root for whoever asks, or does what it is told.
struct Trigger {
    under: Arc<Place>,
    names: NameLock,
    dev: Dev,
    mounts: Arc<MountNs>,
    root: Mutex<Option<Path>>,
    inside: Arc<Tmpfs>,
    is_lazy: AtomicBool,
    fails: Mutex<Option<Errno>>,
    arrived: AtomicUsize,
    asked: AtomicUsize,
}

impl Automount for Trigger {
    fn arrive(&self, root: &Path, wants: bool) -> Result<Way> {
        self.arrived.fetch_add(1, Ordering::Relaxed);
        if root.is_covered() {
            return Ok(Way::In);
        }
        if !wants {
            return Ok(Way::On);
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
        Ok(Way::In)
    }
}

impl FileSystem for Trigger {
    fn root(&self) -> Arc<dyn Inode> {
        self.under.clone()
    }

    fn name_lock(&self) -> Option<&NameLock> {
        Some(&self.names)
    }

    fn dev(&self) -> Dev {
        self.dev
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
        under: Place::new(world.tmpfs(2).root(), false),
        names: NameLock::new(),
        dev: Dev::new(0, 2),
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

/// Makes each name that is missing in its root, and mounts an empty tmpfs
/// there for whoever wants one.
struct Shelf {
    root: Arc<Place>,
    names: NameLock,
    mounts: Arc<MountNs>,
    /// Says "back" the first time that somebody comes to a name.
    turns_back: AtomicBool,
    makes_nothing: AtomicBool,
    missed: AtomicUsize,
    asked: AtomicUsize,
}

impl Automount for Shelf {
    fn arrive(&self, place: &Path, wants: bool) -> Result<Way> {
        if self.turns_back.swap(false, Ordering::Relaxed) {
            self.root.rmdir(&place.name())?;
            return Ok(Way::Back);
        }
        if place.is_covered() || !wants {
            return Ok(Way::On);
        }
        self.asked.fetch_add(1, Ordering::Relaxed);
        let inside = Tmpfs::new(Dev::new(0, 9), Arc::new(Clock), 0o755);
        self.mounts.mount(place, inside, MountFlags::default())?;
        Ok(Way::In)
    }

    fn makes_names(&self, dir: &Path) -> bool {
        dir.is_mount_root()
    }

    fn miss(&self, _: &Path, name: &[u8]) -> Result<()> {
        self.missed.fetch_add(1, Ordering::Relaxed);
        if self.makes_nothing.load(Ordering::Relaxed) {
            return Ok(());
        }
        self.root.create(name, directory()).map(drop)
    }
}

fn directory() -> NewNode<'static> {
    NewNode {
        kind: NodeKind::Directory,
        perm: 0o755,
        uid: 0,
        gid: 0,
        acls: Acls::default(),
    }
}

struct Clock;

impl Host for Clock {
    fn now(&self) -> Timespec {
        Timespec::default()
    }
}

impl FileSystem for Shelf {
    fn root(&self) -> Arc<dyn Inode> {
        self.root.clone()
    }

    fn name_lock(&self) -> Option<&NameLock> {
        Some(&self.names)
    }

    fn dev(&self) -> Dev {
        Dev::new(0, 8)
    }

    fn name(&self) -> &'static str {
        "shelf"
    }

    fn automount(&self) -> Option<&dyn Automount> {
        Some(self)
    }
}

impl Shelf {
    /// How many names were made, and how many mounts.
    fn count(&self) -> (usize, usize) {
        let [missed, asked] = [&self.missed, &self.asked].map(|it| it.load(Ordering::Relaxed));
        (missed, asked)
    }
}

/// A root with a shelf at `/shelf`.
fn shelved() -> (World, Arc<Shelf>) {
    let world = World::new();
    world.mkdir("/shelf").unwrap();
    let shelf = Arc::new(Shelf {
        root: Place::new(world.tmpfs(8).root(), true),
        names: NameLock::new(),
        mounts: world.mounts.clone(),
        turns_back: AtomicBool::new(false),
        makes_nothing: AtomicBool::new(false),
        missed: AtomicUsize::new(0),
        asked: AtomicUsize::new(0),
    });
    let at = world.lookup("/shelf").unwrap();
    let mounts = &world.mounts;
    mounts
        .mount(&at, shelf.clone(), MountFlags::default())
        .unwrap();
    (world, shelf)
}

#[test]
fn a_missing_name_is_made_for_who_looks() {
    let (world, shelf) = shelved();
    world.stat("/shelf").unwrap();
    assert_eq!(shelf.count(), (0, 0));
    world.lstat("/shelf/one").unwrap();
    assert_eq!(shelf.count(), (1, 0));
    world.stat("/shelf/one").unwrap();
    assert_eq!(shelf.count(), (1, 0));
    world.open("/shelf/one", RDONLY, 0).unwrap();
    assert_eq!(shelf.count(), (1, 1));
    world.write_file("/shelf/two/file", b"inside");
    assert_eq!(shelf.count(), (2, 2));
    // Nothing is made below, nor in what is mounted.
    assert_eq!(world.stat("/shelf/two/none").err(), Some(Errno::ENOENT));
    assert_eq!(world.stat("/none").err(), Some(Errno::ENOENT));
    assert_eq!(shelf.count(), (2, 2));
}

#[test]
fn who_makes_a_name_does_not_have_it_made() {
    let (world, shelf) = shelved();
    world.mkdir("/shelf/one").unwrap();
    assert_eq!(world.rmdir("/shelf/two").err(), Some(Errno::ENOENT));
    let _ = world.open("/shelf/three", CREAT | WRONLY, 0o644);
    assert_eq!(shelf.count(), (0, 0));
    // What is there is visited.
    let opened = world.open("/shelf/one", CREAT | WRONLY, 0o644);
    assert_eq!(opened.err(), Some(Errno::EISDIR));
    assert_eq!(shelf.count(), (0, 1));
}

#[test]
fn a_name_that_went_is_looked_up_again() {
    let (world, shelf) = shelved();
    world.mkdir("/shelf/one").unwrap();
    shelf.turns_back.store(true, Ordering::Relaxed);
    world.open("/shelf/one", RDONLY, 0).unwrap();
    assert_eq!(shelf.count(), (1, 1));
}

#[test]
fn a_name_that_never_comes_ends_like_a_ring_of_links() {
    let (world, shelf) = shelved();
    shelf.makes_nothing.store(true, Ordering::Relaxed);
    assert_eq!(world.stat("/shelf/one").err(), Some(Errno::ELOOP));
    assert_eq!(shelf.count(), (41, 0));
}

#[test]
fn rules_that_keep_a_walk_on_its_mount_make_no_name() {
    let (world, shelf) = shelved();
    let dir = world.open("/shelf", RDONLY, 0).unwrap();
    let checks = OpenChecks {
        resolve: RESOLVE_NO_XDEV,
        ..OpenChecks::default()
    };
    let caller = world.caller();
    let open = |name: &[u8]| world.vfs.open_within(&caller, dir, name, RDONLY, 0, checks);
    assert_eq!(open(b"one").err(), Some(Errno::EXDEV));
    world.mkdir("/shelf/one").unwrap();
    assert_eq!(open(b"one").err(), Some(Errno::EXDEV));
    assert_eq!(shelf.count(), (0, 0));

    let (world, _trigger) = waiting();
    let missing = open_within(&world, "/none", RESOLVE_NO_XDEV);
    assert_eq!(missing.err(), Some(Errno::ENOENT));
}

#[test]
fn a_directory_is_held_by_who_is_in_it() {
    let (world, shelf) = shelved();
    let made = shelf.root.create(b"top", directory()).unwrap();
    let made = made.create(b"a", directory()).unwrap();
    made.create(b"b", directory()).unwrap();
    let top = world.lookup("/shelf").unwrap().entry(b"top").unwrap();
    let a = top.entry(b"a").unwrap();
    // Its entries have it, and nobody is in it for that.
    let b = a.entry(b"b").unwrap();
    assert!(!top.is_held() && !a.is_held() && !b.is_held());
    let visitor = a.clone();
    assert!(!top.is_held() && a.is_held() && !b.is_held());
    drop(visitor);
    drop(b);
    assert!(!a.is_held());
    // What is mounted on it has it as well.
    let further = world.tmpfs(4);
    let flags = MountFlags::default();
    world.mounts.mount(&a, further, flags).unwrap();
    assert!(!top.is_held() && a.is_held());
    let further = a.above().unwrap();
    world.mounts.unmount(further, false).unwrap();
    assert!(!a.is_held());
}
