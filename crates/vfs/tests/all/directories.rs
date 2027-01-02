//! Changes of names in directories that others change too: each waits for no
//! more than it has to, and none for good.

use crate::common;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;

use abi::{AtFlags, Errno, AT_FDCWD};
use common::{
    sleep::{sleep_as_tasks_do, until, Killable, PATIENCE},
    user, World, RDONLY,
};
use vfs::{
    directories, Acls, Caller, Change, Dev, FileSystem, FileType, Inode, Metadata, MountFlags,
    NameLock, NewNode, NodeKind, RenameMode, Result, SetAttr, SleepyMutex, RENAME_EXCHANGE,
    RENAME_NOREPLACE,
};

/// A filesystem of a root and the directories `a` and `b` in it, with locks
/// of their own. What is made in `a` or `b`, or renamed, is so once somebody
/// says so.
struct Slow {
    root: Arc<Directory>,
    name_lock: NameLock,
}

#[derive(Default)]
struct Directory {
    below: Vec<(&'static [u8], Arc<Directory>)>,
    entries: SleepyMutex<()>,
    is_asked: AtomicBool,
    answers: AtomicBool,
    /// Whether [`Directory::lookup`] waits until somebody else holds what it
    /// found, and how often it did.
    is_contested: bool,
    contests: AtomicUsize,
    is_held: AtomicBool,
    is_ready: AtomicBool,
    leaving: AtomicUsize,
    /// How many references that nobody told of a directory in this one had as
    /// it lost its name.
    strangers: AtomicUsize,
}

impl Directory {
    fn loses(&self, name: &[u8]) {
        let mut below = self.below.iter();
        let Some((_, gone)) = below.find(|(there, _)| *there == name) else {
            return;
        };
        let known = 1 + gone.leaving.load(Ordering::SeqCst);
        let strangers = Arc::strong_count(gone) - known;
        self.strangers.store(strangers, Ordering::SeqCst);
    }
}

struct File;

impl FileSystem for Slow {
    fn root(&self) -> Arc<dyn Inode> {
        self.root.clone()
    }
    fn name_lock(&self) -> Option<&NameLock> {
        Some(&self.name_lock)
    }
    fn dev(&self) -> Dev {
        Dev::new(0, 7)
    }
    fn name(&self) -> &'static str {
        "slow"
    }
}

impl Inode for Directory {
    fn metadata(&self) -> Metadata {
        Metadata::kept_by_kernel(1, FileType::Directory, 0o777)
    }
    fn setattr(&self, _attr: &SetAttr) -> Result<()> {
        Err(Errno::EPERM)
    }
    fn entries(&self) -> Option<&SleepyMutex<()>> {
        Some(&self.entries)
    }
    fn lookup(&self, name: &[u8]) -> Result<Arc<dyn Inode>> {
        let found = self.below.iter().find(|(there, _)| *there == name);
        let found = found.ok_or(Errno::ENOENT)?.1.clone();
        if self.is_contested {
            self.is_held.store(false, Ordering::SeqCst);
            self.contests.fetch_add(1, Ordering::SeqCst);
            until(|| self.is_held.load(Ordering::SeqCst));
        }
        Ok(found)
    }
    fn create(&self, _name: &[u8], _node: NewNode<'_>) -> Result<Arc<dyn Inode>> {
        if self.below.is_empty() {
            self.is_asked.store(true, Ordering::SeqCst);
            until(|| self.answers.load(Ordering::SeqCst));
        }
        Ok(Arc::new(File))
    }
    fn leaving(&self) -> Option<&AtomicUsize> {
        Some(&self.leaving)
    }
    fn rmdir(&self, name: &[u8]) -> Result<()> {
        self.loses(name);
        Ok(())
    }
    fn rename(&self, _: &[u8], _: &Arc<dyn Inode>, name: &[u8], _: RenameMode) -> Result<()> {
        self.loses(name);
        self.is_asked.store(true, Ordering::SeqCst);
        until(|| self.answers.load(Ordering::SeqCst));
        Ok(())
    }
    fn ready_change(&self, _change: Change) -> Result<()> {
        self.is_ready.store(true, Ordering::SeqCst);
        Ok(())
    }
}

impl Inode for File {
    fn metadata(&self) -> Metadata {
        Metadata::kept_by_kernel(2, FileType::Regular, 0o666)
    }
    fn setattr(&self, _attr: &SetAttr) -> Result<()> {
        Err(Errno::EPERM)
    }
}

/// A world with a [`Slow`] at `/slow`, the root of that and its `b`.
fn slow(is_contested: bool) -> (Arc<World>, Arc<Directory>, Arc<Directory>) {
    sleep_as_tasks_do();
    let world = Arc::new(World::new());
    world.mkdir("/slow").unwrap();
    let b = Arc::new(Directory::default());
    let below: [(&'static [u8], _); 2] = [(b"a", Arc::default()), (b"b", b.clone())];
    let root = Arc::new(Directory {
        below: below.into(),
        is_contested,
        ..Directory::default()
    });
    let slow = Slow {
        root: root.clone(),
        name_lock: NameLock::new(),
    };
    let place = world.lookup("/slow").unwrap();
    let flags = MountFlags::default();
    world.mounts.mount(&place, Arc::new(slow), flags).unwrap();
    (world, root, b)
}

/// Runs `meanwhile` while a file is being made in `/slow/b`.
fn while_made(meanwhile: impl FnOnce(&Arc<World>)) {
    let (world, _, busy) = slow(false);
    let maker = {
        let world = world.clone();
        thread::spawn(move || world.mkdir("/slow/b/new"))
    };
    until(|| busy.is_asked.load(Ordering::SeqCst));
    meanwhile(&world);
    assert!(!maker.is_finished());
    busy.answers.store(true, Ordering::SeqCst);
    assert_eq!(maker.join().unwrap(), Ok(()));
}

/// A directory that gets a name meanwhile is waited for, and whoever does
/// keeps nobody from the directory it is in.
#[test]
fn who_waits_for_a_directory_holds_no_other() {
    let calls: [fn(&World) -> Result<()>; 2] = [
        |world| world.rmdir("/slow/b"),
        |world| world.rename("/slow/a", "/slow/b", 0),
    ];
    for call in calls {
        while_made(|world| {
            let waiter = {
                let world = world.clone();
                Killable::spawn(move || call(&world))
            };
            until(|| waiter.is_asleep());
            let (done, made) = mpsc::channel();
            {
                let world = world.clone();
                thread::spawn(move || done.send(world.mkdir("/slow/new")).unwrap());
            }
            let made = made.recv_timeout(PATIENCE);
            assert_eq!(made.expect("nobody holds the parent"), Ok(()));
            assert!(waiter.is_asleep());
            waiter.kill();
            assert_eq!(waiter.join(), Err(Errno::EINTR));
        });
    }
}

/// A user's file in a directory where everybody may remove their own gives
/// its name to one of root's, while the user waits for the directory.
#[test]
fn a_name_is_looked_at_once_nobody_else_changes_it() {
    let calls: [fn(&World, &Caller) -> Result<()>; 3] = [
        |world, user| {
            let flags = AtFlags::empty();
            world.vfs.unlinkat(user, AT_FDCWD, b"/dir/file", flags)
        },
        |world, user| {
            let (old, new) = (b"/dir/file", b"/dir/new");
            world.vfs.renameat2(user, AT_FDCWD, old, AT_FDCWD, new, 0)
        },
        |world, user| {
            let (old, new) = (b"/dir/other", b"/dir/file");
            world.vfs.renameat2(user, AT_FDCWD, old, AT_FDCWD, new, 0)
        },
    ];
    sleep_as_tasks_do();
    for call in calls {
        let world = Arc::new(World::new());
        let node = |uid, perm, kind| NewNode {
            kind,
            perm,
            uid,
            gid: uid,
            acls: Acls::default(),
        };
        let root = world.lookup("/").unwrap();
        let dir = node(0, 0o1777, NodeKind::Directory);
        let dir = root.inode().create(b"dir", dir).unwrap();
        for name in [b"file", &b"other"[..]] {
            dir.create(name, node(1000, 0o644, NodeKind::Regular))
                .unwrap();
        }
        let held = dir.entries().unwrap().lock();
        let waiter = {
            let world = world.clone();
            Killable::spawn(move || call(&world, &world.as_user(&user(1000))))
        };
        until(|| waiter.is_asleep());
        dir.unlink(b"file").unwrap();
        dir.create(b"file", node(0, 0o644, NodeKind::Regular))
            .unwrap();
        drop(held);
        assert_eq!(waiter.join(), Err(Errno::EPERM));
        assert_eq!(world.stat("/dir/file").unwrap().uid, 0);
    }
}

/// What takes long to ready is so before the turn to rename it comes, though
/// another file of the directory moves meanwhile.
#[test]
fn who_waits_to_rename_is_ready() {
    let (world, root, b) = slow(false);
    let rename = |old: &'static str, new: &'static str| {
        let world = world.clone();
        Killable::spawn(move || world.rename(old, new, 0))
    };
    let first = rename("/slow/a", "/slow/new-a");
    until(|| root.is_asked.load(Ordering::SeqCst));
    let second = rename("/slow/b", "/slow/new-b");
    until(|| b.is_ready.load(Ordering::SeqCst));
    until(|| second.is_asleep());
    root.answers.store(true, Ordering::SeqCst);
    assert_eq!((first.join(), second.join()), (Ok(()), Ok(())));
}

/// Somebody else has the directory each time it is looked up.
#[test]
fn who_finds_a_directory_busy_gets_it_in_the_end() {
    let (world, root, b) = slow(true);
    let remover = Killable::spawn(move || world.rmdir("/slow/b"));
    let mut contests = 0;
    while !remover.is_finished() {
        if root.contests.load(Ordering::SeqCst) == contests {
            thread::yield_now();
            continue;
        }
        contests += 1;
        assert!(contests < 100, "it tries forever");
        let held = b.entries.lock();
        root.is_held.store(true, Ordering::SeqCst);
        until(|| remover.is_asleep());
        drop(held);
    }
    assert_eq!(remover.join(), Ok(()));
}

/// Calls that each need directories the others hold, from both ends.
#[test]
fn nobody_waits_for_good() {
    const THREADS: usize = 4;
    const ROUNDS: usize = 20000;
    sleep_as_tasks_do();
    let world = Arc::new(World::new());
    for dir in ["/a", "/b", "/a/x", "/b/x", "/a/x/y"] {
        world.mkdir(dir).unwrap();
    }
    let calls: [fn(&World) -> Result<()>; 10] = [
        |world| world.rename("/a/x", "/b/x", 0),
        |world| world.rename("/b/x", "/a/x", 0),
        |world| world.rename("/a", "/b", RENAME_EXCHANGE),
        |world| world.rename("/a/x", "/b/x", RENAME_EXCHANGE),
        |world| world.rename("/a/x/y", "/b/y", RENAME_NOREPLACE),
        |world| world.rename("/b/y", "/a/x/y", 0),
        |world| world.rmdir("/a/x"),
        |world| world.rmdir("/a/x/y"),
        |world| world.mkdir("/a/x"),
        |world| world.mkdir("/a/x/y"),
    ];
    let ended = Arc::new(AtomicUsize::new(0));
    for thread in 0..THREADS {
        let (world, ended) = (world.clone(), ended.clone());
        thread::spawn(move || {
            for round in 0..ROUNDS {
                let _ = calls[(round * (2 * thread + 1) + round / 7) % calls.len()](&world);
            }
            ended.fetch_add(1, Ordering::SeqCst);
        });
    }
    until(|| ended.load(Ordering::SeqCst) == THREADS);
}

/// The names of a file in two directories come and go at the same time. Its
/// links and the room of its names stay right.
#[test]
fn names_in_two_directories_are_counted() {
    const ROUNDS: usize = 20000;
    sleep_as_tasks_do();
    let world = World::new();
    world.mkdir("/small").unwrap();
    let place = world.lookup("/small").unwrap();
    let flags = MountFlags::default();
    world.mounts.mount(&place, world.tmpfs(77), flags).unwrap();
    world.mkdir("/small/a").unwrap();
    world.mkdir("/small/b").unwrap();
    world.write_file("/small/file", b"");
    let free = || {
        let place = world.lookup("/small").unwrap();
        place.filesystem().stats().unwrap().free_files
    };
    let before = free();
    thread::scope(|scope| {
        for name in ["/small/a/file", "/small/b/file"] {
            let world = &world;
            scope.spawn(move || {
                for _ in 0..ROUNDS {
                    world.link("/small/file", name).unwrap();
                    world.unlink(name).unwrap();
                }
            });
        }
    });
    assert_eq!(world.stat("/small/file").unwrap().nlink, 1);
    assert_eq!(free(), before);
}

/// A file whose last name goes gets no other: one of the two calls fails.
#[test]
fn a_file_without_names_gets_none() {
    sleep_as_tasks_do();
    let world = World::new();
    for round in 0..5000 {
        world.write_file("/file", b"");
        let held = world.open("/file", RDONLY, 0).unwrap();
        let barrier = std::sync::Barrier::new(2);
        let link = || {
            barrier.wait();
            let flags = AtFlags::AT_EMPTY_PATH;
            let caller = world.caller();
            world
                .vfs
                .linkat(&caller, held, b"", AT_FDCWD, b"/dir/link", flags)
        };
        if round == 0 {
            world.mkdir("/dir").unwrap();
        }
        let linked = thread::scope(|scope| {
            let linked = scope.spawn(link);
            barrier.wait();
            world.unlink("/file").unwrap();
            linked.join().unwrap()
        });
        let links = world.file(held).path().unwrap().stat().nlink;
        match linked {
            Ok(()) => {
                assert_eq!(links, 1);
                world.unlink("/dir/link").unwrap();
            }
            Err(err) => assert_eq!((err, links), (Errno::ENOENT, 0)),
        }
        world.files.close(held).unwrap();
    }
}

/// A filesystem that frees a directory in the call that removes it can tell
/// the references of that call from those of others.
#[test]
fn a_directory_that_goes_knows_who_removes_it() {
    let below = [&b"a"[..], b"b"].map(|name| (name, Arc::default()));
    let root = Arc::new(Directory {
        below: below.to_vec(),
        answers: AtomicBool::new(true),
        ..Directory::default()
    });
    let fs = Slow {
        root: root.clone(),
        name_lock: NameLock::default(),
    };
    drop(below);
    let dir = fs.root();
    let [a, b] = [0, 1].map(|i| root.below[i].1.clone());
    let rename = |mode| {
        let places = ((&dir, &b"a"[..]), (&dir, &b"b"[..]));
        directories::rename(&fs, places.0, places.1, mode, |_, _| Ok(())).unwrap();
        root.strangers.swap(0, Ordering::SeqCst)
    };
    // The one that the test has.
    directories::rmdir(&fs, &dir, b"a", |_| Ok(())).unwrap();
    assert_eq!(root.strangers.swap(0, Ordering::SeqCst), 1);
    assert_eq!(rename(RenameMode::Replace), 1);
    // One that stays is not leaving.
    assert_eq!(rename(RenameMode::Exchange), 2);
    for directory in [a, b] {
        assert_eq!(directory.leaving.load(Ordering::SeqCst), 0);
    }
}
