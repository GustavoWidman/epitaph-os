//! Control groups and what comes between the two halves of a fork: it
//! counts its child in a group, makes it, and adds it to the group its
//! parent is in by then. The processes here never run, so each step
//! happens where a test puts it.

use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, Ordering};

use abi::{AtFlags, OpenFlags, WatchMask, AT_FDCWD};
use cgroup::{File, Id};
use vfs::{
    inotify::Instance, Caller, Cred, Dev, Errno, FdTable, FileSystem, FsContext, OpenFile, Path,
    Vfs,
};

use super::{check, sched::Join, Test, TestResult};
use crate::{
    cgroup::{
        files::{filesystem, Dir},
        with_tree,
    },
    dev,
    process::{self, init::orphan, membership::Birthplace, pid, Process},
    sched::Task,
};

pub(super) const TESTS: &[Test] = &[
    ("fork_meets_changes", fork_meets_changes),
    ("fork_into_a_group", fork_into_a_group),
    ("races", races),
];

type Result<T> = core::result::Result<T, &'static str>;

/// The hierarchy, as the root of a file tree of its own.
struct World {
    vfs: Vfs,
    fs: Arc<FsContext>,
    files: Arc<FdTable>,
    cred: Cred,
}

impl World {
    fn new() -> Result<Arc<World>> {
        let groups: Arc<dyn FileSystem> =
            filesystem(|| Dev::new(0, 98), b"").map_err(|_| "no hierarchy")?;
        let vfs = Vfs::new(groups, Arc::new(dev::Devices));
        Ok(Arc::new(World {
            fs: Arc::new(FsContext::new(vfs.root())),
            vfs,
            files: Arc::new(FdTable::new(0)),
            cred: Cred::root(),
        }))
    }

    fn caller(&self) -> Caller<'_> {
        Caller {
            fs: &self.fs,
            files: &self.files,
            cred: &self.cred,
        }
    }

    fn open(&self, path: &str, flags: OpenFlags) -> Result<Arc<OpenFile>> {
        self.vfs
            .open(&self.caller(), AT_FDCWD, path.as_bytes(), flags, 0)
            .map_err(|_| "cannot open a file of a group")
    }

    fn path(&self, path: &str) -> Result<Path> {
        self.vfs
            .lookup(&self.caller(), AT_FDCWD, path.as_bytes(), AtFlags::empty())
            .map_err(|_| "no such group")
    }

    fn create(&self, path: &str) -> Result<Id> {
        self.vfs
            .mkdirat(&self.caller(), AT_FDCWD, path.as_bytes(), 0o755)
            .map_err(|_| "cannot make a group")?;
        Dir::of(&self.path(path)?)
            .map(Dir::id)
            .ok_or("a group without a directory")
    }

    fn remove(&self, path: &str) -> core::result::Result<(), Errno> {
        let flags = AtFlags::AT_REMOVEDIR;
        self.vfs
            .unlinkat(&self.caller(), AT_FDCWD, path.as_bytes(), flags)
    }

    fn read(&self, path: &str) -> Result<String> {
        let mut text = alloc::vec![0; 4096];
        let read = self
            .open(path, OpenFlags::O_RDONLY)?
            .read(&mut text)
            .map_err(|_| "cannot read a file of a group")?;
        text.truncate(read);
        String::from_utf8(text).map_err(|_| "a file is not text")
    }

    fn write(&self, path: &str, text: &str) -> Result<()> {
        self.open(path, OpenFlags::O_WRONLY)?
            .write(text.as_bytes())
            .map(drop)
            .map_err(|_| "cannot write a file of a group")
    }

    /// Whether the group at `path` counts `pids` threads and says
    /// `events`.
    fn says(&self, path: &str, pids: u64, events: &str) -> Result<bool> {
        Ok(
            self.read(&format!("{path}/pids.current"))? == format!("{pids}\n")
                && self.read(&format!("{path}/cgroup.events"))? == events,
        )
    }
}

const EMPTY: &str = "populated 0\nfrozen 0\n";
const POPULATED: &str = "populated 1\nfrozen 0\n";

/// A process of one thread that never runs.
struct Still {
    process: Arc<Process>,
    task: Arc<Task>,
    number: pid::NewPid,
}

impl Still {
    /// One that is in no group and that nothing finds.
    fn new(world: &World) -> Result<Still> {
        let number = pid::allocate().map_err(|_| "no id is free")?;
        let (files, fs) = (world.files.clone(), world.fs.clone());
        let (process, task) = orphan(&number, files, fs, || {}).map_err(|_| "no kernel stack")?;
        Ok(Still {
            process,
            task,
            number,
        })
    }

    /// One that a fork of `parent` left in its group.
    fn child_of(parent: &Still, world: &World) -> Result<Still> {
        let place = parent.fork(None)?;
        let child = Still::new(world)?;
        place.add_process(parent.thread(), &child.process, &child.task);
        Ok(child)
    }

    fn thread(&self) -> &process::Thread {
        self.task.user().expect("a user task")
    }

    /// The first half of a fork, into the group that `into` has open if
    /// given.
    fn fork(&self, into: Option<&OpenFile>) -> Result<Birthplace> {
        Birthplace::reserve(self.thread(), into, false).map_err(|_| "the fork was refused")
    }

    fn group(&self) -> Id {
        self.process.membership().group()
    }

    fn move_to(&self, id: Id) {
        with_tree(|tree| self.process.move_to(tree, id));
    }

    /// Exits, and is reaped.
    fn end(self) {
        self.process.remove_thread(&self.task, self.thread());
        process::release(&self.process);
        drop(self.number);
    }
}

/// A process of the group at `path`, which it makes.
fn parent_in(world: &World, path: &str) -> Result<(Still, Id)> {
    let id = world.create(path)?;
    let directory = world.open(path, OpenFlags::O_DIRECTORY)?;
    let root = Still::new(world)?;
    let parent = Still::new(world)?;
    root.fork(Some(&directory))?
        .add_process(root.thread(), &parent.process, &parent.task);
    root.end();
    check(parent.group() == id, "a fork missed the group it named")?;
    Ok((parent, id))
}

/// A child is where its parent is when it joins, and shares what came over
/// the group since the fork began.
fn fork_meets_changes() -> TestResult {
    let world = World::new()?;
    world.write("/cgroup.subtree_control", "+pids")?;
    let (parent, a) = parent_in(&world, "/a")?;
    let b = world.create("/b")?;

    let place = parent.fork(None)?;
    check(world.says("/a", 2, POPULATED)?, "a fork is not counted")?;
    drop(place);
    check(world.says("/a", 1, POPULATED)?, "a failed fork stays")?;

    let place = parent.fork(None)?;
    parent.move_to(b);
    let child = Still::new(&world)?;
    place.add_process(parent.thread(), &child.process, &child.task);
    check(child.group() == b, "a child is not where its parent went")?;
    check(world.says("/a", 0, EMPTY)?, "the group left behind counts")?;
    check(world.says("/b", 2, POPULATED)?, "the new group miscounts")?;

    let place = child.fork(None)?;
    with_tree(|tree| {
        tree.write(b, File::Freeze, b"1")
            .map(|_| child.process.membership().freeze(tree))
    })
    .map_err(|_| "a group does not freeze")?;
    let grandchild = Still::new(&world)?;
    place.add_process(child.thread(), &grandchild.process, &grandchild.task);
    let freezing = grandchild.process.membership().freezing();
    check(freezing, "a child runs in a group that freezes")?;
    check(world.says("/b", 3, POPULATED)?, "a group froze by itself")?;

    let place = child.fork(None)?;
    child.process.membership().condemn(child.process.pid());
    let late = Still::new(&world)?;
    let killed = place.add_process(child.thread(), &late.process, &late.task);
    check(killed, "a child outlives the kill of its parent")?;

    for process in [late, grandchild, child] {
        process.end();
    }
    parent.move_to(a);
    parent.end();
    check(world.says("/b", 0, "populated 0\nfrozen 1\n")?, "b counts")?;
    for group in ["/a", "/b"] {
        world.remove(group).map_err(|_| "a group stays busy")?;
    }
    Ok(())
}

/// `CLONE_INTO_CGROUP` holds on to its group until the child is there, and
/// a kill of the group meanwhile reaches the child.
fn fork_into_a_group() -> TestResult {
    let world = World::new()?;
    let (parent, _) = parent_in(&world, "/a")?;
    let b = world.create("/b")?;
    let directory = world.open("/b", OpenFlags::O_DIRECTORY)?;

    let place = parent.fork(Some(&directory))?;
    check(
        world.remove("/b") == Err(Errno::EBUSY),
        "a group went while a fork was on its way there",
    )?;
    drop(place);

    let place = parent.fork(Some(&directory))?;
    with_tree(|tree| tree.write(b, File::Kill, b"1")).map_err(|_| "no kill")?;
    let child = Still::new(&world)?;
    let killed = place.add_process(parent.thread(), &child.process, &child.task);
    check(child.group() == b, "a child missed the group named")?;
    check(killed, "a child outlives the kill of its group")?;
    child.end();
    parent.end();
    for group in ["/a", "/b"] {
        world.remove(group).map_err(|_| "a group stays busy")?;
    }
    Ok(())
}

const FORKERS: usize = 2;
const FORKS: usize = 150;

/// Forks, exits, moves, freezes, reads and watches of the same two groups
/// on every CPU at once, which take the locks of the hierarchy, the
/// process table, the threads and the watches in every order there is.
/// Nothing is lost in the counts.
fn races() -> TestResult {
    let world = World::new()?;
    world.write("/cgroup.subtree_control", "+pids")?;
    let (first, a) = parent_in(&world, "/a")?;
    let b = world.create("/b")?;
    let mut parents = alloc::vec![first];
    for _ in 1..FORKERS {
        parents.push(Still::child_of(&parents[0], &world)?);
    }
    let parents = Arc::new(parents);
    let over = Arc::new(AtomicBool::new(false));
    let (forks, others) = (Join::new(), Join::new());
    for forker in 0..FORKERS {
        let (world, parents) = (world.clone(), parents.clone());
        forks.spawn(move || {
            for _ in 0..FORKS {
                Still::child_of(&parents[forker], &world)?.end();
            }
            Ok(())
        })?;
    }
    let disturb = |body: fn(&World, Id, Id) -> TestResult| {
        let (world, over) = (world.clone(), over.clone());
        others.spawn(move || {
            while !over.load(Ordering::Acquire) {
                body(&world, a, b)?;
                crate::sched::yield_now();
            }
            Ok(())
        })
    };
    disturb(|_, a, b| {
        for id in [b, a] {
            with_tree(|tree| {
                // Those that are exiting too.
                process::for_each(|process| {
                    if [a, b].contains(&process.membership().group()) {
                        process.move_to(tree, id);
                    }
                });
            });
        }
        Ok(())
    })?;
    disturb(|world, _, b| {
        for text in [&b"1"[..], b"0"] {
            with_tree(|tree| tree.write(b, File::Freeze, text).map(drop))
                .map_err(|_| "a group does not freeze")?;
            world.read("/b/cgroup.events")?;
            world.read("/a/cgroup.procs")?;
        }
        Ok(())
    })?;
    disturb(|world, _, _| {
        let instance = Instance::new(0, || {}).map_err(|_| "no instance")?;
        for path in ["/a", "/b", "/a/cgroup.events"] {
            instance
                .watch(&world.path(path)?, WatchMask::IN_ALL_EVENTS)
                .map_err(|_| "no watch")?;
        }
        world.read("/a/pids.current")?;
        Ok(())
    })?;
    let forked = forks.wait(FORKERS);
    over.store(true, Ordering::Release);
    others.wait(3)?;
    forked?;

    parents.iter().for_each(|parent| parent.move_to(a));
    let count = FORKERS as u64;
    check(world.says("/a", count, POPULATED)?, "a count is off")?;
    check(world.says("/b", 0, EMPTY)?, "an empty group counts")?;
    let parents: Vec<Still> = Arc::try_unwrap(parents)
        .map_err(|_| "a thread is left")
        .map(|parents| parents.into_iter().collect())?;
    parents.into_iter().for_each(Still::end);
    for group in ["/a", "/b"] {
        world.remove(group).map_err(|_| "a group stays busy")?;
    }
    Ok(())
}
