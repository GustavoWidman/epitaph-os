//! Control groups and what comes between the two halves of a fork: it
//! counts its child in a group, makes it, and adds it to the group its
//! parent is in by then. The processes here never run, so each step
//! happens where a test puts it.

use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use ::cgroup::{
    memory::{Kind, PLACES},
    Effect, File, Id, ROOT,
};
use abi::{AtFlags, OpenFlags, WatchMask, AT_FDCWD};
use cred::UserNs;
use vfs::{
    inotify::Instance, Caller, Cred, Dev, Errno, FdTable, FileSystem, FsContext, OpenFile, Path,
    Vfs,
};

use super::{check, sched::Join, Test, TestResult};
use crate::{
    cgroup::{
        self,
        files::{filesystem, Dir},
        memory, with_tree,
    },
    dev,
    mm::{self, frame, user::AddressSpace, PAGE_SIZE},
    namespace::{CgroupNs, Namespaces},
    percpu::{self, CpuSet},
    process::{self, init::orphan, membership::Birthplace, pid, Mm, Process},
    sched::Task,
    sync::IrqSpinLock,
};

pub(super) const TESTS: &[Test] = &[
    ("fork_meets_changes", fork_meets_changes),
    ("fork_into_a_group", fork_into_a_group),
    ("forks_out_of_memory", forks_out_of_memory),
    ("races", races),
    ("memory_races", memory_races),
    ("object_races", object_races),
    ("objects_outlive_groups", objects_outlive_groups),
    ("bytes_make_room", bytes_make_room),
];

type Result<T> = core::result::Result<T, &'static str>;

/// The hierarchy, as the root of a file tree of its own.
struct World {
    vfs: Vfs,
    fs: Arc<FsContext>,
    files: Arc<FdTable>,
    cred: Arc<Cred>,
}

impl World {
    fn new() -> Result<Arc<World>> {
        let groups: Arc<dyn FileSystem> = filesystem(|| Dev::new(0, 98), b"", &CgroupNs::initial())
            .map_err(|_| "no hierarchy")?;
        let vfs = Vfs::new(groups, Arc::new(dev::Devices));
        Ok(Arc::new(World {
            fs: Arc::new(FsContext::new(vfs.root())),
            vfs,
            files: Arc::new(FdTable::new(0)),
            cred: Arc::new(Cred::root()),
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

    /// Writes `change` to the `cgroup.subtree_control` of group `id`, which
    /// takes a user thread otherwise.
    fn control(&self, id: Id, change: &[u8]) -> TestResult {
        with_tree(|tree| match tree.write(id, File::SubtreeControl, change)? {
            Effect::Control(enabled, disabled) => {
                cgroup::control(tree, id, (enabled, disabled), &self.cred);
                Ok(())
            }
            _ => Err(Errno::EINVAL),
        })
        .map_err(|_| "the controller stays as it is")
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
        Still::with(world, None)
    }

    /// The same, in the address space `mm`.
    fn with(world: &World, mm: Option<Arc<Mm>>) -> Result<Still> {
        let number = pid::allocate().map_err(|_| "no id is free")?;
        let (files, fs) = (world.files.clone(), world.fs.clone());
        let namespaces = Namespaces::initial(world.vfs.mounts().clone());
        let (process, task) = orphan(&number, mm, files, fs, namespaces, || crate::sched::exit)
            .map_err(|_| "no kernel stack")?;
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

    /// Exits, and is reaped. The scheduler lets go of one that a signal woke
    /// with interrupts masked, so the last places of the thread wait for that.
    fn end(self) {
        self.process.remove_thread(&self.task, self.thread(), false);
        while Arc::strong_count(&self.task) > 1 {
            crate::sched::yield_now();
        }
        process::release(&self.process);
        drop(self.number);
    }
}

/// A process of the group at `path`, which it makes.
fn parent_in(world: &World, path: &str) -> Result<(Still, Id)> {
    let id = world.create(path)?;
    let parent = process_in(world, path, None)?;
    check(parent.group() == id, "a fork missed the group it named")?;
    Ok((parent, id))
}

/// A process of the group at `path`, in the address space `mm`.
fn process_in(world: &World, path: &str, mm: Option<Arc<Mm>>) -> Result<Still> {
    let directory = world.open(path, OpenFlags::O_DIRECTORY)?;
    let root = Still::new(world)?;
    let process = Still::with(world, mm)?;
    root.fork(Some(&directory))?
        .add_process(root.thread(), &process.process, &process.task);
    root.end();
    Ok(process)
}

/// A child is where its parent is when it joins, and shares what came over
/// the group since the fork began.
fn fork_meets_changes() -> TestResult {
    let world = World::new()?;
    world.control(ROOT, b"+pids")?;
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

/// A group that runs out of memory ends a process along with what it is
/// forking, and so it does those that share its memory. The rest of the
/// group goes on, unless all of it ends as a whole.
fn forks_out_of_memory() -> TestResult {
    let world = World::new()?;
    world.control(ROOT, b"+memory")?;
    let a = world.create("/a")?;
    world.create("/b")?;
    let space = || {
        AddressSpace::new()
            .map(|space| Some(Mm::new(space, UserNs::INITIAL)))
            .map_err(|_| "no memory for an address space")
    };
    for whole in [false, true] {
        let value: &[u8] = if whole { b"1" } else { b"0" };
        with_tree(|tree| tree.write(a, File::MemoryOomGroup, value).map(drop))
            .map_err(|_| "a group does not say whether it ends as a whole")?;
        let shared = space()?;
        let victim = process_in(&world, "/a", shared.clone())?;
        let first = victim.process.oom.set(1000, true);
        first.map_err(|_| "a process cannot be made to end first")?;
        let parents = [
            (victim, true),
            (process_in(&world, "/b", shared)?, true),
            (process_in(&world, "/a", space()?)?, whole),
            (process_in(&world, "/b", space()?)?, false),
        ];
        let mut forks = Vec::new();
        for (parent, _) in &parents {
            forks.push(parent.fork(None)?);
        }
        memory::run_out(&parents[0].0.process);
        let mut right = true;
        for (place, (parent, ends)) in forks.into_iter().zip(&parents) {
            let child = Still::new(&world)?;
            let ended = place.add_process(parent.thread(), &child.process, &child.task);
            right &= ended == *ends;
            child.end();
        }
        parents.into_iter().for_each(|(parent, _)| parent.end());
        check(right, "a fork did not end just when its parent did")?;
    }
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
    world.control(ROOT, b"+pids")?;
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

/// Charges pages for a process in the group at `/top/<name>` while the
/// process moves, the controller goes and comes back, and groups come and
/// go, and frees them on whichever CPU. Every page is taken off the account
/// it was charged to, and no account is left without a group or a page.
fn memory_races() -> TestResult {
    const CHARGERS: usize = 3;
    const ROUNDS: usize = 200;

    let accounts = memory::accounts();
    let world = World::new()?;
    world.control(ROOT, b"+pids")?;
    world.control(ROOT, b"+memory")?;
    let top = world.create("/top")?;
    world.control(top, b"+memory")?;
    let (first, a) = parent_in(&world, "/top/a")?;
    let b = world.create("/top/b")?;
    let mut payers = alloc::vec![first];
    for _ in 1..CHARGERS {
        payers.push(Still::child_of(&payers[0], &world)?);
    }
    let payers = Arc::new(payers);
    let pages = Arc::new(IrqSpinLock::new(Vec::new()));
    let over = Arc::new(AtomicBool::new(false));
    let (charges, others) = (Join::new(), Join::new());
    for charger in 0..CHARGERS {
        let (payers, pages, over) = (payers.clone(), pages.clone(), over.clone());
        charges.spawn(move || {
            let mut round = 0;
            while !over.load(Ordering::Acquire) {
                round += 1;
                let frame = frame::alloc_frames(0).ok_or("no frame")?;
                let kind = [Kind::Private, Kind::File, Kind::Shared][round % 3];
                memory::charge_to(payers[charger].thread(), frame, kind);
                let before = {
                    let mut pages = pages.lock();
                    pages.push(frame);
                    let at = round % pages.len();
                    (pages.len() > 100).then(|| pages.swap_remove(at))
                };
                before.into_iter().for_each(frame::put_frames);
                if round % 16 == 0 {
                    crate::sched::yield_now();
                }
            }
            Ok(())
        })?;
    }
    {
        let payers = payers.clone();
        others.spawn(move || {
            for _ in 0..ROUNDS {
                for id in [b, a] {
                    payers.iter().for_each(|payer| payer.move_to(id));
                }
                crate::sched::yield_now();
            }
            Ok(())
        })?;
    }
    {
        let world = world.clone();
        others.spawn(move || {
            for _ in 0..ROUNDS {
                world.control(top, b"-memory")?;
                world.read("/top/memory.current")?;
                world.control(top, b"+memory")?;
                world.read("/top/a/memory.stat")?;
                crate::sched::yield_now();
            }
            Ok(())
        })?;
    }
    {
        let (world, pages) = (world.clone(), pages.clone());
        others.spawn(move || {
            for _ in 0..ROUNDS {
                let (payer, _) = parent_in(&world, "/top/c")?;
                let frame = frame::alloc_frames(0).ok_or("no frame")?;
                memory::charge_to(payer.thread(), frame, Kind::Private);
                pages.lock().push(frame);
                payer.end();
                world.remove("/top/c").map_err(|_| "a group stays busy")?;
                crate::sched::yield_now();
            }
            Ok(())
        })?;
    }
    let disturbed = others.wait(3);
    over.store(true, Ordering::Release);
    charges.wait(CHARGERS)?;
    disturbed?;

    let left = core::mem::take(&mut *pages.lock());
    check(left.len() > 1, "no page is left")?;
    let used = world.read("/top/memory.current")?;
    check(
        used == format!("{}\n", left.len() * PAGE_SIZE),
        "the pages in use are miscounted",
    )?;
    left.into_iter().for_each(frame::put_frames);
    for group in ["/top", "/top/a", "/top/b"] {
        let used = world.read(&format!("{group}/memory.current"))?;
        check(used == "0\n", "pages are in use that are free")?;
        let stat = world.read(&format!("{group}/memory.stat"))?;
        let none = |key| stat.lines().any(|line| line == format!("{key} 0"));
        check(
            none("anon") && none("file") && none("shmem"),
            "a kind of page is miscounted",
        )?;
    }
    Arc::try_unwrap(payers)
        .map_err(|_| "a thread is left")?
        .into_iter()
        .for_each(Still::end);
    for group in ["/top/a", "/top/b", "/top"] {
        world.remove(group).map_err(|_| "a group stays busy")?;
    }
    check(memory::accounts() == accounts, "an account is left")
}

/// Makes objects for processes that move between two groups, and frees them on
/// whichever CPU. Once the groups are gone no account is left: the CPUs give
/// back what they had ahead.
fn object_races() -> TestResult {
    const MAKERS: usize = 4;
    const OBJECTS: usize = 20_000;

    let accounts = memory::accounts();
    let world = World::new()?;
    world.control(ROOT, b"+pids")?;
    world.control(ROOT, b"+memory")?;
    let (first, a) = parent_in(&world, "/a")?;
    let b = world.create("/b")?;
    let mut payers = alloc::vec![first];
    for _ in 1..MAKERS {
        payers.push(Still::child_of(&payers[0], &world)?);
    }
    let payers = Arc::new(payers);
    let objects = Arc::new(IrqSpinLock::new(Vec::new()));
    let makers = Join::new();
    for maker in 0..MAKERS {
        let (payers, objects) = (payers.clone(), objects.clone());
        makers.spawn(move || {
            for round in 0..OBJECTS {
                let size = [16, 112, 1280, 3072][round % 4];
                let payer = memory::take_object_of(payers[maker].thread(), size);
                check(payer != 0, "nobody pays for an object")?;
                let before = {
                    let mut objects = objects.lock();
                    objects.push((payer, size));
                    let at = round % objects.len();
                    (objects.len() > 100).then(|| objects.swap_remove(at))
                };
                if let Some((payer, size)) = before {
                    memory::give_object(payer, size);
                }
                if round % 64 == 0 {
                    payers[maker].move_to([a, b][round / 64 % 2]);
                    crate::sched::yield_now();
                }
            }
            Ok(())
        })?;
    }
    makers.wait(MAKERS)?;
    let left = core::mem::take(&mut *objects.lock());
    let bytes = |group| {
        let stat = world.read(&format!("{group}/memory.stat"))?;
        let mut lines = stat.lines();
        let slab = lines.find_map(|line| line.strip_prefix("slab "));
        slab.and_then(|slab| slab.parse::<usize>().ok())
            .ok_or("no slab in memory.stat")
    };
    let used: usize = left.iter().map(|&(_, size)| size as usize).sum();
    check(
        bytes("/a")? + bytes("/b")? >= used,
        "objects are not counted",
    )?;
    for (payer, size) in left {
        memory::give_object(payer, size);
    }
    Arc::try_unwrap(payers)
        .map_err(|_| "a thread is left")?
        .into_iter()
        .for_each(Still::end);
    for group in ["/a", "/b"] {
        world.remove(group).map_err(|_| "a group stays busy")?;
    }
    let until = crate::time::now() + Duration::from_secs(1);
    while memory::accounts() != accounts {
        check(crate::time::now() < until, "an account is left")?;
        crate::sched::yield_now();
    }
    Ok(())
}

/// Waits a moment until `is_so`, or fails with `why`.
fn soon(is_so: impl Fn() -> bool, why: &'static str) -> TestResult {
    let until = crate::time::now() + Duration::from_secs(1);
    while !is_so() {
        check(crate::time::now() < until, why)?;
        crate::sched::yield_now();
    }
    Ok(())
}

/// Groups go while objects of them are left, one after the other. The CPUs
/// give back what they have ahead of each, and of no other, and do not keep
/// what the objects had once those are free.
fn objects_outlive_groups() -> TestResult {
    let accounts = memory::accounts();
    let world = World::new()?;
    world.control(ROOT, b"+memory")?;
    let make = |name: usize| {
        let path = format!("/{name}");
        let (payer, _) = parent_in(&world, &path)?;
        let object = memory::take_object_of(payer.thread(), 1024);
        check(mm::has_bytes(object), "the rest of a page went")?;
        Ok((path, payer, object))
    };
    // The last ones have a place each, on one CPU or on several.
    let groups = (0..2 * PLACES).map(make).collect::<Result<Vec<_>>>()?;
    let numbers: Vec<u32> = groups.iter().map(|group| group.2).collect();
    let first_kept = numbers.len() - PLACES;
    for (at, (path, payer, object)) in groups.into_iter().enumerate() {
        payer.end();
        world.remove(&path).map_err(|_| "a group stays busy")?;
        soon(|| !mm::has_bytes(object), "a CPU keeps bytes of a group")?;
        let mut others = numbers[first_kept.max(at + 1)..].iter();
        check(
            others.all(|&other| mm::has_bytes(other)),
            "the bytes of another group went",
        )?;
    }
    check(
        memory::accounts() >= accounts + numbers.len(),
        "an account went before its object",
    )?;
    for number in numbers {
        memory::give_object(number, 1024);
        check(!mm::has_bytes(number), "bytes of a group that is gone")?;
    }
    soon(|| memory::accounts() == accounts, "an account is left")
}

/// What other CPUs have ahead of a group's pages goes before a process of the
/// group has to end.
fn bytes_make_room() -> TestResult {
    let world = World::new()?;
    world.control(ROOT, b"+memory")?;
    let (payer, _) = parent_in(&world, "/a")?;
    let payer = Arc::new(payer);
    let cpus = percpu::all().count();
    for cpu in 0..cpus {
        let payer = payer.clone();
        let join = Join::new();
        join.spawn_on(CpuSet(1 << cpu), move || {
            let number = memory::take_object_of(payer.thread(), 1024);
            memory::give_object(number, 1024);
            check(mm::has_bytes(number), "the CPU keeps no bytes")
        })?;
        join.wait(1)?;
    }
    check(
        // The page that this CPU has ahead is for the group's next objects.
        memory::fits(payer.thread(), 1),
        "a CPU has pages of a full group",
    )?;
    let payer = Arc::try_unwrap(payer).map_err(|_| "a thread is left")?;
    payer.end();
    world.remove("/a").map_err(|_| "a group stays busy")
}
