//! Locks on a file whose server has them too, with a server that does what the
//! test says.

use alloc::{sync::Arc, vec::Vec};
use core::{
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use abi::{Errno, FcntlCmd, Flock, FlockOp, LockType, OpenFlags, Signal};
use vfs::{
    Dev, FdTable, FileSystem, FileType, Inode, KnownLocks, Lock, LockKind, LockRequest, Metadata,
    NameLock, OpenFile, SetAttr, Span, Vfs,
};

use super::{
    check,
    process::{Gone, Lone},
    Test, TestResult,
};
use crate::{
    dev, locks,
    process::{
        current, pid,
        signal::{self, Restart},
    },
    sched::{self, State, WaitQueue},
    sync::{Mutex, SpinLock},
    time,
};

pub(super) const TESTS: &[Test] = &[
    ("server_hears_in_order", server_hears_in_order),
    ("signal_lets_the_next_try", signal_lets_the_next_try),
    ("server_refuses", server_refuses),
    ("server_does_not_answer", server_does_not_answer),
    ("server_hears_of_closes", server_hears_of_closes),
    ("server_hears_of_late_locks", server_hears_of_late_locks),
    (
        "server_names_what_is_in_the_way",
        server_names_what_is_in_the_way,
    ),
];

const NOW: u32 = FlockOp::LOCK_NB.0;
const SHARED: u32 = FlockOp::LOCK_SH.0;
const EXCLUSIVE: u32 = FlockOp::LOCK_EX.0;
/// How long a thread gets to do what it is waited for.
const LONG: Duration = Duration::from_secs(10);

#[derive(Default)]
struct OfServer {
    /// What another machine has of the whole file.
    elsewhere: Option<LockKind>,
    /// It does not answer, and nobody knows what it did.
    is_silent: bool,
    /// What another thread does while the next lock is asked for.
    meanwhile: Option<fn(&File, &FdTable)>,
    /// How often it was asked for a lock, was told of one that was let go, heard
    /// that an owner is gone, and that he is if he has nothing locked.
    asked: usize,
    freed: usize,
    left: usize,
    unsure: usize,
}

/// The only file of its filesystem, with the server that has it.
struct File {
    server: SpinLock<OfServer>,
    /// Held while the server is asked.
    turn: Mutex<()>,
    is_free_elsewhere: WaitQueue,
}

struct Mounted {
    file: Arc<File>,
    names: NameLock,
}

fn excludes(one: LockKind, other: LockKind) -> bool {
    one == LockKind::Exclusive || other == LockKind::Exclusive
}

impl File {
    fn counted(&self) -> [usize; 3] {
        let server = self.server.lock();
        [server.asked, server.freed, server.left]
    }

    fn set_elsewhere(&self, kind: Option<LockKind>) {
        self.server.lock().elsewhere = kind;
        self.is_free_elsewhere.wake_all();
    }

    fn is_in_the_way(&self, kind: LockKind) -> bool {
        let elsewhere = self.server.lock().elsewhere;
        elsewhere.is_some_and(|other| excludes(kind, other))
    }
}

impl Inode for File {
    fn metadata(&self) -> Metadata {
        Metadata::kept_by_kernel(1, FileType::Regular, 0o666)
    }

    fn setattr(&self, _: &SetAttr) -> vfs::Result<()> {
        Err(Errno::EPERM)
    }

    fn shares_locks(&self, _whole: bool) -> bool {
        true
    }

    fn share_lock(
        &self,
        lock: &LockRequest,
        waits: Option<&mut Duration>,
        known: &dyn KnownLocks,
    ) -> vfs::Result<()> {
        let meanwhile = self.server.lock().meanwhile.take();
        if let Some(meanwhile) = meanwhile {
            meanwhile(self, &current().thread().files());
        }
        let turn = self.turn.lock();
        let Some(kind) = lock.kind else {
            known.change();
            self.server.lock().freed += 1;
            return Ok(());
        };
        if !known.is_free() {
            return Err(Errno::EAGAIN);
        }
        self.server.lock().asked += 1;
        if self.server.lock().is_silent {
            known.give_up();
            return Err(Errno::EIO);
        }
        if !self.is_in_the_way(kind) {
            known.change();
            return Ok(());
        }
        drop(turn);
        if waits.is_some() {
            let is_free = || (!self.is_in_the_way(kind)).then_some(());
            signal::wait(&self.is_free_elsewhere, None, Restart::Sys, is_free)?;
        }
        Err(Errno::EAGAIN)
    }

    fn leave_locks(&self, _: &LockRequest, known: Option<&dyn KnownLocks>) {
        match known {
            Some(known) => {
                known.change();
                self.server.lock().left += 1;
            }
            None => self.server.lock().unsure += 1,
        }
    }

    fn lock_conflict(&self, _: &LockRequest) -> vfs::Result<Option<Lock<i32>>> {
        let elsewhere = self.server.lock().elsewhere;
        Ok(elsewhere.map(|kind| Lock {
            owner: 0,
            kind,
            span: Span { first: 5, last: 9 },
        }))
    }
}

impl FileSystem for Mounted {
    fn root(&self) -> Arc<dyn Inode> {
        self.file.clone()
    }

    fn name_lock(&self) -> Option<&NameLock> {
        Some(&self.names)
    }

    fn dev(&self) -> Dev {
        Dev::new(0, 96)
    }

    fn name(&self) -> &'static str {
        "distant"
    }
}

/// A file at a server, and what opens it.
struct World {
    file: Arc<File>,
    vfs: Vfs,
    gone: Arc<Gone>,
}

impl World {
    fn new() -> World {
        let file = Arc::new(File {
            server: SpinLock::new(OfServer::default()),
            turn: Mutex::new(()),
            is_free_elsewhere: WaitQueue::new(),
        });
        let mounted = Mounted {
            file: file.clone(),
            names: NameLock::new(),
        };
        World {
            file,
            vfs: Vfs::new(Arc::new(mounted), Arc::new(dev::Devices)),
            gone: Arc::default(),
        }
    }

    fn open(&self) -> Result<Arc<OpenFile>, &'static str> {
        let opened = OpenFile::regular(self.vfs.root(), OpenFlags::O_RDWR);
        opened.map_err(|_| "the file does not open")
    }

    /// A process that runs `body`, and sleeps in it by the time this returns.
    fn sleeper(&self, body: impl FnOnce() + Send + 'static) -> Result<Lone, &'static str> {
        let lone = Lone::new(&self.gone, body)?;
        sched::wake(&lone.task);
        until(|| lone.task.state() == State::Blocked)?;
        Ok(lone)
    }

    /// One that waits for the whole file, notes `number` and what came of it in
    /// `ends`, and lets go.
    fn waiter(&self, number: usize, ends: &Ends) -> Result<Lone, &'static str> {
        let (file, ends) = (self.open()?, ends.clone());
        self.sleeper(move || {
            let end = locks::flock(&file, EXCLUSIVE);
            ends.lock().push((number, end));
            let _ = locks::flock(&file, FlockOp::LOCK_UN.0);
        })
    }
}

type Ends = Arc<SpinLock<Vec<(usize, Result<u64, Errno>)>>>;

fn until(is_so: impl Fn() -> bool) -> TestResult {
    let end = time::now() + LONG;
    while !is_so() {
        check(time::now() < end, "a thread did not do its part in time")?;
        sched::yield_now();
    }
    Ok(())
}

fn finish(all: Vec<Lone>) -> TestResult {
    for lone in &all {
        until(|| lone.task.state() == State::Dead)?;
    }
    all.into_iter().for_each(Lone::end);
    Ok(())
}

/// Those who wait here for the same bytes get the lock in the order they came,
/// and each asks the server once.
fn server_hears_in_order() -> TestResult {
    const WAITERS: usize = 4;
    let (world, ends) = (World::new(), Ends::new(SpinLock::new(Vec::new())));
    let holder = world.open()?;
    check(locks::flock(&holder, EXCLUSIVE | NOW) == Ok(0), "no lock")?;
    let waiters = (0..WAITERS).map(|number| world.waiter(number, &ends));
    let waiters = waiters.collect::<Result<Vec<_>, _>>()?;
    check(
        world.file.counted()[0] == 1,
        "the server hears of who waits here",
    )?;
    check(
        locks::flock(&holder, FlockOp::LOCK_UN.0) == Ok(0),
        "no unlock",
    )?;
    finish(waiters)?;
    let ends = ends.lock();
    let is_in_turn = ends.iter().enumerate().all(|(at, end)| *end == (at, Ok(0)));
    check(
        is_in_turn && ends.len() == WAITERS,
        "not in the order they came",
    )?;
    let [asked, freed, _] = world.file.counted();
    check(asked == 1 + WAITERS, "the server was asked for nothing")?;
    check(freed == 1 + WAITERS, "the server did not hear of an unlock")
}

/// The first of those who wait is interrupted, before the lock here is let go
/// or while the server has it for another machine. The next one gets it.
fn signal_lets_the_next_try() -> TestResult {
    for is_at_server in [false, true] {
        let (world, ends) = (World::new(), Ends::new(SpinLock::new(Vec::new())));
        let holder = world.open()?;
        check(locks::flock(&holder, EXCLUSIVE | NOW) == Ok(0), "no lock")?;
        let first = world.waiter(1, &ends)?;
        let second = world.waiter(2, &ends)?;
        if is_at_server {
            world.file.set_elsewhere(Some(LockKind::Shared));
            check(
                locks::flock(&holder, FlockOp::LOCK_UN.0) == Ok(0),
                "no unlock",
            )?;
            until(|| world.file.counted()[0] == 2 && first.task.state() == State::Blocked)?;
        }
        let info = signal::info(Signal::SIGUSR1, signal::SI_USER);
        signal::send_thread(&first.task, info).map_err(|_| "no signal")?;
        until(|| *ends.lock() == [(1, Err(Errno::EINTR))])?;
        if is_at_server {
            // The second one is there in its place.
            until(|| world.file.counted()[0] == 3)?;
            world.file.set_elsewhere(None);
        } else {
            check(
                locks::flock(&holder, FlockOp::LOCK_UN.0) == Ok(0),
                "no unlock",
            )?;
        }
        until(|| ends.lock().get(1) == Some(&(2, Ok(0))))?;
        finish(Vec::from([first, second]))?;
    }
    Ok(())
}

fn asked(kind: LockType, start: i64, len: i64) -> Flock {
    Flock {
        l_type: kind.0,
        l_whence: 0,
        _pad: 0,
        l_start: start,
        l_len: len,
        l_pid: 0,
        _pad2: 0,
    }
}

/// Sets the lock on some bytes of the file that is the first of `files`.
fn set(files: &FdTable, kind: LockType, start: i64, len: i64) -> Result<(), Errno> {
    let command = FcntlCmd::F_OFD_SETLK;
    locks::fcntl(files, 0, command, &asked(kind, start, len)).map(drop)
}

/// Which lock the first of `files` has on the byte at `start` itself.
fn own(files: &FdTable, start: i64) -> Option<LockType> {
    let wanted = asked(LockType::F_UNLCK, start, 1);
    let found = locks::fcntl(files, 0, FcntlCmd::F_OFD_GETLK, &wanted);
    found.ok().flatten().map(|found| LockType(found.l_type))
}

/// If nobody knows what came of a request for a weaker lock, the owner has no
/// more than the server may have for him, and no byte that he did not have.
fn server_does_not_answer() -> TestResult {
    let world = World::new();
    let files = FdTable::new(1);
    files
        .insert(world.open()?, false)
        .map_err(|_| "no descriptor")?;
    let set = |kind, start, len| set(&files, kind, start, len);
    check(set(LockType::F_WRLCK, 0, 4) == Ok(()), "no lock")?;
    check(set(LockType::F_WRLCK, 6, 2) == Ok(()), "no second lock")?;
    world.file.server.lock().is_silent = true;
    let failed = Err(Errno::EIO);
    check(set(LockType::F_WRLCK, 3, 9) == failed, "it was given")?;
    check(set(LockType::F_RDLCK, 2, 5) == failed, "it was given")?;
    let (none, shared) = (LockType::F_UNLCK, LockType::F_RDLCK);
    let exclusive = LockType::F_WRLCK;
    let wanted = [
        exclusive, exclusive, shared, shared, none, none, shared, exclusive, none,
    ];
    let is_so = (0..)
        .zip(wanted)
        .all(|(at, kind)| own(&files, at) == Some(kind));
    check(is_so, "the owner has something else")
}

/// What is free here and not at the server is refused, and leaves what the
/// owner had as it was.
fn server_refuses() -> TestResult {
    let world = World::new();
    let files = FdTable::new(1);
    files
        .insert(world.open()?, false)
        .map_err(|_| "no descriptor")?;
    let set = |kind, start, len| set(&files, kind, start, len);
    let own = |start| own(&files, start);
    world.file.set_elsewhere(Some(LockKind::Shared));
    let refused = set(LockType::F_WRLCK, 0, 4);
    check(
        refused == Err(Errno::EAGAIN),
        "a lock that another machine has",
    )?;
    check(own(0) == Some(LockType::F_UNLCK), "it is here all the same")?;
    check(set(LockType::F_RDLCK, 0, 4) == Ok(()), "no shared lock")?;
    let refused = set(LockType::F_WRLCK, 2, 4);
    check(
        refused == Err(Errno::EAGAIN),
        "a stronger one was not refused",
    )?;
    check(own(3) == Some(LockType::F_RDLCK), "the weaker one is gone")?;
    check(
        own(4) == Some(LockType::F_UNLCK),
        "some of the stronger one is here",
    )?;
    world.file.set_elsewhere(None);
    check(set(LockType::F_WRLCK, 2, 4) == Ok(()), "it stays refused")?;
    check(own(0) == Some(LockType::F_RDLCK), "too much is changed")?;
    check(own(5) == Some(LockType::F_WRLCK), "it is not here")?;
    // One of `flock` is another owner's here, and changes in one step.
    let whole = world.open()?;
    check(
        locks::flock(&whole, SHARED | NOW) == Ok(0),
        "no lock of the file",
    )?;
    world.file.set_elsewhere(Some(LockKind::Shared));
    let refused = locks::flock(&whole, EXCLUSIVE | NOW);
    check(
        refused == Err(Errno::EAGAIN),
        "a stronger flock was not refused",
    )?;
    let other = world.open()?;
    world.file.set_elsewhere(None);
    let refused = locks::flock(&other, EXCLUSIVE | NOW);
    check(refused == Err(Errno::EAGAIN), "the weaker flock is gone")
}

/// The server hears that an owner is gone when a process closes a descriptor of
/// the file, or the last one of a description, also if nothing is locked then.
fn server_hears_of_closes() -> TestResult {
    let world = World::new();
    let steps = Arc::new(AtomicUsize::new(0));
    let (first, second) = (world.open()?, world.open()?);
    let (file, done) = (world.file.clone(), steps.clone());
    let number = pid::allocate().map_err(|_| "no id is free")?;
    let lone = Lone::with(number, &world.vfs, None, FdTable::new(2), move || {
        let files = current().thread().files();
        let set = |fd, kind| {
            let lock = asked(kind, 0, 0);
            locks::fcntl(&files, fd, FcntlCmd::F_SETLK, &lock).is_ok()
        };
        let left = || file.counted()[2];
        let fits = [first, second].map(|file| files.insert(file, false));
        let is_so = fits == [Ok(0), Ok(1)]
            && set(0, LockType::F_WRLCK)
            && left() == 0
            // Any descriptor of the file will do.
            && files.close(1).is_ok()
            && left() == 1
            && set(0, LockType::F_WRLCK)
            && set(0, LockType::F_UNLCK)
            && files.close(0).is_ok()
            && left() > 1;
        done.store(1 + usize::from(is_so), Ordering::Release);
    })?;
    sched::wake(&lone.task);
    finish(Vec::from([lone]))?;
    let is_so = steps.load(Ordering::Acquire) == 2;
    check(is_so, "the server did not hear of a closed descriptor")?;
    let before = world.file.counted()[2];
    let whole = world.open()?;
    check(
        locks::flock(&whole, EXCLUSIVE | NOW) == Ok(0),
        "it is locked",
    )?;
    drop(whole);
    check(
        world.file.counted()[2] > before,
        "a description went unheard",
    )?;
    let next = world.open()?;
    check(
        locks::flock(&next, EXCLUSIVE | NOW) == Ok(0),
        "it stays locked",
    )
}

/// A thread closes the descriptor that another takes a lock with. The server is
/// told that the owner may be gone, whether it gave the lock or not, and what is
/// locked with another descriptor since stays.
fn server_hears_of_late_locks() -> TestResult {
    const OTHERS: i64 = 8;
    fn set(files: &FdTable, fd: i32, start: i64) -> Result<(), Errno> {
        let lock = asked(LockType::F_WRLCK, start, 1);
        locks::fcntl(files, fd, FcntlCmd::F_SETLK, &lock).map(drop)
    }
    for is_given in [true, false] {
        let world = World::new();
        let steps = Arc::new(AtomicUsize::new(0));
        let (first, second, looks) = (world.open()?, world.open()?, FdTable::new(1));
        looks
            .insert(world.open()?, false)
            .map_err(|_| "no descriptor")?;
        let (file, done) = (world.file.clone(), steps.clone());
        let number = pid::allocate().map_err(|_| "no id is free")?;
        let lone = Lone::with(number, &world.vfs, None, FdTable::new(2), move || {
            let files = current().thread().files();
            let fits = [first, second].map(|file| files.insert(file, false));
            file.server.lock().meanwhile = Some(match is_given {
                true => |_, files| {
                    let _ = (files.close(0), set(files, 1, OTHERS));
                },
                false => |file, files| {
                    let _ = (files.close(0), set(files, 1, OTHERS));
                    file.set_elsewhere(Some(LockKind::Shared));
                },
            });
            let error = if is_given {
                Errno::EBADF
            } else {
                Errno::EAGAIN
            };
            let is_late = set(&files, 0, 0) == Err(error);
            let is_told = file.server.lock().unsure == 1;
            file.set_elsewhere(None);
            let has = |start| {
                let wanted = asked(LockType::F_WRLCK, start, 1);
                let found = locks::fcntl(&looks, 0, FcntlCmd::F_OFD_GETLK, &wanted);
                found.is_ok_and(|found| {
                    found.is_some_and(|found| found.l_type != LockType::F_UNLCK.0)
                })
            };
            let is_so = is_late && is_told && !has(0) && has(OTHERS);
            let is_so = is_so && fits == [Ok(0), Ok(1)];
            done.store(1 + usize::from(is_so), Ordering::Release);
        })?;
        sched::wake(&lone.task);
        finish(Vec::from([lone]))?;
        check(
            steps.load(Ordering::Acquire) == 2,
            "a lock after the close of its descriptor",
        )?;
    }
    Ok(())
}

/// `F_GETLK` finds what is here first, and then what the server says.
fn server_names_what_is_in_the_way() -> TestResult {
    let world = World::new();
    let tables = [FdTable::new(1), FdTable::new(1)];
    for files in &tables {
        files
            .insert(world.open()?, false)
            .map_err(|_| "no descriptor")?;
    }
    let find = || {
        let wanted = asked(LockType::F_WRLCK, 0, 0);
        let found = locks::fcntl(&tables[1], 0, FcntlCmd::F_OFD_GETLK, &wanted);
        found
            .ok()
            .flatten()
            .map(|found| (LockType(found.l_type), found.l_start, found.l_len))
    };
    check(
        find() == Some((LockType::F_UNLCK, 0, 0)),
        "something is locked",
    )?;
    world.file.set_elsewhere(Some(LockKind::Shared));
    let at_server = (LockType::F_RDLCK, 5, 5);
    check(find() == Some(at_server), "not what the server has")?;
    let own = asked(LockType::F_RDLCK, 20, 1);
    let set = locks::fcntl(&tables[0], 0, FcntlCmd::F_OFD_SETLK, &own);
    check(set.is_ok(), "no lock")?;
    check(
        find() == Some((LockType::F_RDLCK, 20, 1)),
        "not what is here",
    )
}
