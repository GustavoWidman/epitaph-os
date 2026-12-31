//! File leases, `flock`, and the record locks of `fcntl`.
//!
//! An open file description owns what `flock` and the `F_OFD_*` commands
//! take and gives it up when its last descriptor closes. The descriptor
//! table, so a process, owns what `F_SETLK` takes, and gives up all it has
//! on a file when it closes any descriptor of that file. The locks of
//! `flock` and those of `fcntl` do not see each other.
//!
//! An open description also owns a lease until its last close. Conflicting
//! opens and truncates request a break and wait on the holder's inode queue
//! until every conflicting holder downgrades, unlocks or times out.
//!
//! When a lock is let go, those of the threads that wait try again who can take
//! theirs together. One that then does not, as a signal came or somebody else
//! was faster, has the next try.
//!
//! A filesystem may keep the locks on its files itself, as one that a program
//! serves does for all who use the files over a network. Then they are not
//! here, and it lets go of them as it hears of closes.
//!
//! Another has the locks at its server too, which knows of those that others
//! have who use the file elsewhere. Such a lock is free here first, then the
//! server gives it, and then it is here as any other.
//!
//! Those that the clients of an NFS server have of a file here are among those of
//! `fcntl`.
//!
//! A file has an entry here while something holds or awaits a lock on it.
//! Whoever does keeps the file open, so its inode's address names it.

pub mod clients;
pub mod leases;
pub mod record;

use alloc::{collections::BTreeMap, format, string::String, sync::Arc, vec::Vec};
use core::{cmp::Ordering, fmt::Write, time::Duration};

use abi::{Errno, FcntlCmd, Flock, FlockOp, LockType};
use vfs::{
    AccessMode, Dev, FdTable, HeldLocks, Inode, KnownLocks, Lock, LockKind, LockRequest,
    LockWaiters, Locks, OpenFile, Span, Whence, LAST_BYTE,
};

use crate::{
    fs::text::Place,
    process::{
        self,
        signal::{self, Restart},
    },
    procfs::Piece,
    sched::{self, WaitQueue},
    sync::SpinLock,
    time::Instant,
    walk::MOST,
};

/// Every file with an entry, by its [`key`], spread over several locks.
static FILES: [SpinLock<BTreeMap<usize, Arc<FileLocks>>>; 16] =
    [const { SpinLock::new(BTreeMap::new()) }; 16];

/// The processes that wait for another's record lock, to find those that
/// would wait for each other: the holder's address by the waiter's and its
/// thread.
static WAITS: SpinLock<BTreeMap<(usize, i32), usize>> = SpinLock::new(BTreeMap::new());

struct FileLocks {
    /// The file's device and inode number, for `/proc/locks`.
    id: (Dev, u64),
    state: SpinLock<State>,
    /// Those who wait for a lease on the file to be broken.
    changed: WaitQueue,
}

#[derive(Default)]
struct State {
    /// What `flock` took, each of the whole file.
    whole: Table,
    records: Table,
    leases: leases::Leases,
}

/// Locks that see each other, and who waits for one.
#[derive(Default)]
struct Table {
    held: Locks<Owner>,
    waiting: LockWaiters<Owner, Arc<Waiter>>,
}

struct Waiter {
    /// The address of the owner of the lock it waits for.
    owner: usize,
    thread: i32,
    called: WaitQueue,
}

impl Waiter {
    /// Its place in [`WAITS`].
    fn place(&self) -> (usize, i32) {
        (self.owner, self.thread)
    }
}

impl Waiter {
    fn for_lock(lock: &Lock<Owner>, thread: i32) -> Arc<Waiter> {
        Arc::new(Waiter {
            owner: lock.owner.address,
            thread,
            called: WaitQueue::new(),
        })
    }
}

impl PartialEq for Waiter {
    fn eq(&self, other: &Self) -> bool {
        core::ptr::eq(self, other)
    }
}

impl Table {
    /// Takes `lock`, or returns whose is in the way.
    fn take(&mut self, lock: Lock<Owner>) -> Result<(), Owner> {
        if let Some(other) = self.held.conflict(&lock) {
            return Err(other.owner);
        }
        // A lock that replaces a stronger one lets others in.
        if self.held.lock(lock) {
            self.call();
        }
        Ok(())
    }

    fn unlock(&mut self, owner: Owner, span: Span) {
        if self.held.unlock(owner, span) {
            self.call();
        }
    }

    /// Takes all that `owner` has, for the caller to free.
    #[must_use]
    fn release(&mut self, owner: Owner) -> Option<HeldLocks<Owner>> {
        let held = self.held.release(owner);
        if held.is_some() {
            self.call();
        }
        held
    }

    /// Has `waiter` wait for `lock` until `behind` lets go of what is in the
    /// way. Returns false if that one waits for the caller already.
    fn wait(&mut self, waiter: &Arc<Waiter>, lock: Lock<Owner>, behind: Owner) -> bool {
        if !record(waiter, &lock, behind) {
            return false;
        }
        if self.waiting.wait(waiter.clone(), lock, behind) {
            self.call();
        }
        true
    }

    /// `waiter` waits no more. Returns true if it had been called: unless it
    /// took its lock, others are to be. Nobody who finds that lock in the way
    /// may still see its owner wait, which could look like a circle.
    fn leave(&mut self, waiter: &Arc<Waiter>) -> bool {
        WAITS.lock().remove(&waiter.place());
        self.waiting.leave(waiter)
    }

    /// Has those try again who can, now that a lock was let go or one that was
    /// to try did not take its own.
    fn call(&mut self) {
        let waits =
            |waiter: &Arc<Waiter>, wants: &Lock<Owner>, behind| record(waiter, wants, behind);
        for waiter in self.waiting.call(&self.held, waits) {
            // It waits for nobody until it has tried.
            WAITS.lock().remove(&waiter.place());
            waiter.called.wake_all();
        }
    }
}

impl State {
    fn table(&mut self, space: Space) -> &mut Table {
        match space {
            Space::Whole => &mut self.whole,
            Space::Records => &mut self.records,
        }
    }
}

#[derive(Clone, Copy)]
enum Space {
    Whole,
    Records,
}

#[derive(Clone, Copy)]
struct Owner {
    /// The address of the open file description or the descriptor table.
    /// Either gives up its locks before it goes away. That of an NFS server for
    /// the locks of its clients.
    address: usize,
    /// Which of the owners at the clients of a server, or 0.
    number: u64,
    /// The process that took the lock, or -1 for a description's.
    pid: i32,
    /// The process that took a description's lock with `flock`, or -1. The
    /// lock is not this process's, which may be gone: `/proc/locks` names it.
    taker: i32,
}

impl PartialEq for Owner {
    fn eq(&self, other: &Self) -> bool {
        self.place() == other.place()
    }
}

impl Eq for Owner {}

impl PartialOrd for Owner {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Owner {
    fn cmp(&self, other: &Self) -> Ordering {
        self.place().cmp(&other.place())
    }
}

impl Owner {
    /// What tells it from others.
    fn place(&self) -> (usize, u64) {
        (self.address, self.number)
    }

    fn description(file: &OpenFile) -> Self {
        Self {
            address: (&raw const *file).addr(),
            number: 0,
            pid: -1,
            taker: -1,
        }
    }

    fn table(table: &FdTable, pid: i32) -> Self {
        Self {
            address: (&raw const *table).addr(),
            number: 0,
            pid,
            taker: -1,
        }
    }

    /// Whether a wait for it counts when deadlocks are looked for: any
    /// process that has a description open may let go of its locks.
    fn is_process(self) -> bool {
        self.pid != -1
    }
}

/// Who asks for a lock.
#[derive(Clone, Copy)]
struct Taker {
    /// The process, or -1 for the kernel itself.
    pid: i32,
    thread: i32,
}

impl Taker {
    fn current() -> Self {
        let task = sched::current();
        let (pid, thread) = task
            .user()
            .map_or((-1, 0), |thread| (thread.process().pid(), thread.tid()));
        Self { pid, thread }
    }
}

/// What names a file: the address of its inode, or of the object behind a
/// file that has none.
fn key(file: &OpenFile) -> Result<usize, Errno> {
    match (file.path(), file.ops()) {
        _ if file.is_path_only() => Err(Errno::EBADF),
        (Some(path), _) => Ok(Arc::as_ptr(path.inode()).addr()),
        (None, Some(ops)) => Ok(Arc::as_ptr(ops).addr()),
        (None, None) => Err(Errno::EBADF),
    }
}

fn bucket(key: usize) -> &'static SpinLock<BTreeMap<usize, Arc<FileLocks>>> {
    &FILES[number_of(key)]
}

/// Which of [`FILES`] has the entry of `key`.
fn number_of(key: usize) -> usize {
    // Allocations are at least 16 bytes apart.
    (key >> 4 ^ key >> 10) % FILES.len()
}

/// The entry of `file`, while the caller uses it.
struct Entry {
    key: usize,
    locks: Option<Arc<FileLocks>>,
}

impl Entry {
    /// `file`'s entry, made if there is none.
    fn of(file: &OpenFile) -> Result<Self, Errno> {
        let key = key(file)?;
        let stat = file.stat();
        let mut files = bucket(key).lock();
        let locks = files.entry(key).or_insert_with(|| {
            Arc::new(FileLocks {
                id: (Dev::decode(stat.dev), stat.ino),
                state: SpinLock::new(State::default()),
                changed: WaitQueue::new(),
            })
        });
        Ok(Self {
            key,
            locks: Some(locks.clone()),
        })
    }

    fn existing(file: &OpenFile) -> Option<Self> {
        Self::by_key(key(file).ok()?)
    }

    fn by_key(key: usize) -> Option<Self> {
        let locks = bucket(key).lock().get(&key)?.clone();
        Some(Self {
            key,
            locks: Some(locks),
        })
    }

    fn locks(&self) -> &FileLocks {
        self.locks.as_ref().expect("taken only on drop")
    }

    fn unlock(&self, space: Space, owner: Owner, span: Span) {
        let mut state = self.locks().state.lock();
        if span != Span::FILE {
            return state.table(space).unlock(owner, span);
        }
        // There can be many, which nobody needs to wait for.
        let held = state.table(space).release(owner);
        drop(state);
        drop(held);
    }

    /// Takes `lock`, at the `server` too if it has one. While another is in its
    /// way, fails with `EAGAIN`, or has the `waiting` thread wait: until a signal
    /// comes, or not at all if the one in the way waits for the caller already,
    /// which is `EDEADLK`.
    fn lock(
        &self,
        space: Space,
        lock: Lock<Owner>,
        waiting: Option<i32>,
        server: Option<&Arc<dyn Inode>>,
    ) -> Result<(), Errno> {
        if let Some(server) = server {
            return self.lock_shared(space, lock, waiting, server);
        }
        loop {
            match self.take(space, lock) {
                Ok(()) => return Ok(()),
                Err(other) if other.makes_way() => {}
                Err(_) => break,
            }
        }
        self.wait_and_take(space, lock, waiting.ok_or(Errno::EAGAIN)?)
    }

    fn take(&self, space: Space, lock: Lock<Owner>) -> Result<(), Owner> {
        self.locks().state.lock().table(space).take(lock)
    }

    /// Has `thread`, the caller, take `lock` when nothing is in its way any more.
    fn wait_and_take(&self, space: Space, lock: Lock<Owner>, thread: i32) -> Result<(), Errno> {
        let waiter = Waiter::for_lock(&lock, thread);
        let outcome = loop {
            let until = clients::next_look();
            let taken = self.wait(space, &lock, &waiter, until, |table| {
                // Whoever it is in the way of waits for it already.
                table.take(lock).map(|()| _ = table.leave(&waiter))
            });
            if taken != Ok(false) {
                break taken.map(drop);
            }
            let other = {
                let mut state = self.locks().state.lock();
                state.table(space).held.conflict(&lock)
            };
            // If its owner is gone, this lets go of it and calls the next one.
            if let Some(other) = other {
                other.owner.makes_way();
            }
        };
        self.leave(space, &waiter, outcome.is_ok());
        outcome
    }

    /// [`Entry::lock`] for a file whose locks its `server` has too. While that is
    /// asked, those who wait here for the same bytes go on doing so.
    fn lock_shared(
        &self,
        space: Space,
        lock: Lock<Owner>,
        waiting: Option<i32>,
        server: &Arc<dyn Inode>,
    ) -> Result<(), Errno> {
        let Lock { owner, kind, span } = lock;
        let shared = self.shared(space, owner, Some(kind), span);
        let is_free = |table: &mut Table| match table.held.conflict(&lock) {
            Some(other) => Err(other.owner),
            None => Ok(()),
        };
        let Some(thread) = waiting else {
            is_free(self.locks().state.lock().table(space)).map_err(|_| Errno::EAGAIN)?;
            return server.share_lock(&shared.request(), None, &shared);
        };
        let waiter = Waiter::for_lock(&lock, thread);
        let mut pause = Duration::ZERO;
        let outcome = loop {
            let waited = self.wait(space, &lock, &waiter, None, is_free);
            let outcome = waited
                .and_then(|_| server.share_lock(&shared.request(), Some(&mut pause), &shared));
            if waited.is_err() || outcome != Err(Errno::EAGAIN) {
                break outcome;
            }
        };
        self.leave(space, &waiter, outcome.is_ok());
        outcome
    }

    /// Waits until `take` finds nothing in the way of `lock`, or `until` then:
    /// returns whether it did.
    fn wait(
        &self,
        space: Space,
        lock: &Lock<Owner>,
        waiter: &Arc<Waiter>,
        until: Option<Instant>,
        take: impl Fn(&mut Table) -> Result<(), Owner>,
    ) -> Result<bool, Errno> {
        let attempt = || {
            let mut state = self.locks().state.lock();
            let table = state.table(space);
            match take(table) {
                Ok(()) => Some(Ok(())),
                Err(other) if table.wait(waiter, *lock, other) => None,
                Err(_) => Some(Err(Errno::EDEADLK)),
            }
        };
        match signal::wait(&waiter.called, until, Restart::Sys, attempt)? {
            Some(taken) => taken.map(|()| true),
            None => Ok(false),
        }
    }

    /// `waiter` waits no more. Unless it `has` its lock, others are to try who
    /// would have waited for it.
    fn leave(&self, space: Space, waiter: &Arc<Waiter>, has: bool) {
        let mut state = self.locks().state.lock();
        let table = state.table(space);
        if table.leave(waiter) && !has {
            table.call();
        }
    }

    fn shared(&self, space: Space, owner: Owner, kind: Option<LockKind>, span: Span) -> Shared<'_> {
        Shared {
            entry: self,
            space,
            owner,
            kind,
            span,
        }
    }

    /// Lets go of what `owner` has of `span`, at the `server` too if it has one.
    fn let_go(
        &self,
        space: Space,
        owner: Owner,
        span: Span,
        server: Option<&Arc<dyn Inode>>,
    ) -> Result<(), Errno> {
        let Some(server) = server else {
            self.unlock(space, owner, span);
            return Ok(());
        };
        let has_some = {
            let mut state = self.locks().state.lock();
            state.table(space).held.held_in(owner, span).is_some()
        };
        if !has_some {
            return Ok(());
        }
        let shared = self.shared(space, owner, None, span);
        server.share_lock(&shared.request(), None, &shared)
    }
}

/// Gives up what `owner` has on `file`, who goes away and waits for nothing.
fn release(file: &OpenFile, space: Space, owner: Owner) {
    match sharer(file, matches!(space, Space::Whole)) {
        // It may know the owner of locks that are gone already.
        Some(server) => {
            if let Ok(entry) = Entry::of(file) {
                let shared = entry.shared(space, owner, None, Span::FILE);
                server.leave_locks(&shared.request(), Some(&shared));
            }
        }
        None => {
            if let Some(entry) = Entry::existing(file) {
                entry.unlock(space, owner, Span::FILE);
            }
        }
    }
}

/// A lock that a server is asked for as well, or is to let go of.
struct Shared<'a> {
    entry: &'a Entry,
    space: Space,
    owner: Owner,
    kind: Option<LockKind>,
    span: Span,
}

impl Shared<'_> {
    fn request(&self) -> LockRequest {
        LockRequest {
            owner: self.owner.address as u64,
            kind: self.kind,
            span: self.span,
            is_whole: matches!(self.space, Space::Whole),
        }
    }

    fn lock(&self) -> Option<Lock<Owner>> {
        self.kind.map(|kind| Lock {
            owner: self.owner,
            kind,
            span: self.span,
        })
    }
}

impl KnownLocks for Shared<'_> {
    fn file(&self) -> u64 {
        self.entry.key as u64
    }

    fn is_free(&self) -> bool {
        let mut state = self.entry.locks().state.lock();
        let held = &state.table(self.space).held;
        self.lock()
            .is_none_or(|lock| held.conflict(&lock).is_none())
    }

    fn change(&self) {
        match self.lock() {
            Some(lock) => {
                let mut state = self.entry.locks().state.lock();
                let taken = state.table(self.space).take(lock);
                debug_assert!(taken.is_ok(), "nobody else took one since it was free");
            }
            None => self.entry.unlock(self.space, self.owner, self.span),
        }
    }

    fn give_up(&self) {
        let is_weaker = |lock: &Lock<Owner>| lock.kind == LockKind::Shared;
        let Some(lock) = self.lock().filter(is_weaker) else {
            return;
        };
        let mut state = self.entry.locks().state.lock();
        let table = state.table(self.space);
        let mut rest = self.span;
        while let Some(held) = table.held.held_in(self.owner, rest) {
            if held.kind == LockKind::Exclusive {
                let span = Span {
                    first: held.span.first.max(rest.first),
                    last: held.span.last.min(rest.last),
                };
                let taken = table.take(Lock { span, ..lock });
                debug_assert!(taken.is_ok(), "nobody has one beside an exclusive one");
            }
            if held.span.last >= rest.last {
                break;
            }
            rest.first = held.span.last + 1;
        }
    }
}

/// The first lock with bytes at or behind `from` that the owner has who is
/// `asked` for, of the file that [`KnownLocks::file`] stands for.
pub fn first_held(file: u64, asked: &LockRequest, from: u64) -> Option<(LockKind, Span)> {
    if from > LAST_BYTE {
        return None;
    }
    let entry = Entry::by_key(file as usize)?;
    let owner = Owner {
        address: asked.owner as usize,
        number: 0,
        pid: 0,
        taker: -1,
    };
    let space = match asked.is_whole {
        true => Space::Whole,
        false => Space::Records,
    };
    let behind = Span {
        first: from,
        last: LAST_BYTE,
    };
    let mut state = entry.locks().state.lock();
    let held = state.table(space).held.held_in(owner, behind)?;
    Some((held.kind, held.span))
}

/// Dropping the last use of an entry without locks removes it.
impl Drop for Entry {
    fn drop(&mut self) {
        let mut files = bucket(self.key).lock();
        self.locks = None;
        let unused = files.get(&self.key).is_some_and(|locks| {
            let state = locks.state.lock();
            Arc::strong_count(locks) == 1
                && state.whole.held.is_empty()
                && state.records.held.is_empty()
                && state.leases.is_empty()
        });
        if unused {
            files.remove(&self.key);
        }
    }
}

/// Notes that `waiter` waits for `lock` until `holder` lets go of what is in
/// the way, in place of what it waited for before. Returns false if the holder
/// waits, through any number of others, for the owner of `lock`.
fn record(waiter: &Waiter, lock: &Lock<Owner>, holder: Owner) -> bool {
    let mut waits = WAITS.lock();
    waits.remove(&waiter.place());
    if !lock.owner.is_process() || !holder.is_process() {
        return true;
    }
    // Each holder that is reached is looked at once.
    let mut reached = Vec::from([holder.address]);
    let mut next = 0;
    while let Some(&holder) = reached.get(next) {
        if holder == waiter.owner {
            return false;
        }
        for (_, &other) in waits.range((holder, i32::MIN)..=(holder, i32::MAX)) {
            if !reached.contains(&other) {
                reached.push(other);
            }
        }
        next += 1;
    }
    waits.insert(waiter.place(), holder.address);
    true
}

/// The open file behind `file`, if its filesystem keeps the locks on it itself:
/// those of `flock` for the `whole` file, or else those of `fcntl`.
fn keeper(file: &OpenFile, whole: bool) -> Option<&Arc<dyn Inode>> {
    file.inode().filter(|inode| inode.keeps_locks(whole))
}

/// The same if a server has them as well as the kernel.
fn sharer(file: &OpenFile, whole: bool) -> Option<&Arc<dyn Inode>> {
    file.inode().filter(|inode| inode.shares_locks(whole))
}

/// Whether a file that is open for `access` may have a lock of `kind` that not
/// only its users here see.
fn allows(access: AccessMode, kind: LockKind) -> bool {
    match kind {
        LockKind::Shared => access.readable(),
        LockKind::Exclusive => access.writable(),
    }
}

/// Asks `keeper` to take a lock or to let go of one.
fn ask(keeper: &Arc<dyn Inode>, lock: &LockRequest, waits: bool) -> Result<(), Errno> {
    keeper.set_lock(lock, waits).map_err(|err| match err {
        Errno::EINTR => signal::interrupted(Restart::Sys),
        err => err,
    })
}

/// `flock`. A lock of the other kind is given up before the new one is
/// taken, as on Linux, so a conversion that fails loses it.
pub fn flock(file: &OpenFile, operation: u32) -> Result<u64, Errno> {
    // The kernel's own tests lock files from a kernel thread.
    let taker = Taker::current();
    let owner = Owner {
        taker: taker.pid,
        ..Owner::description(file)
    };
    let wait = operation & FlockOp::LOCK_NB.0 == 0;
    let kind = match FlockOp(operation & !FlockOp::LOCK_NB.0) {
        FlockOp::LOCK_SH => Some(LockKind::Shared),
        FlockOp::LOCK_EX => Some(LockKind::Exclusive),
        FlockOp::LOCK_UN => None,
        _ => return Err(Errno::EINVAL),
    };
    key(file)?;
    if let Some(keeper) = keeper(file, true) {
        let lock = LockRequest {
            owner: owner.address as u64,
            kind,
            span: Span::FILE,
            is_whole: true,
        };
        return ask(keeper, &lock, wait).map(|()| 0);
    }
    let server = sharer(file, true);
    let Some(kind) = kind else {
        if let Some(entry) = Entry::existing(file) {
            entry.let_go(Space::Whole, owner, Span::FILE, server)?;
        }
        return Ok(0);
    };
    let entry = Entry::of(file)?;
    if server.is_some() {
        // For the server it is one of `fcntl`, which changes in one step.
        if !file.access().is_some_and(|access| allows(access, kind)) {
            return Err(Errno::EBADF);
        }
    } else {
        let mut state = entry.locks().state.lock();
        match state.whole.held.kind_of(owner) {
            Some(held) if held == kind => return Ok(0),
            Some(_) => state.whole.unlock(owner, Span::FILE),
            None => {}
        }
    }
    file.unlock_on_release(description_released);
    let lock = Lock {
        owner,
        kind,
        span: Span::FILE,
    };
    let waiting = wait.then_some(taker.thread);
    entry.lock(Space::Whole, lock, waiting, server)?;
    Ok(0)
}

/// The record lock commands of `fcntl` on descriptor `fd` of `files`, with
/// the lock the caller passed, which `F_GETLK` answers with another.
pub fn fcntl(
    files: &FdTable,
    fd: i32,
    command: FcntlCmd,
    flock: &Flock,
) -> Result<Option<Flock>, Errno> {
    let file = files.get(fd)?;
    let access = file.access().ok_or(Errno::EBADF)?;
    let of_description = matches!(
        command,
        FcntlCmd::F_OFD_GETLK | FcntlCmd::F_OFD_SETLK | FcntlCmd::F_OFD_SETLKW
    );
    if of_description && flock.l_pid != 0 {
        return Err(Errno::EINVAL);
    }
    let taker = Taker::current();
    let owner = match of_description {
        true => Owner::description(&file),
        false => Owner::table(files, taker.pid),
    };
    let kind = match LockType(flock.l_type) {
        LockType::F_RDLCK => Some(LockKind::Shared),
        LockType::F_WRLCK => Some(LockKind::Exclusive),
        LockType::F_UNLCK => None,
        _ => return Err(Errno::EINVAL),
    };
    let span = span(&file, flock)?;
    let keeper = keeper(&file, false);
    let server = sharer(&file, false);
    let request = LockRequest {
        owner: owner.address as u64,
        kind,
        span,
        is_whole: false,
    };

    if matches!(command, FcntlCmd::F_GETLK | FcntlCmd::F_OFD_GETLK) {
        // A description may ask with `F_UNLCK` for what it has itself.
        if kind.is_none() && (!of_description || keeper.is_some()) {
            return Err(Errno::EINVAL);
        }
        let known = keeper.is_none().then(|| Entry::existing(&file)).flatten();
        let known = known.and_then(|entry| {
            let held = &entry.locks().state.lock().records.held;
            match kind {
                Some(kind) => held.conflict(&Lock { owner, kind, span }),
                None => held.held_in(owner, span),
            }
        });
        let elsewhere = keeper.or(server.filter(|_| kind.is_some()));
        let conflict = match elsewhere.filter(|_| known.is_none()) {
            Some(elsewhere) => elsewhere.lock_conflict(&request)?.map(|held| Lock {
                owner: Owner {
                    address: 0,
                    number: 0,
                    pid: if of_description { -1 } else { held.owner },
                    taker: -1,
                },
                kind: held.kind,
                span: held.span,
            }),
            None => known,
        };
        return Ok(Some(match conflict {
            Some(held) => describe(&held),
            None => Flock {
                l_type: LockType::F_UNLCK.0,
                ..*flock
            },
        }));
    }
    let Some(kind) = kind else {
        if let Some(keeper) = keeper {
            ask(keeper, &request, false)?;
        } else if let Some(entry) = Entry::existing(&file) {
            entry.let_go(Space::Records, owner, span, server)?;
        }
        return Ok(None);
    };
    if !allows(access, kind) {
        return Err(Errno::EBADF);
    }
    let wait = matches!(command, FcntlCmd::F_SETLKW | FcntlCmd::F_OFD_SETLKW);
    // Another thread may have closed the descriptor meanwhile, before there
    // was a lock to give up with it.
    let still_open = || files.get(fd).is_ok_and(|now| Arc::ptr_eq(&now, &file));
    if let Some(keeper) = keeper {
        crate::fs::watch_closes(files);
        ask(keeper, &request, wait)?;
        if !of_description && !still_open() {
            let undo = LockRequest {
                kind: None,
                ..request
            };
            let _ = keeper.set_lock(&undo, false);
            return Err(Errno::EBADF);
        }
        return Ok(None);
    }
    match of_description {
        true => file.unlock_on_release(description_released),
        false => crate::fs::watch_closes(files),
    }
    let entry = Entry::of(&file)?;
    let waiting = wait.then_some(taker.thread);
    let lock = Lock { owner, kind, span };
    let taken = entry.lock(Space::Records, lock, waiting, server);
    if of_description || still_open() {
        return taken.map(|()| None);
    }
    if taken.is_ok() {
        let _ = entry.let_go(Space::Records, owner, span, server);
    }
    if let Some(server) = server {
        // It may have met the owner after the last descriptor was closed.
        server.leave_locks(&request, None);
    }
    Err(taken.err().unwrap_or(Errno::EBADF))
}

/// The bytes `flock` names in `file`.
fn span(file: &OpenFile, flock: &Flock) -> Result<Span, Errno> {
    let base = match Whence::from_raw(flock.l_whence as u32)? {
        Whence::Set => 0,
        Whence::Cur => file.position(),
        Whence::End => file.stat().size as u64,
        Whence::Data | Whence::Hole => return Err(Errno::EINVAL),
    };
    let start = i64::try_from(base)
        .ok()
        .and_then(|base| base.checked_add(flock.l_start))
        .ok_or(Errno::EOVERFLOW)?;
    // A negative length names the bytes before the start, and 0 all from
    // there on.
    let (first, last) = match flock.l_len {
        0 => (start, i64::MAX),
        len @ 1.. => (start, start.checked_add(len - 1).ok_or(Errno::EOVERFLOW)?),
        len => (start.checked_add(len).ok_or(Errno::EINVAL)?, start - 1),
    };
    match (u64::try_from(first), u64::try_from(last)) {
        (Ok(first), Ok(last)) => Ok(Span { first, last }),
        _ => Err(Errno::EINVAL),
    }
}

/// What `F_GETLK` says of a lock that is in the way.
fn describe(held: &Lock<Owner>) -> Flock {
    let kind = match held.kind {
        LockKind::Shared => LockType::F_RDLCK,
        LockKind::Exclusive => LockType::F_WRLCK,
    };
    Flock {
        l_type: kind.0,
        l_whence: 0,
        _pad: 0,
        l_start: held.span.first as i64,
        l_len: match held.span.last {
            LAST_BYTE => 0,
            last => (last - held.span.first + 1) as i64,
        },
        l_pid: shown_owner(held.owner.pid),
        _pad2: 0,
    }
}

/// The number of owner `pid` for the caller: -1 for a description, and 0
/// for a process it cannot name.
fn shown_owner(pid: i32) -> i32 {
    match pid {
        -1 => -1,
        pid => process::shown(pid),
    }
}

/// Gives up what the description `file`, which goes away, owns.
fn description_released(file: &OpenFile) {
    let owner = Owner::description(file);
    release(file, Space::Whole, owner);
    release(file, Space::Records, owner);
    if let Some(entry) = Entry::existing(file) {
        let locks = entry.locks();
        let _ = locks.state.lock().leases.release(locks, owner);
    }
}

/// Gives up the record locks on `file` of the process that closed a
/// descriptor of it.
pub fn descriptor_closed(table: &FdTable, file: &OpenFile) {
    let owner = Owner {
        address: (&raw const *table).addr(),
        number: 0,
        pid: 0,
        taker: -1,
    };
    release(file, Space::Records, owner);
}

/// `/proc/locks`: the locks that are held. A piece goes on in the file, by its
/// key, that the last one ended in. No file has the key 0, which is where the
/// first piece starts.
pub fn table(piece: &mut Piece) {
    let mut from = piece.from() as usize;
    for files in &FILES[number_of(from)..] {
        while !piece.is_over() {
            let found = files
                .lock()
                .range(from..)
                .next()
                .map(|(&key, locks)| Entry {
                    key,
                    locks: Some(locks.clone()),
                });
            let Some(entry) = found else {
                break;
            };
            list(&entry, piece);
            from = entry.key + 1;
        }
        from = 0;
    }
}

/// Writes the locks on one file: the leases, and then those of each kind by
/// owner and by where they start.
fn list(entry: &Entry, piece: &mut Piece) {
    let (at, file) = (entry.key as u64, entry.locks());
    file.state.lock().leases.list(file, at, piece);
    for (kind, space) in [(2, Space::Whole), (3, Space::Records)] {
        loop {
            let last = piece.last();
            if last.at == at && last.within > kind {
                break;
            }
            let last = (last.at == at && last.within == kind).then(|| {
                let [owner, first] = last.key;
                let owner = Owner {
                    address: (owner >> 64) as usize,
                    number: owner as u64,
                    pid: 0,
                    taker: -1,
                };
                (owner, first as u64)
            });
            let some: Vec<_> = {
                let mut state = file.state.lock();
                state.table(space).held.after(last).take(MOST).collect()
            };
            if some.is_empty() {
                break;
            }
            for held in some {
                let place = Place {
                    at,
                    within: kind,
                    key: [owner_key(held.owner), held.span.first.into()],
                    ..Place::default()
                };
                if !piece.passes(place) {
                    return;
                }
                show(file, space, &held, piece);
            }
        }
    }
}

/// Owners in their order.
fn owner_key(owner: Owner) -> u128 {
    (owner.address as u128) << 64 | u128::from(owner.number)
}

/// Writes one of them, unless its owner is of no process that the reader sees.
fn show(file: &FileLocks, space: Space, held: &Lock<Owner>, piece: &mut Piece) {
    let owner = shown_owner(match space {
        Space::Whole => held.owner.taker,
        Space::Records => held.owner.pid,
    });
    if owner == 0 {
        return;
    }
    let class = match (space, held.owner.pid) {
        (Space::Whole, _) => "FLOCK ",
        (Space::Records, _) if held.owner.number != 0 => "POSIX ",
        (Space::Records, -1) => "OFDLCK",
        (Space::Records, _) => "POSIX ",
    };
    let (dev, ino) = file.id;
    let kind = match held.kind {
        LockKind::Shared => "READ ",
        LockKind::Exclusive => "WRITE",
    };
    let last = match held.span.last {
        LAST_BYTE => String::from("EOF"),
        last => format!("{last}"),
    };
    let number = piece.count();
    let _ = writeln!(
        piece.lines,
        "{number}: {class} ADVISORY  {kind} {} {:02x}:{:02x}:{ino} {} {last}",
        owner, dev.major, dev.minor, held.span.first
    );
}
