//! File leases, `flock`, and the record locks of `fcntl`.
//!
//! An open file description owns what `flock` and the `F_OFD_*` commands
//! take and gives it up when its last descriptor closes. The descriptor
//! table, so a process, owns what `F_SETLK` takes, and gives up all it has
//! on a file when it closes any descriptor of that file. The locks of
//! `flock` and those of `fcntl` do not see each other.
//!
//! An open description also owns a lease until its last close. Conflicting
//! opens and truncates request a break and wait on the data inode's queue
//! until every conflicting holder downgrades, unlocks or times out.
//!
//! A file has an entry here while something holds or awaits a lock on it.
//! Whoever does keeps the file open, so its inode's address names it.

pub mod leases;

use alloc::{collections::BTreeMap, format, string::String, sync::Arc, vec::Vec};

use abi::{Errno, FcntlCmd, Flock, FlockOp, LockType};
use vfs::{Dev, FdTable, Lock, LockKind, Locks, OpenFile, Span, Whence, LAST_BYTE};

use crate::{
    process::{
        self, current,
        signal::{self, Restart},
    },
    sched::WaitQueue,
    sync::SpinLock,
};

/// Every file with an entry, by its [`key`], spread over several locks.
static FILES: [SpinLock<BTreeMap<usize, Arc<FileLocks>>>; 16] =
    [const { SpinLock::new(BTreeMap::new()) }; 16];

/// The processes that wait for another's record lock, to find those that
/// would wait for each other.
static WAITS: SpinLock<Vec<Wait>> = SpinLock::new(Vec::new());

struct FileLocks {
    state: SpinLock<State>,
    /// Those who wait for a lock on the file, woken by any change.
    changed: WaitQueue,
}

#[derive(Default)]
struct State {
    /// Device and inode of advisory locks. Leases can name other views
    /// of the inode, each with its own numbers.
    id: Option<(Dev, u64)>,
    /// What `flock` took, each of the whole file.
    whole: Locks<Owner>,
    records: Locks<Owner>,
    leases: leases::Leases,
}

impl State {
    fn locks(&mut self, space: Space) -> &mut Locks<Owner> {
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
    /// Either gives up its locks before it goes away.
    address: usize,
    /// The process that took the lock, or -1 for a description's.
    pid: i32,
}

impl PartialEq for Owner {
    fn eq(&self, other: &Self) -> bool {
        self.address == other.address
    }
}

impl Eq for Owner {}

impl Owner {
    fn description(file: &OpenFile) -> Self {
        Self {
            address: (&raw const *file).addr(),
            pid: -1,
        }
    }

    fn table(table: &FdTable) -> Self {
        Self {
            address: (&raw const *table).addr(),
            pid: current().thread().process().pid(),
        }
    }

    /// Whether a wait for it counts when deadlocks are looked for: any
    /// process that has a description open may let go of its locks.
    fn is_process(self) -> bool {
        self.pid != -1
    }
}

/// `waiter` waits on `file` for a lock that `holder`'s is in the way of.
struct Wait {
    file: usize,
    waiter: usize,
    holder: usize,
    thread: i32,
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
    // Allocations are at least 16 bytes apart.
    &FILES[(key >> 4 ^ key >> 10) % FILES.len()]
}

/// The entry of `file`, while the caller uses it.
struct Entry {
    key: usize,
    locks: Option<Arc<FileLocks>>,
}

impl Entry {
    /// `file`'s entry, made if there is none.
    fn of(file: &OpenFile) -> Result<Self, Errno> {
        let entry = Self::for_key(key(file)?);
        entry.locks().state.lock().id.get_or_insert_with(|| {
            let stat = file.stat();
            (Dev::decode(stat.dev), stat.ino)
        });
        Ok(entry)
    }

    fn for_key(key: usize) -> Self {
        let mut files = bucket(key).lock();
        let locks = files.entry(key).or_insert_with(|| {
            Arc::new(FileLocks {
                state: SpinLock::new(State::default()),
                changed: WaitQueue::new(),
            })
        });
        Self {
            key,
            locks: Some(locks.clone()),
        }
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

    /// Lets everyone who waits for a lock on the file look again. The
    /// caller still has the state's lock, so no one is missed who saw the
    /// file as it was.
    fn changed(&self) {
        WAITS.lock().retain(|wait| wait.file != self.key);
        self.locks().changed.wake_all();
    }

    fn unlock(&self, space: Space, owner: Owner, span: Span) {
        let mut state = self.locks().state.lock();
        if state.locks(space).unlock(owner, span) {
            self.changed();
        }
    }

    /// Takes `lock`. While another is in its way, fails with `EAGAIN`, or
    /// waits: until a signal comes, or not at all if the one in the way
    /// waits for the caller already, which is `EDEADLK`.
    fn lock(&self, space: Space, lock: Lock<Owner>, wait: bool) -> Result<(), Errno> {
        let locks = self.locks();
        let thread = current().thread().tid();
        let attempt = || {
            let mut state = locks.state.lock();
            let held = state.locks(space);
            let Some(other) = held.conflict(&lock) else {
                held.lock(lock);
                // A lock that replaces a stronger one lets others in.
                self.changed();
                return Some(Ok(()));
            };
            if !wait {
                return Some(Err(Errno::EAGAIN));
            }
            if lock.owner.is_process() && other.owner.is_process() {
                let wait = Wait {
                    file: self.key,
                    waiter: lock.owner.address,
                    holder: other.owner.address,
                    thread,
                };
                if !record(wait) {
                    return Some(Err(Errno::EDEADLK));
                }
            }
            None
        };
        let outcome = signal::wait(&locks.changed, None, Restart::Sys, attempt);
        if wait {
            WAITS.lock().retain(|wait| wait.thread != thread);
        }
        outcome?.expect("no deadline")
    }
}

/// Dropping the last use of an entry without locks removes it.
impl Drop for Entry {
    fn drop(&mut self) {
        let mut files = bucket(self.key).lock();
        self.locks = None;
        let unused = files.get(&self.key).is_some_and(|locks| {
            let state = locks.state.lock();
            Arc::strong_count(locks) == 1
                && state.whole.is_empty()
                && state.records.is_empty()
                && state.leases.is_empty()
        });
        if unused {
            files.remove(&self.key);
        }
    }
}

/// Notes `wait`, in place of what its thread waited for before. Returns
/// false if the holder waits, through any number of others, for the waiter.
fn record(wait: Wait) -> bool {
    let mut waits = WAITS.lock();
    waits.retain(|other| other.thread != wait.thread);
    // Each holder that is reached is looked at once.
    let mut reached = Vec::from([wait.holder]);
    let mut next = 0;
    while let Some(&holder) = reached.get(next) {
        if holder == wait.waiter {
            return false;
        }
        for other in waits.iter().filter(|other| other.waiter == holder) {
            if !reached.contains(&other.holder) {
                reached.push(other.holder);
            }
        }
        next += 1;
    }
    waits.push(wait);
    true
}

/// `flock`. A lock of the other kind is given up before the new one is
/// taken, as on Linux, so a conversion that fails loses it.
pub fn flock(file: &OpenFile, operation: u32) -> Result<u64, Errno> {
    let owner = Owner::description(file);
    let wait = operation & FlockOp::LOCK_NB.0 == 0;
    let kind = match FlockOp(operation & !FlockOp::LOCK_NB.0) {
        FlockOp::LOCK_SH => LockKind::Shared,
        FlockOp::LOCK_EX => LockKind::Exclusive,
        FlockOp::LOCK_UN => {
            key(file)?;
            if let Some(entry) = Entry::existing(file) {
                entry.unlock(Space::Whole, owner, Span::FILE);
            }
            return Ok(0);
        }
        _ => return Err(Errno::EINVAL),
    };
    let entry = Entry::of(file)?;
    {
        let mut state = entry.locks().state.lock();
        let held = state.whole.iter().find(|held| held.owner == owner).copied();
        match held {
            Some(held) if held.kind == kind => return Ok(0),
            Some(_) => {
                state.whole.unlock(owner, Span::FILE);
                entry.changed();
            }
            None => {}
        }
    }
    file.unlock_on_release(description_released);
    let lock = Lock {
        owner,
        kind,
        span: Span::FILE,
    };
    entry.lock(Space::Whole, lock, wait)?;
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
    let owner = match of_description {
        true => Owner::description(&file),
        false => Owner::table(files),
    };
    let kind = match LockType(flock.l_type) {
        LockType::F_RDLCK => Some(LockKind::Shared),
        LockType::F_WRLCK => Some(LockKind::Exclusive),
        LockType::F_UNLCK => None,
        _ => return Err(Errno::EINVAL),
    };
    let span = span(&file, flock)?;

    if matches!(command, FcntlCmd::F_GETLK | FcntlCmd::F_OFD_GETLK) {
        let kind = kind.ok_or(Errno::EINVAL)?;
        let wanted = Lock { owner, kind, span };
        let conflict = Entry::existing(&file)
            .and_then(|entry| entry.locks().state.lock().records.conflict(&wanted));
        return Ok(Some(match conflict {
            Some(held) => describe(&held),
            None => Flock {
                l_type: LockType::F_UNLCK.0,
                ..*flock
            },
        }));
    }
    let Some(kind) = kind else {
        if let Some(entry) = Entry::existing(&file) {
            entry.unlock(Space::Records, owner, span);
        }
        return Ok(None);
    };
    let allowed = match kind {
        LockKind::Shared => access.readable(),
        LockKind::Exclusive => access.writable(),
    };
    if !allowed {
        return Err(Errno::EBADF);
    }
    match of_description {
        true => file.unlock_on_release(description_released),
        false => crate::fs::watch_closes(files),
    }
    let wait = matches!(command, FcntlCmd::F_SETLKW | FcntlCmd::F_OFD_SETLKW);
    let entry = Entry::of(&file)?;
    entry.lock(Space::Records, Lock { owner, kind, span }, wait)?;
    // Another thread may have closed the descriptor meanwhile, before there
    // was a lock to give up with it.
    let still_open = || files.get(fd).is_ok_and(|now| Arc::ptr_eq(&now, &file));
    if !of_description && !still_open() {
        entry.unlock(Space::Records, owner, span);
        return Err(Errno::EBADF);
    }
    Ok(None)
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
    if let Some(entry) = Entry::existing(file) {
        let owner = Owner::description(file);
        entry.unlock(Space::Whole, owner, Span::FILE);
        entry.unlock(Space::Records, owner, Span::FILE);
    }
    leases::released(file);
}

/// Gives up the record locks on `file` of the process that closed a
/// descriptor of it.
pub fn descriptor_closed(table: &FdTable, file: &OpenFile) {
    if let Some(entry) = Entry::existing(file) {
        let owner = Owner {
            address: (&raw const *table).addr(),
            pid: 0,
        };
        entry.unlock(Space::Records, owner, Span::FILE);
    }
}

/// `/proc/locks`: the locks that are held.
pub fn table() -> String {
    let mut out = String::new();
    let mut number = 0;
    for files in &FILES {
        let entries: Vec<Entry> = files
            .lock()
            .iter()
            .map(|(&key, locks)| Entry {
                key,
                locks: Some(locks.clone()),
            })
            .collect();
        for entry in entries {
            let file = entry.locks();
            let mut state = file.state.lock();
            state.leases.list(file, &mut out, &mut number);
            let whole = state.whole.iter().map(|held| ("FLOCK ", held));
            let records = state.records.iter().map(|held| match held.owner.pid {
                -1 => ("OFDLCK", held),
                _ => ("POSIX ", held),
            });
            for (class, held) in whole.chain(records) {
                let owner = shown_owner(held.owner.pid);
                if owner == 0 {
                    continue;
                }
                number += 1;
                let (dev, ino) = state.id.expect("advisory lock");
                let kind = match held.kind {
                    LockKind::Shared => "READ ",
                    LockKind::Exclusive => "WRITE",
                };
                let last = match held.span.last {
                    LAST_BYTE => String::from("EOF"),
                    last => format!("{last}"),
                };
                out += &format!(
                    "{number}: {class} ADVISORY  {kind} {} {:02x}:{:02x}:{ino} {} {last}\n",
                    owner, dev.major, dev.minor, held.span.first
                );
            }
        }
    }
    out
}
