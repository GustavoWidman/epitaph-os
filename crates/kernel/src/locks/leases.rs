//! Leases belong to open descriptions. The inode counts each open before
//! looking here, including opens waiting for a break. A grant checks those
//! counts under the same state lock that protects the leases.
//!
//! As on Linux, a break has an absolute deadline. Blocking callers sleep
//! until the earliest relevant deadline. For a nonblocking break with no
//! waiter, the next observer applies the timeout before using the lease.

use alloc::{sync::Arc, vec::Vec};
use core::{
    fmt::Write,
    sync::atomic::{AtomicI32, Ordering},
    time::Duration,
};

use abi::{Errno, LockType, OpenFlags};
use cred::Capability;
use vfs::{AccessMode, FileType, Inode, OpenFile, Path, Result};

use super::{description_released, shown_owner, Entry, FileLocks, Owner};
use crate::{
    fs::text::Place,
    process::{
        self, current,
        signal::{self, Restart},
    },
    procfs::Piece,
    sched,
    sigio::Notice,
    time::{self, Instant},
};

pub static ENABLED: AtomicI32 = AtomicI32::new(1);
pub static BREAK_TIME: AtomicI32 = AtomicI32::new(45);

#[derive(Default)]
pub(super) struct Leases {
    held: Vec<Lease>,
    waiting: Vec<Breaker>,
}

pub(super) struct Lease {
    pub owner: Owner,
    pub notice: Arc<Notice>,
    pub kind: LockType,
    // A writer may request release while a reader is already waiting for
    // a downgrade. Each request keeps its original deadline.
    pub downgrade: Option<Instant>,
    pub unlock: Option<Instant>,
}

impl Lease {
    fn breaking(&self) -> bool {
        self.unlock.is_some() || self.downgrade.is_some()
    }

    fn target(&self) -> LockType {
        if self.unlock.is_some() {
            LockType::F_UNLCK
        } else if self.downgrade.is_some() {
            LockType::F_RDLCK
        } else {
            self.kind
        }
    }

    fn conflicts(&self, write: bool) -> bool {
        write || self.kind == LockType::F_WRLCK
    }

    fn request(&mut self, write: bool, deadline: Instant) -> bool {
        if self.unlock.is_some() || !self.conflicts(write) {
            return false;
        }
        if write {
            self.unlock = Some(deadline);
        } else if self.downgrade.is_none() {
            self.downgrade = Some(deadline);
        } else {
            return false;
        }
        true
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.notice.end_lease();
    }
}

struct Breaker {
    pid: i32,
    tid: i32,
    write: bool,
}

impl Leases {
    pub(super) fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    pub(super) fn held(&self) -> &[Lease] {
        &self.held
    }

    /// Adds one that the last kernel had given.
    pub(super) fn go_on(&mut self, lease: Lease) {
        self.held.push(lease);
    }

    pub(super) fn release(&mut self, locks: &FileLocks, owner: Owner) -> Result<()> {
        let index = self
            .held
            .iter()
            .position(|lease| lease.owner == owner)
            .ok_or(Errno::EAGAIN)?;
        self.held.swap_remove(index);
        locks.changed.wake_all();
        Ok(())
    }

    pub(super) fn expire(&mut self, locks: &FileLocks) {
        if self.held.is_empty() {
            return;
        }
        let now = time::now();
        let mut changed = false;
        self.held.retain_mut(|lease| {
            if lease.unlock.is_some_and(|when| when <= now) {
                changed = true;
                return false;
            }
            if lease.downgrade.is_some_and(|when| when <= now) {
                lease.kind = LockType::F_RDLCK;
                lease.downgrade = None;
                changed = true;
            }
            true
        });
        if changed {
            locks.changed.wake_all();
        }
    }

    /// None once the opener can go ahead, NEVER for an untimed break.
    fn deadline(&self, write: bool) -> Option<Instant> {
        self.held
            .iter()
            .filter(|lease| lease.conflicts(write))
            .flat_map(|lease| [lease.downgrade, lease.unlock])
            .flatten()
            .min()
    }

    /// Writes the leases on the file whose place is `at` in `piece`, unless
    /// that is past them.
    pub(super) fn list(&mut self, locks: &FileLocks, at: u64, piece: &mut Piece) {
        const KIND: u64 = 1;
        let last = piece.last();
        let from = match last.within {
            _ if last.at != at => 0,
            KIND => last.key[1] as usize + 1,
            _ => return,
        };
        self.expire(locks);
        let (dev, ino) = locks.id;
        for (index, lease) in self.held.iter().enumerate().skip(from) {
            let place = Place {
                at,
                within: KIND,
                key: [0, index as u128],
                ..Place::default()
            };
            if !piece.passes(place) {
                return;
            }
            let pid = shown_owner(lease.owner.pid);
            if pid == 0 {
                continue;
            }
            let number = piece.count();
            let out = &mut piece.lines;
            let state = if lease.breaking() {
                "BREAKING  "
            } else {
                "ACTIVE    "
            };
            let kind = match lease.target() {
                LockType::F_WRLCK => "WRITE",
                LockType::F_RDLCK => "READ",
                _ => "UNLCK",
            };
            let _ = writeln!(
                out,
                "{number}: LEASE  {state}{kind} {pid} {:02x}:{:02x}:{ino} 0 EOF",
                dev.major, dev.minor
            );
            // The holders are either a single writer or all readers.
            // A conflicting request blocks on the first one.
            if index != 0 {
                continue;
            }
            for waiter in &self.waiting {
                let pid = shown_owner(waiter.pid);
                if pid != 0 && lease.conflicts(waiter.write) {
                    let kind = if waiter.write { "WRITE" } else { "READ" };
                    let _ = writeln!(
                        out,
                        "{number}: -> LEASE  BREAKER   {kind} {pid} <none>:0 0 EOF"
                    );
                }
            }
        }
    }
}

/// The requested type while a break is pending. A pending unlock still
/// owns a lease and therefore still supplies O_ASYNC.
fn target(file: &OpenFile) -> Option<LockType> {
    let entry = Entry::existing(file)?;
    let locks = entry.locks();
    let mut state = locks.state.lock();
    state.leases.expire(locks);
    let owner = Owner::description(file);
    state
        .leases
        .held
        .iter()
        .find(|lease| lease.owner == owner)
        .map(Lease::target)
}

pub fn get(file: &OpenFile) -> Result<u64> {
    if file.is_path_only() {
        return Err(Errno::EBADF);
    }
    Ok(target(file).unwrap_or(LockType::F_UNLCK).0 as u64)
}

/// Report the lease's asynchronous notification registration without
/// holding a strong reference to the description until timeout.
pub fn flags(file: &OpenFile) -> OpenFlags {
    let flags = file.flags();
    if file
        .path()
        .is_some_and(|p| p.file_type() == FileType::Regular)
        && target(file).is_some()
    {
        flags | OpenFlags::FASYNC
    } else {
        flags
    }
}

pub fn set(file: &OpenFile, fd: i32, arg: i32) -> Result<u64> {
    let access = file.access().ok_or(Errno::EBADF)?;
    // Linux rejects directories before checking ownership. Other file
    // types go through the owner check before the filesystem is asked.
    if file.path().is_some_and(Path::is_dir) {
        return Err(Errno::EINVAL);
    }
    let kind = LockType(i16::try_from(arg).map_err(|_| Errno::EINVAL)?);
    if !matches!(
        kind,
        LockType::F_RDLCK | LockType::F_WRLCK | LockType::F_UNLCK
    ) {
        return Err(Errno::EINVAL);
    }
    let cred = process::cred();
    if file.stat().uid != cred.fsuid && !cred.capable(Capability::Lease) {
        return Err(Errno::EACCES);
    }
    let path = file
        .path()
        .filter(|path| path.file_type() == FileType::Regular)
        .ok_or(Errno::EINVAL)?;
    path.inode().usage().ok_or(Errno::EINVAL)?;
    let owner = Owner {
        pid: current().process().pid(),
        ..Owner::description(file)
    };
    let entry = Entry::of(file)?;
    let locks = entry.locks();
    let mut state = locks.state.lock();
    let leases = &mut state.leases;
    leases.expire(locks);
    if kind == LockType::F_UNLCK {
        leases.release(locks, owner)?;
        return Ok(0);
    }
    let exclusive = kind == LockType::F_WRLCK;
    if !exclusive && access != AccessMode::Read {
        return Err(Errno::EAGAIN);
    }
    vfs::FileUsage::check_lease(path.inode(), exclusive, break_leases)?;
    if let Some(lease) = leases.held.iter_mut().find(|lease| lease.owner == owner) {
        if lease.breaking() && (exclusive || lease.kind == LockType::F_RDLCK) {
            return Err(Errno::EAGAIN);
        }
        lease.kind = kind;
        lease.downgrade = None;
        lease.notice = Notice::lease(file, fd);
        locks.changed.wake_all();
    } else {
        if leases.held.iter().any(|lease| lease.unlock.is_some()) {
            return Err(Errno::EAGAIN);
        }
        if ENABLED.load(Ordering::Relaxed) == 0 {
            return Err(Errno::EINVAL);
        }
        file.unlock_on_release(description_released);
        leases.held.push(Lease {
            owner,
            notice: Notice::lease(file, fd),
            kind,
            downgrade: None,
            unlock: None,
        });
    }
    Ok(0)
}

pub(super) fn break_leases(inode: &Arc<dyn Inode>, write: bool, nonblocking: bool) -> Result<()> {
    let Some(entry) = Entry::by_key(Arc::as_ptr(inode).addr()) else {
        return Ok(());
    };
    let locks = entry.locks();
    let mut notices = Vec::new();
    let mut state = locks.state.lock();
    let leases = &mut state.leases;
    leases.expire(locks);
    let deadline = match BREAK_TIME.load(Ordering::Relaxed) {
        ..=0 => Instant::NEVER,
        seconds => time::now() + Duration::from_secs(seconds as u64),
    };
    for lease in &mut leases.held {
        if lease.request(write, deadline) {
            notices.push(lease.notice.lease_break());
        }
    }
    if leases.deadline(write).is_none() {
        return Ok(());
    }
    drop(state);
    // A writer can add a shorter deadline to an existing downgrade.
    if write && !notices.is_empty() {
        locks.changed.wake_all();
    }
    for notice in notices {
        notice.send();
    }
    if nonblocking || !sched::may_wait() {
        return Err(Errno::EAGAIN);
    }

    let task = sched::current();
    let thread = task.user();
    let tid = thread.map_or(0, |t| t.tid());
    if let Some(thread) = thread {
        locks.state.lock().leases.waiting.push(Breaker {
            pid: thread.process().pid(),
            tid,
            write,
        });
    }
    let result = wait(locks, write, thread.is_some());
    if thread.is_some() {
        locks
            .state
            .lock()
            .leases
            .waiting
            .retain(|waiter| waiter.tid != tid);
    }
    result
}

/// Each sleep ends on a change of deadline, including release of the last
/// conflicting lease. The wait queue arms and removes the task's timer.
fn wait(locks: &FileLocks, write: bool, interruptible: bool) -> Result<()> {
    loop {
        let until = {
            let mut state = locks.state.lock();
            state.leases.expire(locks);
            let Some(until) = state.leases.deadline(write) else {
                return Ok(());
            };
            until
        };
        let deadline = (until != Instant::NEVER).then_some(until);
        let changed = || {
            let state = locks.state.lock();
            (state.leases.deadline(write) != Some(until)).then_some(())
        };
        if interruptible {
            signal::wait(&locks.changed, deadline, Restart::Sys, changed)?;
        } else {
            locks.changed.wait_until_deadline(deadline, changed);
        }
    }
}
