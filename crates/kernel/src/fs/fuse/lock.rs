//! Locks on servers' files, for servers that keep them themselves: others may
//! use the same files without this kernel.
//!
//! No lock is known here. The server lets go of those of `fcntl` when it hears
//! that a descriptor closes, and of those of `flock` when the open file does.

use core::sync::atomic::Ordering;

use ::fuse::{
    answer,
    proto::{flags, FileLock, LkIn, LK_FLOCK},
    request::Request,
};
use abi::{Errno, LockType};
use vfs::{Lock, LockKind, LockRequest, Span};

use super::{node::own_table, open::View};

type Result<T> = core::result::Result<T, Errno>;

impl View {
    pub fn has_own_locks(&self, whole: bool) -> bool {
        let flag = match whole {
            true => flags::FLOCK_LOCKS,
            false => flags::POSIX_LOCKS,
        };
        !self.node.is_dir() && self.node.connection.has(flag)
    }

    /// Whether the server may have locks on the file that programs here took. No
    /// other kernel could let go of them, as it has another name for their
    /// owner.
    pub fn is_locked(&self) -> bool {
        self.has_locks.load(Ordering::Relaxed) || !self.node.lockers.lock().is_empty()
    }

    /// The server has done what `lock` says, or may have.
    fn note_lock(&self, lock: &LockRequest) {
        let is_of_table = !lock.is_whole && lock.owner == own_table();
        match (is_of_table, lock.kind) {
            (true, Some(_)) => drop(self.node.lockers.lock().insert(lock.owner)),
            (true, None) if lock.span == Span::FILE => {
                self.node.lockers.lock().remove(&lock.owner);
            }
            (false, Some(_)) => self.has_locks.store(true, Ordering::Relaxed),
            // What the open file has locked of single bytes may be left.
            (false, None) if lock.is_whole => self.has_locks.store(false, Ordering::Relaxed),
            (_, None) => {}
        }
    }

    /// `lock` as servers read it, for the process `pid`.
    fn told_lock(&self, lock: &LockRequest, pid: u32) -> LkIn {
        let kind = match lock.kind {
            Some(LockKind::Shared) => LockType::F_RDLCK,
            Some(LockKind::Exclusive) => LockType::F_WRLCK,
            None => LockType::F_UNLCK,
        };
        LkIn {
            fh: self.handle(),
            owner: self.node.connection.lock_owner(lock.owner),
            lock: FileLock {
                start: lock.span.first,
                end: lock.span.last,
                kind: kind.0 as u32,
                pid,
            },
            flags: if lock.is_whole { LK_FLOCK } else { 0 },
            padding: 0,
        }
    }

    pub fn ask_conflict(&self, wanted: &LockRequest) -> Result<Option<Lock<i32>>> {
        let node = &self.node;
        node.check()?;
        let request = Request::get_lock(node.id, self.told_lock(wanted, 0));
        let held = node.connection.ask_for(request, answer::lock)?;
        Ok(held.map(|held| Lock {
            owner: node.connection.process_of(held.pid),
            kind: match held.exclusive {
                true => LockKind::Exclusive,
                false => LockKind::Shared,
            },
            span: Span {
                first: held.start,
                last: held.end,
            },
        }))
    }

    pub fn ask_lock(&self, lock: &LockRequest, waits: bool) -> Result<()> {
        let node = &self.node;
        node.check()?;
        if lock.is_whole {
            // Said when the open file goes, whatever becomes of this one.
            self.flock_owner.store(lock.owner, Ordering::Relaxed);
        }
        let pid = match lock.kind {
            Some(_) => node.connection.own_pid(),
            None => 0,
        };
        let request = Request::set_lock(node.id, self.told_lock(lock, pid), waits);
        let answer = match lock.kind {
            Some(_) => node.connection.ask(request),
            // Others wait for it to go.
            None => node.connection.ask_owing(request),
        };
        // Of one that was interrupted nobody knows.
        if matches!(answer, Ok(_) | Err(Errno::EINTR)) {
            self.note_lock(lock);
        }
        answer.map(drop)
    }
}
