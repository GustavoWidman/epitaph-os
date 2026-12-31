//! The locks that the clients of an NFS server have on bytes of files. They are
//! in one table with those that programs here take with `fcntl`, and each is in
//! the way of the others.
//!
//! A server lets go of what a client had when its lease is over and somebody
//! else wants it. So a program that finds such a lock in its way asks the server
//! first, and one that waits asks again from time to time.

use alloc::vec::Vec;
use core::time::Duration;

use abi::Errno;
use handover::sort_by_key;
use vfs::{Inode, Lock, LockKind, OpenFile, Span};

use super::{record::for_each_file, Entry, Owner, Space, Table};
use crate::{
    fs::nfsd,
    kexec::memory::{gather, make_room},
    time::{self, Instant},
};

/// How often one who waits asks whether a client is gone.
const LOOK: Duration = Duration::from_secs(5);

/// Somebody at a client.
#[derive(Clone, Copy)]
pub struct Remote {
    /// The address of the server, which lets go of all before it goes.
    pub server: usize,
    /// It has it from the server, and it is above 0.
    pub number: u64,
}

impl From<Remote> for Owner {
    fn from(remote: Remote) -> Owner {
        Owner {
            address: remote.server,
            number: remote.number,
            pid: -1,
            taker: -1,
        }
    }
}

/// A lock that is in the way.
pub struct Found {
    pub kind: LockKind,
    pub span: Span,
    /// `None` for one of a program here.
    pub owner: Option<Remote>,
}

impl From<Lock<Owner>> for Found {
    fn from(lock: Lock<Owner>) -> Found {
        Found {
            kind: lock.kind,
            span: lock.span,
            owner: lock.owner.remote(),
        }
    }
}

impl Owner {
    fn remote(self) -> Option<Remote> {
        (self.number != 0).then_some(Remote {
            server: self.address,
            number: self.number,
        })
    }

    pub(super) fn is_remote(self) -> bool {
        self.remote().is_some()
    }

    /// Whether it is somebody at a client who is gone for long. Then all that it
    /// had is free.
    pub(super) fn makes_way(self) -> bool {
        self.remote()
            .is_some_and(|remote| nfsd::makes_way(remote.server, remote.number))
    }
}

/// When one who waits for a lock has to look who has it, if a client may.
pub(super) fn next_look() -> Option<Instant> {
    nfsd::has_served().then(|| time::now() + LOOK)
}

fn count(table: &Table, owner: Owner) -> usize {
    table.held.count_of(owner)
}

/// Takes a lock, or says what is in the way. Returns how many runs of bytes the
/// owner has then. Waits for nothing. The caller lets go of it before the file
/// is closed.
pub fn lock(
    file: &OpenFile,
    owner: Remote,
    kind: LockKind,
    span: Span,
) -> Result<Result<usize, Found>, Errno> {
    let owner = owner.into();
    let lock = Lock { owner, kind, span };
    let entry = Entry::of(file)?;
    let mut state = entry.locks().state.lock();
    let table = state.table(Space::Records);
    if let Some(other) = table.held.conflict(&lock) {
        return Ok(Err(other.into()));
    }
    let taken = table.take(lock);
    debug_assert!(taken.is_ok(), "nobody else took one since it was free");
    Ok(Ok(count(table, owner)))
}

/// Lets go of the bytes of `span`. Returns how many runs the owner has left.
pub fn unlock(file: &OpenFile, owner: Remote, span: Span) -> usize {
    let Some(entry) = Entry::existing(file) else {
        return 0;
    };
    entry.unlock(Space::Records, owner.into(), span);
    let mut state = entry.locks().state.lock();
    count(state.table(Space::Records), owner.into())
}

/// All that clients of the server at this address have locked, with the numbers
/// of the owners and in the order of these. It takes no other lock meanwhile.
pub fn all_of(server: usize) -> Result<Vec<(u64, LockKind, Span)>, Errno> {
    let mut all = Vec::new();
    let mut of_file = Vec::new();
    for_each_file(|_, locks| {
        gather(&mut of_file, |take| {
            let mut state = locks.state.lock();
            let held = state.table(Space::Records).held.iter();
            held.filter(|lock| lock.owner.is_remote() && lock.owner.address == server)
                .for_each(|lock| take(&(lock.owner.number, lock.kind, lock.span)));
        })?;
        make_room(&mut all, of_file.len())?;
        all.append(&mut of_file);
        Ok(())
    })?;
    sort_by_key(&mut all, |(number, _, span)| (*number, span.first));
    Ok(all)
}

/// The lock of anybody but `owner` that is in the way of such a one.
pub fn conflict(
    inode: &alloc::sync::Arc<dyn Inode>,
    owner: Option<Remote>,
    kind: LockKind,
    span: Span,
) -> Option<Found> {
    let entry = Entry::by_key(alloc::sync::Arc::as_ptr(inode).addr())?;
    // Nobody has the number 0 at an address that is none.
    let nobody = Remote {
        server: 0,
        number: 0,
    };
    let owner = owner.unwrap_or(nobody).into();
    let mut state = entry.locks().state.lock();
    let held = &state.table(Space::Records).held;
    held.conflict(&Lock { owner, kind, span }).map(Found::from)
}
