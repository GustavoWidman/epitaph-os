//! A server of FUSE that keeps the locks of its files itself, those of `fcntl`
//! and those of `flock`, and knows who has them only by the numbers that the
//! kernel gives. It has whoever waits for a lock wait until that is free, or
//! until the kernel asks it to give up.

use std::fs::{self, File};

use fuse::proto::{flags, FlushIn, InterruptIn, LkIn, Opcode, ReleaseIn};
use fuse::proto::{LK_FLOCK, RELEASE_FLOCK_UNLOCK};

use crate::locks::{F_UNLCK, F_WRLCK};
use crate::namespaces::must;
use crate::raw::EAGAIN;
use crate::served::{self, mount, open_device, Answer, Call, Hook, Setup, Tree};
use crate::sys::{Pid, EINTR};

/// A lock, or what somebody wants to have.
#[derive(Clone, Copy)]
struct Lock {
    file: u64,
    /// One of `flock`, which has nothing to do with the others.
    is_whole: bool,
    owner: u64,
    /// From the first byte to the last.
    span: (u64, u64),
    kind: i16,
}

impl Lock {
    fn of(call: &Call) -> Lock {
        let how: LkIn = call.head();
        Lock {
            file: call.header.nodeid,
            is_whole: how.flags & LK_FLOCK != 0,
            owner: how.owner,
            span: (how.lock.start, how.lock.end),
            kind: how.lock.kind as i16,
        }
    }

    fn meets(&self, other: &Lock) -> bool {
        let is_beside = self.span.1 < other.span.0 || other.span.1 < self.span.0;
        (self.file, self.is_whole) == (other.file, other.is_whole) && !is_beside
    }

    fn excludes(&self, other: &Lock) -> bool {
        self.meets(other) && self.owner != other.owner && [self.kind, other.kind].contains(&F_WRLCK)
    }

    /// What is left of it without the bytes of `other`.
    fn without(self, other: &Lock) -> Vec<Lock> {
        if !self.meets(other) || self.owner != other.owner {
            return vec![self];
        }
        let before = (self.span.0 < other.span.0).then(|| (self.span.0, other.span.0 - 1));
        let behind = (self.span.1 > other.span.1).then(|| (other.span.1 + 1, self.span.1));
        let all = [before, behind].into_iter().flatten();
        all.map(|span| Lock { span, ..self }).collect()
    }
}

struct Locks {
    /// To answer those who waited.
    device: File,
    held: Vec<Lock>,
    /// Each with the number of its request, in the order in which they came.
    waiting: Vec<(u64, Lock)>,
}

impl Locks {
    fn is_free(&self, wanted: &Lock) -> bool {
        !self.held.iter().any(|held| held.excludes(wanted))
    }

    /// Does what `lock` says, and then gives those who wait what is free.
    fn set(&mut self, lock: Lock) {
        let mut next = Some(lock);
        while let Some(lock) = next {
            let held = self.held.drain(..);
            self.held = held.flat_map(|held| held.without(&lock)).collect();
            if lock.kind != F_UNLCK {
                self.held.push(lock);
            }
            let mut waiting = self.waiting.iter();
            let first = waiting.position(|(_, wanted)| self.is_free(wanted));
            next = first.map(|at| {
                let (number, lock) = self.waiting.remove(at);
                self.answer(number, 0);
                lock
            });
        }
    }

    /// Whoever asked may be gone.
    fn answer(&self, number: u64, error: i32) {
        let _ = served::send(&self.device, number, -error, &[]);
    }

    fn let_go(&mut self, file: u64, owner: u64, is_whole: bool) {
        self.set(Lock {
            file,
            is_whole,
            owner,
            span: (0, u64::MAX),
            kind: F_UNLCK,
        });
    }

    fn see(&mut self, call: &Call) -> Option<Answer> {
        if call.is(Opcode::Setlk) || call.is(Opcode::Setlkw) {
            let lock = Lock::of(call);
            if lock.kind == F_UNLCK || self.is_free(&lock) {
                self.set(lock);
                return Some(Answer::Ok(Vec::new()));
            }
            if call.is(Opcode::Setlk) {
                return Some(Answer::Fail(EAGAIN));
            }
            self.waiting.push((call.header.unique, lock));
            return Some(Answer::None);
        }
        if call.is(Opcode::Interrupt) {
            let number = call.head::<InterruptIn>().unique;
            if let Some(at) = self.waiting.iter().position(|own| own.0 == number) {
                self.waiting.remove(at);
                self.answer(number, EINTR);
            }
        }
        let file = call.header.nodeid;
        if call.is(Opcode::Flush) {
            self.let_go(file, call.head::<FlushIn>().lock_owner, false);
        }
        if call.is(Opcode::Release) {
            let how: ReleaseIn = call.head();
            if how.release_flags & RELEASE_FLOCK_UNLOCK != 0 {
                self.let_go(file, how.lock_owner, true);
            }
        }
        None
    }
}

/// Mounts a filesystem on the new directory `on` whose server is a process of
/// its own that keeps all locks. `fill` puts files in first, and `sees` hears
/// of each request.
pub fn spawn(on: &str, fill: impl FnOnce(&mut Tree), sees: impl Fn(&Call) + Send + 'static) -> Pid {
    let mut setup = Setup::default();
    setup.flags |= flags::POSIX_LOCKS | flags::FLOCK_LOCKS;
    must(fs::create_dir_all(on), on);
    let device = open_device();
    must(mount(&device, on, &setup), "a mount");
    let mut locks = Locks {
        device: must(device.try_clone(), "the same device"),
        held: Vec::new(),
        waiting: Vec::new(),
    };
    let hook: Hook = Box::new(move |call, _| {
        sees(call);
        locks.see(call)
    });
    served::spawn_for(device, setup, fill, hook)
}

/// The three kinds of locks, by whom they go with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// One byte, for the processes with one table of descriptors.
    Table,
    /// One byte, for an open file.
    File,
    /// The whole file, for an open file.
    Whole,
}

impl Kind {
    pub const ALL: [Kind; 3] = [Kind::Table, Kind::File, Kind::Whole];

    /// Takes the lock on `file`, if need be once it is free if this `waits`.
    /// Returns the error, or 0.
    pub fn take(self, file: &File, waits: bool) -> i32 {
        use crate::locks::*;
        match (self, waits) {
            (Kind::Table, false) => record(file, F_SETLK, F_WRLCK, (7, 1)),
            (Kind::Table, true) => record(file, F_SETLKW, F_WRLCK, (7, 1)),
            (Kind::File, false) => record(file, F_OFD_SETLK, F_WRLCK, (7, 1)),
            (Kind::File, true) => record(file, F_OFD_SETLKW, F_WRLCK, (7, 1)),
            (Kind::Whole, false) => flock(file, LOCK_EX | LOCK_NB),
            (Kind::Whole, true) => flock(file, LOCK_EX),
        }
    }

    pub fn let_go(self, file: &File) -> i32 {
        use crate::locks::*;
        match self {
            Kind::Table => record(file, F_SETLK, F_UNLCK, (7, 1)),
            Kind::File => record(file, F_OFD_SETLK, F_UNLCK, (7, 1)),
            Kind::Whole => flock(file, LOCK_UN),
        }
    }
}
