//! Process and thread ids. They are given out in rising order and start
//! over past the highest, skipping every id that still names something: a
//! process or thread that has not been reaped, and a process group or
//! session that has a member.

use alloc::vec::Vec;

use abi::Errno;
use handover::Record;
use pids::Window;

use super::{Pid, PROCESSES};
use crate::{
    namespace::{Identity, PidNs},
    sync::IrqSpinLock,
};

/// `/proc/sys/kernel/pid_max`: every id is below it.
pub const PID_MAX: Pid = pids::MAX;
pub(crate) use pids::FIRST_REUSED;

struct Numbers {
    next: Pid,
    /// Every id from `next` up to this one is free.
    free_until: Pid,
    /// Ids given to processes and threads that are still being made, which
    /// no search of the process table finds.
    unborn: Vec<Pid>,
    /// Where a search for free ids looks.
    window: Window,
}

static NUMBERS: IrqSpinLock<Numbers> = IrqSpinLock::new(Numbers {
    next: 1,
    free_until: PID_MAX,
    unborn: Vec::new(),
    window: Window::new(),
});

/// An id for a process or thread that is being made. It must live until
/// the process table holds whoever has the id.
pub(crate) struct NewPid(Pid);

impl NewPid {
    pub(crate) fn get(&self) -> Pid {
        self.0
    }
}

impl Drop for NewPid {
    fn drop(&mut self) {
        let mut numbers = NUMBERS.lock();
        if let Some(index) = numbers.unborn.iter().position(|&pid| pid == self.0) {
            numbers.unborn.swap_remove(index);
        }
    }
}

/// The numbers of a process or thread that is being made, in every pid
/// namespace that can name it. It must live until that holds them.
pub(super) struct Newborn {
    identity: Identity,
    _id: NewPid,
}

impl Newborn {
    pub(super) fn identity(&self) -> &Identity {
        &self.identity
    }
}

impl Drop for Newborn {
    fn drop(&mut self) {
        self.identity.ns().let_go(self.identity.pid());
    }
}

/// Numbers for a member of `ns`, the ones in `wanted` for that namespace
/// and those above it, as far as that goes.
pub(super) fn born_in(ns: &PidNs, wanted: &[Pid]) -> Result<Newborn, Errno> {
    if wanted.len() > ns.level() + 1 {
        return Err(Errno::EINVAL);
    }
    let id = match wanted.get(ns.level()) {
        Some(&pid) => claim(pid)?,
        None => allocate()?,
    };
    let identity = ns.enter(id.get(), wanted)?;
    Ok(Newborn { identity, _id: id })
}

/// The next free id; `EAGAIN` when none is.
pub(crate) fn allocate() -> Result<NewPid, Errno> {
    let mut numbers = NUMBERS.lock();
    let mut wrapped = false;
    while numbers.next >= numbers.free_until {
        if numbers.next >= PID_MAX {
            if wrapped {
                return Err(Errno::EAGAIN);
            }
            wrapped = true;
            numbers.next = FIRST_REUSED;
        }
        numbers.find_free();
    }
    let pid = numbers.next;
    numbers.next += 1;
    numbers.unborn.push(pid);
    Ok(NewPid(pid))
}

/// An id that nobody has in `record`, whose processes are not made yet.
pub(super) fn unused_in(record: &Record) -> NewPid {
    let is_used = |pid: Pid| {
        let processes = &record.processes;
        let threads = &record.threads;
        processes.binary_search_by_key(&pid, |one| one.pid).is_ok()
            || threads.binary_search_by_key(&pid, |one| one.tid).is_ok()
    };
    let unused = (1..PID_MAX).rev().find(|&pid| !is_used(pid));
    let pid = unused.expect("a record without a free id");
    NUMBERS.lock().unborn.push(pid);
    NewPid(pid)
}

/// The id `pid`, which `clone3` asked for: `EINVAL` for one that is out of
/// range, `EEXIST` for one in use.
pub(crate) fn claim(pid: Pid) -> Result<NewPid, Errno> {
    if !(1..PID_MAX).contains(&pid) {
        return Err(Errno::EINVAL);
    }
    let mut numbers = NUMBERS.lock();
    let mut taken = false;
    for_each_used(&numbers.unborn, |used| taken |= used == pid);
    if taken {
        return Err(Errno::EEXIST);
    }
    if (numbers.next..numbers.free_until).contains(&pid) {
        numbers.free_until = pid;
    }
    numbers.unborn.push(pid);
    Ok(NewPid(pid))
}

pub(crate) fn last() -> Pid {
    NUMBERS.lock().next - 1
}

/// Makes the next id `pid`, or the first free one after it, and returns
/// what it was.
pub(crate) fn set_next(pid: Pid) -> Pid {
    let mut numbers = NUMBERS.lock();
    let old = numbers.next;
    numbers.next = pid;
    // Recheck for collisions on allocation, so a read sees the value written.
    numbers.free_until = pid;
    old
}

impl Numbers {
    /// Moves `next` to the first free id at or above it, if there is one
    /// below the highest, and `free_until` to the first used one after it, or
    /// to one before that if it is far.
    fn find_free(&mut self) {
        loop {
            self.window.open(self.next);
            let window = &mut self.window;
            for_each_used(&self.unborn, |pid| window.mark(pid));
            let free = self.window.free();
            self.next = free.start.min(PID_MAX);
            self.free_until = free.end.min(PID_MAX);
            if !free.is_empty() || self.next == PID_MAX {
                return;
            }
        }
    }
}

/// Calls `f` with every id that names something, the ones in `unborn` too.
fn for_each_used(unborn: &[Pid], mut f: impl FnMut(Pid)) {
    unborn.iter().copied().for_each(&mut f);
    let processes = PROCESSES.lock();
    processes.pids().for_each(&mut f);
    for process in processes.all() {
        let group = process.group();
        f(group.pgid);
        f(group.sid);
        process
            .state
            .lock()
            .lingering
            .iter()
            .copied()
            .for_each(&mut f);
        process.with_threads(|threads| {
            threads
                .iter()
                .filter_map(|task| task.user())
                .for_each(|thread| f(thread.tid()));
        });
    }
}
