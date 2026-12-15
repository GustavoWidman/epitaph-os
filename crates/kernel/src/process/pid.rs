//! Process and thread ids. They are given out in rising order and start
//! over past the highest, skipping every id that still names something: a
//! process or thread that has not been reaped, and a process group or
//! session that has a member.

use alloc::vec::Vec;

use abi::Errno;

use super::{Pid, PROCESSES};
use crate::sync::IrqSpinLock;

/// `/proc/sys/kernel/pid_max`: every id is below it.
pub const PID_MAX: Pid = 1 << 22;
/// Where ids start over, which leaves the low ones to the programs that
/// started with the system.
pub(crate) const FIRST_REUSED: Pid = 300;

struct Numbers {
    next: Pid,
    /// Every id from `next` up to this one is free.
    free_until: Pid,
    /// Ids given to processes and threads that are still being made, which
    /// no search of the process table finds.
    unborn: Vec<Pid>,
}

static NUMBERS: IrqSpinLock<Numbers> = IrqSpinLock::new(Numbers {
    next: 1,
    free_until: PID_MAX,
    unborn: Vec::new(),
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

/// The id `pid`, which `clone3` asked for: `EINVAL` for one that is out of
/// range, `EEXIST` for one in use.
pub(crate) fn claim(pid: Pid) -> Result<NewPid, Errno> {
    if !(1..PID_MAX).contains(&pid) {
        return Err(Errno::EINVAL);
    }
    let mut numbers = NUMBERS.lock();
    let mut taken = false;
    numbers.for_each_used(|used| taken |= used == pid);
    if taken {
        return Err(Errno::EEXIST);
    }
    if (numbers.next..numbers.free_until).contains(&pid) {
        numbers.free_until = pid;
    }
    numbers.unborn.push(pid);
    Ok(NewPid(pid))
}

/// Makes the next id `pid`, or the first free one after it, and returns
/// what it was.
#[cfg(feature = "ktest")]
pub(crate) fn set_next(pid: Pid) -> Pid {
    let mut numbers = NUMBERS.lock();
    let old = numbers.next;
    numbers.next = pid;
    numbers.find_free();
    old
}

impl Numbers {
    /// Moves `next` to the first free id at or above it, if there is one
    /// below the highest, and `free_until` to the first used one after it.
    fn find_free(&mut self) {
        let mut used = Vec::new();
        self.for_each_used(|pid| {
            if pid >= self.next {
                used.push(pid);
            }
        });
        used.sort_unstable();
        self.free_until = PID_MAX;
        for pid in used {
            if pid > self.next {
                self.free_until = pid;
                break;
            }
            self.next = pid + 1;
        }
    }

    fn for_each_used(&self, mut f: impl FnMut(Pid)) {
        self.unborn.iter().copied().for_each(&mut f);
        for (&pid, process) in PROCESSES.lock().iter() {
            f(pid);
            let Some(process) = process.upgrade() else {
                continue;
            };
            let group = process.group();
            f(group.pgid);
            f(group.sid);
            process.with_threads(|threads| {
                threads
                    .iter()
                    .filter_map(|task| task.user())
                    .for_each(|thread| f(thread.tid()));
            });
        }
    }
}
