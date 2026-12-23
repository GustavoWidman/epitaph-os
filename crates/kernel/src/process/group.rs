//! Process groups and sessions. A process enters a group only under the lock
//! of the process table, and leaves its last one there as it is reaped. So
//! who looks at the groups of processes under that lock may act on what it
//! saw.

use alloc::sync::{Arc, Weak};
use core::sync::atomic::Ordering;

use abi::Errno;

use super::{Pid, Process, PROCESSES};

/// The session and process group a process belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Group {
    pub pgid: Pid,
    pub sid: Pid,
}

/// `setpgid`: puts `target`, which is `caller` or a child of it, in group
/// `pgid` of its session. `None` stands for a number that names nothing.
pub fn enter(caller: &Arc<Process>, target: &Arc<Process>, pgid: Option<Pid>) -> Result<(), Errno> {
    let processes = PROCESSES.lock();
    let is_target = |process: &Weak<Process>| core::ptr::eq(process.as_ptr(), &**target);
    if !processes.get(&target.pid).is_some_and(is_target) {
        return Err(Errno::ESRCH);
    }
    let group = target.group();
    let sid = caller.group().sid;
    if !Arc::ptr_eq(target, caller) {
        if group.sid != sid {
            return Err(Errno::EPERM);
        }
        if target.did_exec() {
            return Err(Errno::EACCES);
        }
    }
    if group.sid == target.pid {
        return Err(Errno::EPERM);
    }
    let new = Group {
        pgid: pgid.ok_or(Errno::EPERM)?,
        sid,
    };
    let mut others = processes.values().filter_map(Weak::upgrade);
    if new.pgid != target.pid && !others.any(|process| process.group() == new) {
        return Err(Errno::EPERM);
    }
    #[cfg(feature = "ktest")]
    pause::seen();
    target.set_group(new);
    Ok(())
}

/// `setsid`: makes `process` the leader of a session and a group of its own.
/// `EPERM` if there is a group of its number.
pub fn lead(process: &Process) -> Result<(), Errno> {
    let pid = process.pid;
    let processes = PROCESSES.lock();
    let mut others = processes.values().filter_map(Weak::upgrade);
    if others.any(|other| other.group().pgid == pid) {
        return Err(Errno::EPERM);
    }
    process.set_group(Group {
        pgid: pid,
        sid: pid,
    });
    Ok(())
}

impl Process {
    pub fn group(&self) -> Group {
        *self.group.lock()
    }

    /// The caller holds [`PROCESSES`].
    pub(super) fn set_group(&self, group: Group) {
        let mut current = self.group.lock();
        let old = core::mem::replace(&mut *current, group);
        if self.holds_numbers.load(Ordering::Relaxed) {
            let ns = self.pid_ns();
            ns.hold(group.pgid);
            ns.hold(group.sid);
            ns.let_go(old.pgid);
            ns.let_go(old.sid);
        }
    }
}

/// Holds who has looked at groups and has yet to act on that, for a test.
#[cfg(feature = "ktest")]
pub(crate) mod pause {
    use alloc::sync::Arc;
    use core::{
        hint::spin_loop,
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
        time::Duration,
    };

    use crate::{sched, time};

    /// How long, at most: who should come in between may have to wait for
    /// the one that is held.
    const LONGEST: Duration = Duration::from_millis(20);

    /// The address of the task to hold, or 0.
    pub static TASK: AtomicUsize = AtomicUsize::new(0);
    pub static IS_HELD: AtomicBool = AtomicBool::new(false);

    pub(in crate::process) fn seen() {
        let own = Arc::as_ptr(&sched::current()).addr();
        if TASK.load(Ordering::SeqCst) != own {
            return;
        }
        IS_HELD.store(true, Ordering::SeqCst);
        let end = time::now() + LONGEST;
        while TASK.load(Ordering::SeqCst) == own && time::now() < end {
            spin_loop();
        }
    }
}
