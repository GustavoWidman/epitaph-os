//! Process groups and sessions. A process enters a group only under the lock
//! of the process table, and leaves its last one there as it is reaped. So
//! who looks at the groups of processes under that lock may act on what it
//! saw.

#[cfg(feature = "ktest")]
use alloc::vec::Vec;
use alloc::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Weak},
};
use core::{ops::RangeBounds, sync::atomic::Ordering};

use abi::Errno;

use super::{Pid, Process, PROCESSES};

/// The session and process group a process belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Group {
    pub pgid: Pid,
    pub sid: Pid,
}

/// Every process that has not been reaped.
pub(super) struct Table {
    /// By pid.
    processes: BTreeMap<Pid, Weak<Process>>,
    /// The group and the pid of each that is in the group of another, so
    /// that what is about the members of a group looks at nobody else. The
    /// one whose number a group has is found by that.
    joined: BTreeSet<(Pid, Pid)>,
}

impl Table {
    pub(super) const fn new() -> Table {
        Table {
            processes: BTreeMap::new(),
            joined: BTreeSet::new(),
        }
    }

    pub(super) fn insert(&mut self, process: &Arc<Process>) {
        self.join(process);
        self.processes.insert(process.pid, Arc::downgrade(process));
    }

    pub(super) fn remove(&mut self, process: &Process) {
        self.processes.remove(&process.pid);
        self.leave(process);
    }

    fn join(&mut self, process: &Process) {
        let pgid = process.group().pgid;
        if pgid != process.pid {
            self.joined.insert((pgid, process.pid));
        }
    }

    fn leave(&mut self, process: &Process) {
        let pgid = process.group().pgid;
        if pgid != process.pid {
            self.joined.remove(&(pgid, process.pid));
        }
    }

    pub(super) fn get(&self, pid: Pid) -> Option<Arc<Process>> {
        self.processes.get(&pid)?.upgrade()
    }

    /// Every pid there is.
    pub(super) fn pids(&self) -> impl Iterator<Item = Pid> + '_ {
        self.processes.keys().copied()
    }

    /// The processes whose pids are in `range`, in pid order.
    pub(super) fn range(
        &self,
        range: impl RangeBounds<Pid>,
    ) -> impl Iterator<Item = Arc<Process>> + '_ {
        let range = self.processes.range(range);
        range.filter_map(|(_, process)| process.upgrade())
    }

    /// Every process, in pid order.
    pub(super) fn all(&self) -> impl Iterator<Item = Arc<Process>> + '_ {
        self.range(..)
    }

    /// The processes in group `pgid`, in pid order.
    fn members(&self, pgid: Pid) -> impl Iterator<Item = Arc<Process>> + '_ {
        let joined = move |from, to| {
            let joined = self.joined.range((pgid, from)..=(pgid, to));
            joined.filter_map(|&(_, pid)| self.get(pid))
        };
        let first = self.get(pgid);
        let first = first.filter(|first| first.group().pgid == pgid);
        joined(0, pgid).chain(first).chain(joined(pgid, Pid::MAX))
    }

    /// Puts `process`, which is here, in `group`.
    fn change_group(&mut self, process: &Process, group: Group) {
        self.leave(process);
        process.set_group(group);
        self.join(process);
    }
}

/// Calls `f` on every process in group `pgid`, in pid order, under the lock
/// of the process table. `f` must not create, move or reap a process.
pub fn for_each_in(pgid: Pid, mut f: impl FnMut(&Arc<Process>)) {
    for process in PROCESSES.lock().members(pgid) {
        f(&process);
    }
}

/// Whether there is a process group `pgid`.
pub fn exists(pgid: Pid) -> bool {
    PROCESSES.lock().members(pgid).next().is_some()
}

/// `setpgid`: puts `target`, which is `caller` or a child of it, in group
/// `pgid` of its session. `None` stands for a number that names nothing.
pub fn enter(caller: &Arc<Process>, target: &Arc<Process>, pgid: Option<Pid>) -> Result<(), Errno> {
    let mut processes = PROCESSES.lock();
    let there = processes.get(target.pid);
    if !there.is_some_and(|there| Arc::ptr_eq(&there, target)) {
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
    // All members of a group are in one session.
    let is_there = || {
        let member = processes.members(new.pgid).next();
        member.is_some_and(|member| member.group() == new)
    };
    if new.pgid != target.pid && !is_there() {
        return Err(Errno::EPERM);
    }
    #[cfg(feature = "ktest")]
    pause::seen();
    if new != group {
        processes.change_group(target, new);
    }
    Ok(())
}

/// `setsid`: makes `process` the leader of a session and a group of its own.
/// `EPERM` if there is a group of its number.
pub fn lead(process: &Process) -> Result<(), Errno> {
    let pid = process.pid;
    let mut processes = PROCESSES.lock();
    if processes.members(pid).next().is_some() {
        return Err(Errno::EPERM);
    }
    let group = Group {
        pgid: pid,
        sid: pid,
    };
    processes.change_group(process, group);
    Ok(())
}

impl Process {
    pub fn group(&self) -> Group {
        *self.group.lock()
    }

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

/// Whether the members that the process table has of each group are the
/// processes that say so, for a test.
#[cfg(feature = "ktest")]
pub(crate) fn members_agree() -> bool {
    let processes = PROCESSES.lock();
    let of = |process: Arc<Process>| (process.group().pgid, process.pid);
    let mut joined: Vec<_> = processes.all().map(of).collect();
    joined.retain(|(pgid, pid)| pgid != pid);
    joined.sort_unstable();
    joined.iter().eq(&processes.joined)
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
