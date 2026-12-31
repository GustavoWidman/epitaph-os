//! Which control group a process is in, and what that does to it: its
//! forks count there, a freeze holds its threads, and `cgroup.kill` ends
//! it.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};

use ::cgroup::Controllers;
use ::paged::Row;
use abi::Errno;
use vfs::OpenFile;

use super::{table, ExitStatus, Pid, Process, Thread};
use crate::{
    cgroup::{self, memory::Payer, Doer, Id, Members, ROOT},
    percpu::CpuSet,
    process::signal,
    sched::{self, Task},
};

type Tree = ::cgroup::Tree<Arc<cgroup::files::Dir>>;

/// The group of the process is frozen.
const BY_GROUP: u8 = 1;
/// All programs rest while the kernel makes way for the next one; see
/// [`super::rest`].
const BY_KERNEL: u8 = 2;

/// A process's control group and what that says of it.
pub struct Membership {
    /// Written under the hierarchy's lock and that of the process's
    /// threads, so that either keeps it as it is.
    group: AtomicU64,
    /// Why the threads must rest, or 0: [`BY_GROUP`], which is written under
    /// the hierarchy's lock, and [`BY_KERNEL`].
    freezing: AtomicU8,
    /// The process is killed, and what it is forking is to end too. Written
    /// before the signal is sent, and for all of a group under the hierarchy's
    /// lock, so that none of its forks comes between.
    condemned: AtomicBool,
    /// What the pages of the process are charged to. Written as `group` is.
    payer: Payer,
    /// The group that its requests to disks count for, or 0. Written as `group`
    /// is.
    io_group: AtomicU64,
}

impl Membership {
    pub(super) const fn new() -> Membership {
        Membership {
            group: AtomicU64::new(ROOT),
            freezing: AtomicU8::new(0),
            condemned: AtomicBool::new(false),
            payer: Payer::nobody(),
            io_group: AtomicU64::new(0),
        }
    }

    pub fn group(&self) -> Id {
        self.group.load(Ordering::Acquire)
    }

    pub fn payer(&self) -> &Payer {
        &self.payer
    }

    pub fn io_group(&self) -> Id {
        self.io_group.load(Ordering::Relaxed)
    }

    /// Has the memory and the requests of the process, which is in group `id`,
    /// count as the hierarchy says now.
    fn charge(&self, tree: &Tree, id: Id) {
        self.payer.set(cgroup::account(tree, id));
        let io_group = tree.nearest_with(id, Controllers::IO).unwrap_or(0);
        self.io_group.store(io_group, Ordering::Relaxed);
    }

    /// Has them count for nobody from now on.
    fn charge_nobody(&self) {
        self.payer.set(None);
        self.io_group.store(0, Ordering::Relaxed);
    }

    /// Whether the threads of the process must rest instead of running.
    pub fn freezing(&self) -> bool {
        self.freezing.load(Ordering::Acquire) != 0
    }

    /// Has the threads rest until [`Membership::let_go`], whatever the group
    /// says; reports whether that is new, and then who marks has to wake them.
    pub(super) fn hold(&self) -> bool {
        self.freezing.fetch_or(BY_KERNEL, Ordering::AcqRel) & BY_KERNEL == 0
    }

    /// Undoes [`Membership::hold`], after which [`Process::regroup`] must
    /// follow.
    pub(super) fn let_go(&self) {
        self.freezing.fetch_and(!BY_KERNEL, Ordering::AcqRel);
    }

    pub(super) fn is_frozen_by_group(&self) -> bool {
        self.freezing.load(Ordering::Acquire) & BY_GROUP != 0
    }

    pub(super) fn is_held(&self) -> bool {
        self.freezing.load(Ordering::Acquire) & BY_KERNEL != 0
    }

    /// Does what the group says about resting; reports whether that is new,
    /// and then [`Process::regroup`] must follow.
    pub fn freeze(&self, tree: &Tree) -> bool {
        let freezing = tree.freezing(self.group());
        let before = match freezing {
            true => self.freezing.fetch_or(BY_GROUP, Ordering::AcqRel),
            false => self.freezing.fetch_and(!BY_GROUP, Ordering::AcqRel),
        };
        (before & BY_GROUP != 0) != freezing
    }

    /// Marks the process as one that is killed along with what it is forking,
    /// by `cgroup.kill` or for memory; reports whether it is, which init never
    /// is.
    pub fn condemn(&self, pid: Pid) -> bool {
        if pid != 1 {
            self.condemned.store(true, Ordering::Release);
        }
        pid != 1
    }
}

/// The group of a process while neither it nor the process's threads
/// change. The root counts nothing and needs no hierarchy.
struct Place<'a> {
    id: Id,
    tree: Option<&'a mut Tree>,
}

impl Process {
    pub fn membership(&self) -> &Membership {
        &self.membership
    }

    /// Runs `f` on the process's threads and its group.
    fn with_place<R>(&self, f: impl FnOnce(&mut Row<Arc<Task>>, Place) -> R) -> R {
        if self.membership.group() == ROOT {
            let mut threads = self.threads.lock();
            if self.membership.group() == ROOT {
                let place = Place {
                    id: ROOT,
                    tree: None,
                };
                return f(&mut threads, place);
            }
        }
        cgroup::with_tree(|tree| {
            let mut threads = self.threads.lock();
            let place = Place {
                id: self.membership.group(),
                tree: Some(tree),
            };
            f(&mut threads, place)
        })
    }

    /// Makes `task` the first thread of the process, which nobody forked.
    pub(crate) fn begin_with(&self, task: &Arc<Task>) {
        let mut threads = self.threads.lock();
        add(&mut threads, task);
        self.follow_time(task);
    }

    /// Has the process be in group `id`, where the last kernel had it. Its
    /// threads come [later](Process::go_on_with), and one that `has_ended` has
    /// none.
    pub(super) fn go_on_in(&self, id: Id, has_ended: bool) {
        if id == ROOT {
            return;
        }
        cgroup::with_tree(|tree| {
            self.membership.group.store(id, Ordering::Release);
            self.membership.freeze(tree);
            tree.charge_moved(id, 1);
            if !has_ended {
                self.membership.charge(tree, id);
            }
        });
    }

    /// Adds `task`, which another kernel left and which has not run yet, to
    /// the threads. In a frozen group it counts as one that rests, as it did
    /// there, so nobody sees the group thaw.
    pub(super) fn go_on_with(&self, task: &Arc<Task>) {
        let thread = task.user().expect("a user task");
        self.with_place(|threads, place| {
            let is_first = threads.is_empty();
            add(threads, task);
            self.follow_time(task);
            let Some(tree) = place.tree else {
                return;
            };
            sched::set_place(task, cgroup::place(tree, place.id));
            sched::grant(task, cgroup::cpus(tree, place.id));
            let rests = tree.freezing(place.id);
            thread.resting.store(rests, Ordering::Relaxed);
            let members = Members {
                processes: u32::from(is_first),
                threads: 1,
                resting: u32::from(rests),
            };
            tree.join(place.id, members);
            tree.charge_moved(place.id, u64::from(thread.tid() != self.pid));
        });
    }

    /// Takes `task`, which is ending, out of the threads; reports whether
    /// it was the last. The process stays counted until it is reaped. A thread
    /// that `lingers` keeps its number until its tracer has collected it.
    pub(crate) fn remove_thread(&self, task: &Arc<Task>, thread: &Thread, lingers: bool) -> bool {
        self.with_place(|threads, place| {
            threads.retain(|other| !Arc::ptr_eq(other, task));
            table::leave(thread.tid());
            if thread.tid() != self.pid && !lingers {
                self.pid_ns().let_go(thread.tid());
            }
            self.keep_usage(task);
            let last = threads.is_empty();
            if let Some(tree) = place.tree {
                // What is left of the thread runs outside, so that the group
                // can go with the last of them.
                sched::set_place(task, None);
                let members = Members {
                    processes: u32::from(last),
                    threads: 1,
                    resting: u32::from(thread.resting.load(Ordering::Relaxed)),
                };
                if last {
                    self.membership.charge_nobody();
                }
                tree.leave(place.id, members);
                tree.uncharge(place.id, u64::from(thread.tid() != self.pid));
            }
            last
        })
    }

    /// Gives `task`, the only one, the id of the process, whose first
    /// thread ended.
    pub(crate) fn inherit_pid(&self, task: &Arc<Task>) {
        let thread = task.user().expect("a user task");
        // Under the lock of the search that opens a pidfd for a thread id,
        // so that none comes to name the id the thread gives up.
        self.with_place(|_, place| {
            table::inherit(thread.tid(), self.pid, task);
            self.pid_ns().let_go(thread.tid());
            thread.tid.store(self.pid, Ordering::Relaxed);
            thread.finish_end(ExitStatus::Exited(0));
            if let Some(tree) = place.tree {
                tree.uncharge(place.id, 1);
            }
        });
    }

    /// Stops counting the process, which was reaped.
    pub(super) fn leave_group(&self) {
        // Nothing moves a process without threads.
        let group = self.membership.group();
        if group != ROOT {
            cgroup::with_tree(|tree| tree.uncharge(group, 1));
        }
    }

    /// Moves the process to group `id`, whatever limits that has. One that
    /// has ended stays. [`Process::regroup`] must follow.
    pub fn move_to(&self, tree: &mut Tree, id: Id) {
        let threads = self.threads.lock();
        let from = self.membership.group();
        if threads.is_empty() || from == id {
            return;
        }
        let users = || threads.iter().filter_map(|task| task.user());
        let resting = users().filter(|thread| thread.resting.load(Ordering::Relaxed));
        let members = Members {
            processes: 1,
            threads: threads.len() as u32,
            resting: resting.count() as u32,
        };
        let headless = users().all(|thread| thread.tid() != self.pid);
        let charges = threads.len() as u64 + u64::from(headless);
        tree.join(id, members);
        tree.charge_moved(id, charges);
        self.membership.group.store(id, Ordering::Release);
        self.membership.freeze(tree);
        self.place_all(&threads, tree, id);
        self.grant_all(&threads, tree, id);
        self.membership.charge(tree, id);
        tree.leave(from, members);
        tree.uncharge(from, charges);
    }

    /// Has the scheduler run the threads as the hierarchy says now.
    pub fn place(&self, tree: &Tree) {
        let threads = self.threads.lock();
        self.place_all(&threads, tree, self.membership.group());
    }

    /// Has the scheduler run `threads`, all of the process, and its helpers
    /// as ones of group `id`.
    fn place_all(&self, threads: &Row<Arc<Task>>, tree: &Tree, id: Id) {
        let place = cgroup::place(tree, id);
        let helpers = self.helpers.lock();
        for task in threads.iter().chain(helpers.iter()) {
            sched::set_place(task, place.clone());
        }
    }

    /// Has the threads run on the CPUs that the hierarchy says now.
    pub fn grant(&self, tree: &Tree) {
        let threads = self.threads.lock();
        // The group of one that has ended may be gone.
        if !threads.is_empty() {
            self.grant_all(&threads, tree, self.membership.group());
        }
    }

    /// Has `threads`, all of the process, and its helpers run on the CPUs of
    /// group `id`.
    fn grant_all(&self, threads: &Row<Arc<Task>>, tree: &Tree, id: Id) {
        let cpus = cgroup::cpus(tree, id);
        let helpers = self.helpers.lock();
        for task in threads.iter().chain(helpers.iter()) {
            sched::grant(task, cpus);
        }
    }

    /// Has the scheduler run `task`, which works for the threads, in their
    /// group. The group does not count it, so the task has to
    /// [leave](Process::remove_helper) before the last thread does.
    pub(super) fn add_helper(&self, task: &Arc<Task>) {
        cgroup::with_tree(|tree| {
            let mut helpers = self.helpers.lock();
            helpers.push_back(task.clone());
            let group = self.membership.group();
            sched::set_place(task, cgroup::place(tree, group));
            sched::grant(task, cgroup::cpus(tree, group));
        });
    }

    /// What is left of `task` runs outside, so that the group can go once
    /// the threads are gone.
    pub(super) fn remove_helper(&self, task: &Arc<Task>) {
        let mut helpers = self.helpers.lock();
        helpers.retain(|other| !Arc::ptr_eq(other, task));
        sched::set_place(task, None);
    }

    /// Has the memory and the requests of the process count as the hierarchy
    /// says now.
    pub fn charge(&self, tree: &Tree) {
        let threads = self.threads.lock();
        // One that has ended takes no more.
        if !threads.is_empty() {
            self.membership.charge(tree, self.membership.group());
        }
    }

    /// Makes the threads see whether they must rest.
    pub fn regroup(&self) {
        if self.membership.freezing() {
            signal::wake_all(self);
        } else {
            self.resumed.wake_all();
        }
    }
}

impl Thread {
    /// Runs `f`, which keeps the calling thread from running in user mode,
    /// with the thread counted as one that rests, as a freeze asks of every
    /// thread of a group.
    pub(super) fn while_resting<R>(&self, f: impl FnOnce() -> R) -> R {
        self.set_resting(true);
        let result = f();
        self.set_resting(false);
        result
    }

    /// Whether its group counts it as one that rests.
    pub(super) fn is_resting(&self) -> bool {
        self.resting.load(Ordering::Relaxed)
    }

    fn set_resting(&self, resting: bool) {
        self.process.with_place(|_, place| {
            // One that another kernel left may rest already.
            let is_new = self.resting.swap(resting, Ordering::Relaxed) != resting;
            if let Some(tree) = place.tree.filter(|_| is_new) {
                tree.rest(place.id, resting);
            }
        });
    }
}

/// Where the child of a fork goes, counted there before the fork is past
/// failing. A fork that fails drops it.
pub(crate) struct Birthplace {
    /// The group the child is counted in; the root when in none.
    charged: Id,
    /// The fork names the group, rather than leave the child in that of
    /// its parent.
    into: Option<::cgroup::Start>,
}

impl Birthplace {
    /// A place for a child of the calling `thread`, or with `sibling` for
    /// another thread of its process: in the group whose directory `into`
    /// has open, or else in the caller's.
    pub(crate) fn reserve(
        thread: &Thread,
        into: Option<&OpenFile>,
        sibling: bool,
    ) -> Result<Birthplace, Errno> {
        let mut place = Birthplace {
            charged: ROOT,
            into: None,
        };
        let membership = &thread.process.membership;
        if into.is_none() && membership.group() == ROOT {
            return Ok(place);
        }
        let cred = thread.cred();
        let from = match into {
            Some(_) => thread.namespaces().cgroup.root(),
            None => ROOT,
        };
        let doer = Doer { cred: &cred, from };
        // Outside the hierarchy's lock, which dropping `place` takes.
        let result = cgroup::with_tree(|tree| {
            let mut group = membership.group();
            if let Some(file) = into {
                let start = cgroup::start_into(tree, file, group, sibling, &doer)?;
                group = start.group();
                place.into = Some(start);
            }
            tree.charge(group)?;
            place.charged = group;
            Ok(())
        });
        result.map(|()| place)
    }

    /// Adds `task` to the process of the calling `thread`.
    pub(crate) fn add_thread(mut self, thread: &Thread, task: &Arc<Task>) {
        thread.process.with_place(|threads, place| {
            enter(threads, thread, task);
            let Some(tree) = place.tree else {
                // The process may have come here since the task was made.
                sched::grant(task, CpuSet::ALL);
                return;
            };
            sched::set_place(task, cgroup::place(tree, place.id));
            sched::grant(task, cgroup::cpus(tree, place.id));
            let members = Members {
                threads: 1,
                ..Members::default()
            };
            self.settle(tree, place.id, members);
        });
    }

    /// Makes `task` the first thread of `child` and publishes it, in the
    /// group that the calling `thread` is in by then unless the fork names
    /// one.
    /// Reports whether a kill of the group or of the parent meant the child
    /// too.
    pub(crate) fn add_process(
        mut self,
        thread: &Thread,
        child: &Arc<Process>,
        task: &Arc<Task>,
    ) -> bool {
        let parent = thread.process();
        if self.into.is_none() && parent.membership.group() == ROOT {
            enter(&mut child.threads.lock(), thread, task);
            sched::grant(task, CpuSet::ALL);
            child.publish_made_by(thread);
        } else {
            let killed = cgroup::with_tree(|tree| {
                let (id, killed) = match self.into.take() {
                    Some(start) => (start.group(), tree.started(start)),
                    None => (parent.membership.group(), false),
                };
                enter(&mut child.threads.lock(), thread, task);
                child.membership.group.store(id, Ordering::Release);
                child.membership.freeze(tree);
                sched::set_place(task, cgroup::place(tree, id));
                // The task has the CPUs of its maker when that began. Whoever
                // changes those of the group does it and looks for its
                // processes with the hierarchy locked, as it is here until
                // the child can be found: so it did so before and these are
                // the new ones, or it comes after and finds the child.
                sched::grant(task, cgroup::cpus(tree, id));
                child.membership.charge(tree, id);
                let members = Members {
                    processes: 1,
                    threads: 1,
                    resting: 0,
                };
                self.settle(tree, id, members);
                // A kill that comes next must find the child.
                child.publish_made_by(thread);
                killed
            });
            if killed {
                return true;
            }
        }
        parent.membership.condemned.load(Ordering::Acquire)
    }

    /// Counts `members` in group `id`, where the child is in the end.
    fn settle(&mut self, tree: &mut Tree, id: Id, members: Members) {
        tree.join(id, members);
        if self.charged == id {
            self.charged = ROOT;
        } else {
            // The process moved since the fork began.
            tree.charge_moved(id, 1);
        }
    }
}

/// Makes `task` one of `threads`, with the limits of the calling `thread`,
/// whom nobody puts under more between the two.
fn enter(threads: &mut Row<Arc<Task>>, thread: &Thread, task: &Arc<Task>) {
    let user = task.user().expect("a user task");
    user.inherit_limits(thread);
    add(threads, task);
    user.process().follow_time(task);
}

/// Adds `task`, which is new, to `threads`, and has its id name it.
fn add(threads: &mut Row<Arc<Task>>, task: &Arc<Task>) {
    let user = task.user().expect("a user task");
    threads.push_back(task.clone());
    table::enter(user.tid(), task);
}

impl Drop for Birthplace {
    fn drop(&mut self) {
        if self.charged == ROOT && self.into.is_none() {
            return;
        }
        cgroup::with_tree(|tree| {
            if let Some(start) = self.into.take() {
                tree.started(start);
            }
            tree.uncharge(self.charged, 1);
        });
    }
}
