//! Scheduling policy and CPU placement.

use alloc::{sync::Arc, vec, vec::Vec};
use core::{sync::atomic::Ordering, time::Duration};

use ::sched::{ioprio::Priority, may_set_nice, Policy, Request, Rights, Scheduling};
use abi::{sched::*, Errno, Pod, Timespec};
use cred::Capability;

use super::{signal::find_thread, Result};
use crate::{
    mm::PAGE_SIZE,
    percpu::{self, CpuSet},
    process::{self, current, Pid, Process, RLIMIT_NICE, RLIMIT_RTPRIO},
    sched::{self, Task},
    uaccess,
};

/// The size of the kernel's CPU mask: one `unsigned long`, which holds
/// every CPU the kernel can run.
const CPU_MASK_BYTES: u64 = 8;

/// The thread `tid` names, the caller for 0.
fn thread(tid: Pid) -> Result<Arc<Task>> {
    match tid {
        0 => Ok(current().task().clone()),
        tid => find_thread(None, tid).map(|(_, task)| task),
    }
}

/// The CPUs the thread may run on, of those that are up.
pub fn sched_getaffinity(tid: Pid, len: u64, mask: u64) -> Result {
    let task = thread(tid)?;
    if len < CPU_MASK_BYTES || !len.is_multiple_of(CPU_MASK_BYTES) {
        return Err(Errno::EINVAL);
    }
    let cpus = task.affinity().intersect(percpu::online());
    uaccess::write(mask, &cpus.0)?;
    Ok(CPU_MASK_BYTES)
}

/// Restricts the thread to the CPUs of the mask that are up, which must
/// be at least one. Bits past the kernel's mask name CPUs that do not
/// exist.
pub fn sched_setaffinity(tid: Pid, len: u64, mask: u64) -> Result {
    let mut bytes = [0u8; CPU_MASK_BYTES as usize];
    let read = len.min(CPU_MASK_BYTES) as usize;
    uaccess::copy_from_user(mask, &mut bytes[..read])?;
    let task = thread(tid)?;
    let target = task.user().ok_or(Errno::ESRCH)?;
    let (own, theirs) = (process::cred(), target.own_cred());
    if !own.may_schedule(&theirs) || own.is_outranked_by(&theirs) {
        return Err(Errno::EPERM);
    }
    let cpus = CpuSet(u64::from_le_bytes(bytes)).intersect(percpu::online());
    if cpus.is_empty() {
        return Err(Errno::EINVAL);
    }
    sched::set_affinity(&task, cpus);
    Ok(0)
}

/// The caller's right to change how `target` is scheduled.
fn rights(target: &Task) -> Result<Rights> {
    let user = target.user().ok_or(Errno::ESRCH)?;
    let (cred, theirs) = (process::cred(), user.own_cred());
    let limit = |resource| user.process().soft_limit(resource);
    Ok(Rights {
        owner: cred.may_schedule(&theirs),
        capable: cred.capable(Capability::SysNice),
        outranked: cred.is_outranked_by(&theirs),
        nice_limit: limit(RLIMIT_NICE),
        priority_limit: limit(RLIMIT_RTPRIO),
    })
}

/// A policy as `sched_setscheduler` and `sched_getscheduler` have it, with
/// `SCHED_RESET_ON_FORK`.
fn policy(number: u32) -> Result<(Policy, bool)> {
    let policy = Policy::from_number(number & !SCHED_RESET_ON_FORK).ok_or(Errno::EINVAL)?;
    Ok((policy, number & SCHED_RESET_ON_FORK != 0))
}

/// Changes how `task` is scheduled. A real-time policy takes the slack that
/// was set for its timers away.
fn change(task: &Arc<Task>, how: impl FnOnce(Scheduling) -> Result<Scheduling>) -> Result<()> {
    sched::set_scheduling(task, how)?;
    if let Some(user) = task.user() {
        if task.scheduling().policy.is_realtime() {
            user.timer_slack.set(0);
        }
    }
    Ok(())
}

/// Gives the thread the `priority` a program has at `param`, and a policy
/// if there is one.
fn set_priority(tid: Pid, policy: Option<u32>, param: u64) -> Result {
    if tid < 0 || param == 0 {
        return Err(Errno::EINVAL);
    }
    let priority: i32 = uaccess::read(param)?;
    let task = thread(tid)?;
    let policy = policy.map(self::policy).transpose()?;
    let rights = rights(&task)?;
    change(&task, |now| {
        let request = Request {
            policy,
            priority: priority as u32,
            nice: now.nice.into(),
        };
        now.change(request, rights)
    })?;
    Ok(0)
}

pub fn sched_setscheduler(tid: Pid, policy: u32, param: u64) -> Result {
    if (policy as i32) < 0 {
        return Err(Errno::EINVAL);
    }
    set_priority(tid, Some(policy), param)
}

pub fn sched_setparam(tid: Pid, param: u64) -> Result {
    set_priority(tid, None, param)
}

pub fn sched_getscheduler(tid: Pid) -> Result {
    if tid < 0 {
        return Err(Errno::EINVAL);
    }
    let scheduling = thread(tid)?.scheduling();
    let reset = if scheduling.reset_on_fork {
        SCHED_RESET_ON_FORK
    } else {
        0
    };
    Ok((scheduling.policy.number() | reset).into())
}

pub fn sched_getparam(tid: Pid, param: u64) -> Result {
    if tid < 0 || param == 0 {
        return Err(Errno::EINVAL);
    }
    let scheduling = thread(tid)?.scheduling();
    uaccess::write(param, &i32::from(scheduling.priority))?;
    Ok(0)
}

/// The `struct sched_attr` at `at`, which says how long it is. One from a
/// later version may have more, as long as that is all zero.
fn read_attr(at: u64) -> Result<SchedAttr> {
    const KNOWN: usize = size_of::<SchedAttr>();
    let size = match uaccess::read::<u32>(at)? {
        0 => SCHED_ATTR_SIZE_VER0,
        size => size,
    };
    let too_big = || {
        uaccess::write(at, &(KNOWN as u32))?;
        Err(Errno::E2BIG)
    };
    if !(SCHED_ATTR_SIZE_VER0 as usize..=PAGE_SIZE).contains(&(size as usize)) {
        return too_big();
    }
    let mut bytes = uaccess::read_vec(at, size as usize)?;
    if bytes.iter().skip(KNOWN).any(|&byte| byte != 0) {
        return too_big();
    }
    bytes.resize(KNOWN, 0);
    let attr = SchedAttr::read_from(&bytes).ok_or(Errno::EINVAL)?;
    if attr.sched_flags & SCHED_FLAG_UTIL_CLAMP != 0 && size < SCHED_ATTR_SIZE_VER1 {
        return Err(Errno::EINVAL);
    }
    Ok(attr)
}

/// Programs may also ask for a time slice in `sched_runtime`, which follows
/// from the nice value here.
pub fn sched_setattr(tid: Pid, attr: u64, flags: u32) -> Result {
    if attr == 0 || tid < 0 || flags != 0 {
        return Err(Errno::EINVAL);
    }
    let attr = read_attr(attr)?;
    if (attr.sched_policy as i32) < 0 {
        return Err(Errno::EINVAL);
    }
    let has = |flag| attr.sched_flags & flag != 0;
    let task = thread(tid)?;
    let policy = match has(SCHED_FLAG_KEEP_POLICY) {
        true => None,
        false => {
            let policy = Policy::from_number(attr.sched_policy).ok_or(Errno::EINVAL)?;
            Some((policy, has(SCHED_FLAG_RESET_ON_FORK)))
        }
    };
    if attr.sched_flags & !SCHED_FLAG_ALL != 0 {
        return Err(Errno::EINVAL);
    }
    let rights = rights(&task)?;
    change(&task, |now| {
        let request = match has(SCHED_FLAG_KEEP_PARAMS) {
            true => Request {
                policy,
                priority: now.priority.into(),
                nice: now.nice.into(),
            },
            false => Request {
                policy,
                priority: attr.sched_priority,
                nice: attr.sched_nice,
            },
        };
        let new = now.change(request, rights)?;
        // Nothing here picks a CPU by how much of it a thread uses.
        match has(SCHED_FLAG_UTIL_CLAMP) {
            true => Err(Errno::EOPNOTSUPP),
            false => Ok(new),
        }
    })?;
    Ok(0)
}

pub fn sched_getattr(tid: Pid, attr: u64, size: u32, flags: u32) -> Result {
    let fits = (SCHED_ATTR_SIZE_VER0 as usize..=PAGE_SIZE).contains(&(size as usize));
    if attr == 0 || tid < 0 || !fits || flags != 0 {
        return Err(Errno::EINVAL);
    }
    let scheduling = thread(tid)?.scheduling();
    let mut answer = SchedAttr::zeroed();
    answer.size = size.min(SCHED_ATTR_SIZE_VER1);
    answer.sched_policy = scheduling.policy.number();
    if scheduling.reset_on_fork {
        answer.sched_flags = SCHED_FLAG_RESET_ON_FORK;
    }
    if scheduling.policy.is_realtime() {
        answer.sched_priority = scheduling.priority.into();
    } else {
        answer.sched_nice = scheduling.nice.into();
        answer.sched_runtime = sched::SLICE.as_nanos() as u64;
    }
    let known = answer.size as usize;
    uaccess::copy_to_user(attr, &answer.as_bytes()[..known])?;
    uaccess::copy_to_user(attr + known as u64, &vec![0; size as usize - known])?;
    Ok(0)
}

/// How long the thread runs before another of its kind does; 0 for one that
/// does not take turns.
pub fn sched_rr_get_interval(tid: Pid, interval: u64) -> Result {
    if tid < 0 {
        return Err(Errno::EINVAL);
    }
    let scheduling = thread(tid)?.scheduling();
    let turn = match scheduling.policy {
        Policy::Fifo => Duration::ZERO,
        Policy::RoundRobin => sched::ROUND,
        _ => sched::SLICE,
    };
    let turn = Timespec {
        tv_sec: turn.as_secs() as i64,
        tv_nsec: turn.subsec_nanos().into(),
    };
    uaccess::write(interval, &turn)?;
    Ok(0)
}

pub fn sched_get_priority_max(policy: u32) -> Result {
    Policy::priorities(policy).map(|(_, highest)| highest.into())
}

pub fn sched_get_priority_min(policy: u32) -> Result {
    Policy::priorities(policy).map(|(lowest, _)| lowest.into())
}

/// Which priority the I/O of the threads has. That of one thread is what
/// `ioprio_set` gave it; of more, the first of those that apply.
pub fn ioprio_get(which: u32, who: i32) -> Result {
    let found = io_threads(which, who)?;
    let priority = |task: &Task| {
        task.user()
            .and_then(|thread| thread.io_context.get())
            .map_or(Priority::NONE, |context| {
                Priority::from_bits(context.load(Ordering::Relaxed))
            })
    };
    let best = match which {
        IOPRIO_WHO_PROCESS => priority(&found[0]),
        _ => {
            let all = found
                .iter()
                .map(|task| priority(task).of(task.scheduling()));
            all.reduce(Priority::best).ok_or(Errno::ESRCH)?
        }
    };
    Ok(best.to_bits().into())
}

pub fn ioprio_set(which: u32, who: i32, priority: u32) -> Result {
    let cred = process::cred();
    let (priority, privileged) = Priority::parse(priority)?;
    if privileged && !cred.capable(Capability::SysAdmin) && !cred.capable(Capability::SysNice) {
        return Err(Errno::EPERM);
    }
    for task in io_threads(which, who)? {
        let thread = task.user().ok_or(Errno::ESRCH)?;
        let theirs = thread.own_cred();
        let owns = [cred.uid, cred.euid].contains(&theirs.uid);
        if !owns && !cred.capable(Capability::SysNice) || cred.is_outranked_by(&theirs) {
            return Err(Errno::EPERM);
        }
        thread
            .io_context
            .call_once(Default::default)
            .store(priority.to_bits(), Ordering::Relaxed);
    }
    Ok(0)
}

/// The threads `ioprio_get` and `ioprio_set` are about.
fn io_threads(which: u32, who: i32) -> Result<Vec<Arc<Task>>> {
    let which = match which {
        IOPRIO_WHO_PROCESS => PRIO_PROCESS,
        IOPRIO_WHO_PGRP => PRIO_PGRP,
        IOPRIO_WHO_USER => PRIO_USER,
        _ => return Err(Errno::EINVAL),
    };
    threads(which, who)
}

const PRIO_PROCESS: u32 = 0;
const PRIO_PGRP: u32 = 1;
const PRIO_USER: u32 = 2;

/// The threads `getpriority` and `setpriority` are about: one, or those of
/// a process group or a user, of whom only the processes that the caller has
/// numbers for count. The caller's for a `who` of 0.
fn threads(which: u32, who: i32) -> Result<Vec<Arc<Task>>> {
    let mut found = Vec::new();
    let mut add = |process: &Arc<Process>| {
        process.with_threads(|threads| found.extend(threads.iter().cloned()));
    };
    match which {
        PRIO_PROCESS if who < 0 => return Err(Errno::ESRCH),
        PRIO_PROCESS => found.push(thread(who)?),
        PRIO_PGRP => {
            let pgid = match who {
                0 => current().process().group().pgid,
                pgid => process::named(pgid).ok_or(Errno::ESRCH)?,
            };
            process::for_each(|process| {
                if process.group().pgid == pgid {
                    add(process);
                }
            });
        }
        PRIO_USER => {
            let uid = match who {
                0 => process::cred().uid,
                uid => process::user_ns()
                    .global_uid(uid as u32)
                    .ok_or(Errno::ESRCH)?,
            };
            let caller = current();
            let ns = caller.process().pid_ns();
            process::for_each(|process| {
                if process.cred().uid == uid && process.identity().shown(ns) != 0 {
                    add(process);
                }
            });
        }
        _ => return Err(Errno::EINVAL),
    }
    match found.is_empty() {
        true => Err(Errno::ESRCH),
        false => Ok(found),
    }
}

/// The nice value of the least nice thread, from 20, so that no answer is
/// an error.
pub fn getpriority(which: u32, who: i32) -> Result {
    let nice = threads(which, who)?.iter().map(|task| task.nice()).min();
    Ok((20 - nice.unwrap_or(0)) as u64)
}

/// Sets the nice value of every thread the caller may. Being less nice than
/// before takes `CAP_SYS_NICE` or an `RLIMIT_NICE` that allows it.
pub fn setpriority(which: u32, who: i32, nice: i32) -> Result {
    let nice = nice.clamp(-20, 19);
    let mut result = Ok(0);
    for task in threads(which, who)? {
        let rights = rights(&task)?;
        let set = sched::set_scheduling(&task, |now| {
            if !rights.owner {
                return Err(Errno::EPERM);
            }
            if !may_set_nice(now.nice.into(), nice, rights) {
                return Err(Errno::EACCES);
            }
            if rights.outranked {
                return Err(Errno::EPERM);
            }
            Ok(Scheduling {
                nice: nice as i8,
                ..now
            })
        });
        result = set.map_or_else(Err, |()| result);
    }
    result
}

/// The CPU the caller runs on, on NUMA node 0.
pub fn getcpu(cpu: u64, node: u64) -> Result {
    if cpu != 0 {
        uaccess::write(cpu, &(percpu::this().id as u32))?;
    }
    if node != 0 {
        uaccess::write(node, &0u32)?;
    }
    Ok(0)
}
