//! Scheduling policy and CPU placement.

use alloc::{sync::Arc, vec::Vec};

use abi::Errno;
use cred::Capability;

use super::{process::process_or_self, signal::find_thread, Result};
use crate::{
    percpu::{self, CpuSet},
    process::{self, current, Pid, Process, RLIMIT_NICE},
    sched::{self, Task},
    uaccess,
};

const SCHED_OTHER: u32 = 0;
const SCHED_FIFO: u32 = 1;
const SCHED_RR: u32 = 2;
const SCHED_BATCH: u32 = 3;
const SCHED_IDLE: u32 = 5;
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
    if !process::cred().may_schedule(&target.cred()) {
        return Err(Errno::EPERM);
    }
    let cpus = CpuSet(u64::from_le_bytes(bytes)).intersect(percpu::online());
    if cpus.is_empty() {
        return Err(Errno::EINVAL);
    }
    sched::set_affinity(&task, cpus);
    Ok(0)
}

/// Every task is `SCHED_OTHER` with priority 0.
pub fn sched_getscheduler(pid: Pid) -> Result {
    if pid < 0 {
        return Err(Errno::EINVAL);
    }
    process_or_self(pid)?;
    Ok(SCHED_OTHER.into())
}

pub fn sched_getparam(pid: Pid, param: u64) -> Result {
    if pid < 0 || param == 0 {
        return Err(Errno::EINVAL);
    }
    process_or_self(pid)?;
    uaccess::write(param, &0i32)?;
    Ok(0)
}

pub fn sched_get_priority_max(policy: u32) -> Result {
    match policy {
        SCHED_FIFO | SCHED_RR => Ok(99),
        SCHED_OTHER | SCHED_BATCH | SCHED_IDLE => Ok(0),
        _ => Err(Errno::EINVAL),
    }
}

pub fn sched_get_priority_min(policy: u32) -> Result {
    match policy {
        SCHED_FIFO | SCHED_RR => Ok(1),
        SCHED_OTHER | SCHED_BATCH | SCHED_IDLE => Ok(0),
        _ => Err(Errno::EINVAL),
    }
}

const PRIO_PROCESS: u32 = 0;
const PRIO_PGRP: u32 = 1;
const PRIO_USER: u32 = 2;

/// The threads `getpriority` and `setpriority` are about: one, or those of
/// a process group or a user. The caller's for a `who` of 0.
fn threads(which: u32, who: i32) -> Result<Vec<Arc<Task>>> {
    let mut found = Vec::new();
    let mut add = |process: &Arc<Process>| {
        process.with_threads(|threads| found.extend(threads.iter().cloned()));
    };
    match which {
        PRIO_PROCESS => found.push(thread(who)?),
        PRIO_PGRP => {
            let pgid = match who {
                0 => current().process().group().pgid,
                pgid => pgid,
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
                uid => uid as u32,
            };
            process::for_each(|process| {
                if process.cred().uid == uid {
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
    let cred = process::cred();
    let limit = current().process().rlimit(RLIMIT_NICE).rlim_cur;
    let allowed = (20 - nice) as u64 <= limit || cred.capable(Capability::SysNice);
    let mut result = Ok(0);
    for task in threads(which, who)? {
        let Some(target) = task.user() else {
            continue;
        };
        if !cred.may_schedule(&target.cred()) {
            result = Err(Errno::EPERM);
        } else if nice < task.nice() && !allowed {
            result = Err(Errno::EACCES);
        } else {
            task.set_nice(nice);
        }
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
