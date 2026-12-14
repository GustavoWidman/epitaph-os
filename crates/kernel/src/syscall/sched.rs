//! Scheduling policy and CPU placement, for the one CPU there is.

use abi::Errno;

use super::{process::process_or_self, Result};
use crate::{process::Pid, uaccess};

const SCHED_OTHER: u32 = 0;
const SCHED_FIFO: u32 = 1;
const SCHED_RR: u32 = 2;
const SCHED_BATCH: u32 = 3;
const SCHED_IDLE: u32 = 5;
/// The size of the kernel's CPU mask: one `unsigned long`.
const CPU_MASK_BYTES: u64 = 8;

/// Every task runs on CPU 0, which is all the mask holds.
pub fn sched_getaffinity(pid: Pid, len: u64, mask: u64) -> Result {
    process_or_self(pid)?;
    if len < CPU_MASK_BYTES || !len.is_multiple_of(CPU_MASK_BYTES) {
        return Err(Errno::EINVAL);
    }
    uaccess::write(mask, &1u64)?;
    Ok(CPU_MASK_BYTES)
}

/// Accepts any mask that holds CPU 0.
pub fn sched_setaffinity(pid: Pid, len: u64, mask: u64) -> Result {
    process_or_self(pid)?;
    if len == 0 {
        return Err(Errno::EINVAL);
    }
    let mut first = 0u8;
    uaccess::copy_from_user(mask, core::slice::from_mut(&mut first))?;
    if first & 1 == 0 {
        return Err(Errno::EINVAL);
    }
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

/// CPU 0 on NUMA node 0.
pub fn getcpu(cpu: u64, node: u64) -> Result {
    if cpu != 0 {
        uaccess::write(cpu, &0u32)?;
    }
    if node != 0 {
        uaccess::write(node, &0u32)?;
    }
    Ok(0)
}
