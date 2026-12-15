//! The policy a thread is scheduled under.

use crate::raw::{call, Sys};

pub const OTHER: u32 = 0;
pub const FIFO: u32 = 1;
pub const RR: u32 = 2;
pub const BATCH: u32 = 3;
pub const IDLE: u32 = 5;
pub const RESET_ON_FORK: u32 = 0x4000_0000;

/// Gives thread `tid`, the caller for 0, a policy and a priority.
pub fn set(tid: i32, policy: u32, priority: i32) -> Result<u64, i32> {
    let at = &priority as *const i32 as u64;
    call(Sys::sched_setscheduler, [tid as u64, policy.into(), at])
}

pub fn policy(tid: i32) -> Result<u32, i32> {
    call(Sys::sched_getscheduler, [tid as u64]).map(|policy| policy as u32)
}

pub fn priority(tid: i32) -> Result<i32, i32> {
    let mut priority = -1i32;
    let at = &mut priority as *mut i32 as u64;
    call(Sys::sched_getparam, [tid as u64, at]).map(|_| priority)
}
