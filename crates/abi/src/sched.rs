//! What programs say of how a thread is scheduled, and of its I/O.

use crate::pod::pod;

pub const SCHED_OTHER: u32 = 0;
pub const SCHED_FIFO: u32 = 1;
pub const SCHED_RR: u32 = 2;
pub const SCHED_BATCH: u32 = 3;
pub const SCHED_IDLE: u32 = 5;
pub const SCHED_DEADLINE: u32 = 6;
/// Goes with the policy of `sched_setscheduler`: what a thread forks starts
/// without its privileges.
pub const SCHED_RESET_ON_FORK: u32 = 0x4000_0000;

/// The flags of [`SchedAttr`].
pub const SCHED_FLAG_RESET_ON_FORK: u64 = 0x01;
pub const SCHED_FLAG_KEEP_POLICY: u64 = 0x08;
pub const SCHED_FLAG_KEEP_PARAMS: u64 = 0x10;
pub const SCHED_FLAG_UTIL_CLAMP: u64 = 0x60;
pub const SCHED_FLAG_ALL: u64 = 0x7f;

/// The size of the first [`SchedAttr`] there was, and of the one since.
pub const SCHED_ATTR_SIZE_VER0: u32 = 48;
pub const SCHED_ATTR_SIZE_VER1: u32 = 56;

pod! {
    /// `struct sched_attr`.
    pub struct SchedAttr {
        pub size: u32,
        pub sched_policy: u32,
        pub sched_flags: u64,
        pub sched_nice: i32,
        pub sched_priority: u32,
        /// Nanoseconds.
        pub sched_runtime: u64,
        pub sched_deadline: u64,
        pub sched_period: u64,
        pub sched_util_min: u32,
        pub sched_util_max: u32,
    }
    size = 56;
}

/// The classes of an I/O priority, above its [`IOPRIO_CLASS_SHIFT`].
pub const IOPRIO_CLASS_NONE: u32 = 0;
pub const IOPRIO_CLASS_RT: u32 = 1;
pub const IOPRIO_CLASS_BE: u32 = 2;
pub const IOPRIO_CLASS_IDLE: u32 = 3;
pub const IOPRIO_CLASS_SHIFT: u32 = 13;
/// The levels of a class.
pub const IOPRIO_NR_LEVELS: u32 = 8;

/// Whom `ioprio_get` and `ioprio_set` are about.
pub const IOPRIO_WHO_PROCESS: u32 = 1;
pub const IOPRIO_WHO_PGRP: u32 = 2;
pub const IOPRIO_WHO_USER: u32 = 3;
