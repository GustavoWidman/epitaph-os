//! What decides which thread a CPU runs, without a kernel: the policies of
//! threads and who may set them, the queue of real-time tasks, and the
//! priorities of I/O.

#![no_std]

extern crate alloc;

pub mod ioprio;
mod load;
mod policy;
mod realtime;

pub use self::{
    load::Loads,
    policy::{may_set_nice, Policy, Rank, Request, Rights, Scheduling},
    realtime::{Queue, Relief, RELIEF},
};

pub type Result<T> = core::result::Result<T, abi::Errno>;
