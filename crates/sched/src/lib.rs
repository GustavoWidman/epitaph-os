//! What decides which thread a CPU runs, without a kernel: the policies of
//! threads and who may set them, the queue of real-time tasks, the
//! priorities of I/O, and when idle CPUs leave those of the host to others.
//! And lines of those that wait.

#![no_std]

extern crate alloc;

pub mod ioprio;
mod load;
mod policy;
mod realtime;
mod spell;
pub mod waiters;

pub use self::{
    load::Loads,
    policy::{may_set_nice, Policy, Rank, Request, Rights, Scheduling},
    realtime::{Queue, Relief, RELIEF},
    spell::Spell,
};

pub type Result<T> = core::result::Result<T, abi::Errno>;
