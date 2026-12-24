//! What decides which thread a CPU runs, without a kernel: the policies of
//! threads and who may set them, the queue of real-time tasks, the priorities
//! of I/O, when idle CPUs leave those of the host to others, the time that the
//! host takes, and whether a CPU still has the registers of a thread. And lines
//! of those that wait, and of those that sleep until a time.

#![no_std]

extern crate alloc;

mod gate;
pub mod ioprio;
mod load;
mod policy;
pub mod pv_time;
mod realtime;
mod registers;
pub mod sleepers;
mod spell;
mod steal;
pub mod waiters;

pub use self::{
    gate::{Account, Gate},
    load::Loads,
    policy::{may_set_nice, Policy, Rank, Request, Rights, Scheduling},
    realtime::{Queue, Relief, RELIEF},
    registers::{Held, Parked},
    spell::Spell,
    steal::Stolen,
};

pub type Result<T> = core::result::Result<T, abi::Errno>;
