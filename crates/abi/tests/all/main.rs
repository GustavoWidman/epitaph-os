//! One program for all of these tests, which takes less time to build than one
//! for each file. `cargo xtask lint` checks that the list below has every file.

#[macro_use]
mod common;

mod consts;
mod crossing;
mod device_mapper;
mod futex;
mod ipc;
mod kvm;
mod layout;
mod loop_device;
mod native;
mod nvme;
mod sched;
mod sg;
mod syscalls;
mod timex;
mod uring;
