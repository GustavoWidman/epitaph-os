//! Virtual machines, as Linux's KVM makes them for a program such as QEMU. The
//! crate `kvm` has the rules, [`crate::mm::nested`] the memory, and
//! [`crate::arch::x86_64::svm`] what a real CPU does.

mod controllers;
mod cpu;
mod device;
mod local;
mod machine;
mod runner;
mod stand_in;

#[cfg(feature = "ktest")]
pub use ::kvm::interface::Special;
#[cfg(feature = "ktest")]
pub use cpu::Port;
pub use cpu::{host, Cpu, Exit};
pub(crate) use device::{is_there, Device, DEV, NODE};
pub(crate) use machine::count;
pub(crate) use runner::map;
