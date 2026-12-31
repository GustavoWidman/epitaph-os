//! Virtual machines, as Linux's KVM makes them for a program such as QEMU. The
//! crate `kvm` has the rules, [`crate::mm::nested`] the memory, and
//! [`crate::arch::x86_64::svm`] what a real CPU does.

mod cpu;

pub use cpu::{host, Cpu, Exit, Port, Special};
