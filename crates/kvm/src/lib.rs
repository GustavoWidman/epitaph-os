//! What a virtual machine has and what its CPUs may do, as Linux's KVM has it
//! for a program such as QEMU: where its memory is, what `cpuid` tells it,
//! which registers it may set to what, and which interrupt comes next. None of
//! it knows how the real CPU runs a guest.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod slots;
