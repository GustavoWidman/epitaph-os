//! What a virtual machine has and what its CPUs may do, as Linux's KVM has it
//! for a program such as QEMU: where its memory is, what `cpuid` tells it,
//! which registers it may set to what, which interrupt comes next, and what an
//! instruction does that wants something of a device. Only [`svm`] knows how a
//! real CPU runs a guest, and nothing here has one do it.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod apic;
pub mod control;
pub mod cpuid;
pub mod decode;
pub mod events;
pub mod interface;
pub mod msr;
pub mod routes;
pub mod run;
pub mod slots;
pub mod svm;
pub mod walk;

/// A guest or its owner asked for what it may not have: `#GP` for the one,
/// `EINVAL` for the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused;

/// Whether the CPU takes `address` with 48 bits, of which the last repeats.
pub fn is_canonical(address: u64) -> bool {
    let high = address as i64 >> 47;
    high == 0 || high == -1
}
