//! Interrupts that devices raise by writing a message: MSI-X.
//!
//! The architecture turns each message into an interrupt number of its own,
//! a local APIC vector or a GIC LPI, and names it by a slot in one table of
//! handlers. A slot's handler is set once, before the device learns the
//! message, and is read without a lock when the interrupt arrives.

use alloc::{boxed::Box, vec::Vec};

use spin::Once;

use crate::arch::{CurrentArch, Platform};

pub type Handler = Box<dyn Fn() + Send + Sync>;

/// How many message-signalled interrupts the kernel hands out.
pub const SLOTS: usize = 256;

static HANDLERS: [Once<Handler>; SLOTS] = [const { Once::new() }; SLOTS];

/// What a device writes to raise one interrupt: `data` to `address`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Msi {
    pub address: u64,
    pub data: u32,
}

/// Message-signalled interrupts for the PCI function `requester_id`, one
/// per entry of `targets`: each is delivered to the CPU it names, by its
/// kernel number, and runs its handler there.
pub fn allocate_msi(
    requester_id: u32,
    targets: Vec<(usize, Handler)>,
) -> Result<Vec<Msi>, &'static str> {
    let cpus: Vec<usize> = targets.iter().map(|&(cpu, _)| cpu).collect();
    let vectors = CurrentArch::allocate_msi(requester_id, &cpus)?;
    for (&(_, slot), (_, handler)) in vectors.iter().zip(targets) {
        HANDLERS[slot].call_once(|| handler);
    }
    Ok(vectors.into_iter().map(|(msi, _)| msi).collect())
}

/// Runs the handler of `slot`, from the architecture's interrupt entry.
pub fn dispatch(slot: usize) {
    if let Some(handler) = HANDLERS.get(slot).and_then(Once::get) {
        handler();
    }
}
