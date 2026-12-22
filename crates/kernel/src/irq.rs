//! Interrupts of devices, which raise them by writing a message or by a line
//! of their own, and the stack every interrupt is served on.
//!
//! The architecture turns each message into an interrupt number of its own,
//! a local APIC vector or a GIC LPI, and names it by a slot in one table of
//! handlers. A slot's handler is set once, before the device learns the
//! message, and is read without a lock when the interrupt arrives.

pub mod count;
pub mod time;

use alloc::{boxed::Box, vec::Vec};
use core::ptr;

use spin::Once;

use crate::{
    arch::{Arch, Context, Cpu, CurrentArch, Platform},
    percpu,
    profile::{self, Interrupt, Interrupted},
};

pub type Handler = Box<dyn Fn() + Send + Sync>;

/// How many message-signalled interrupts the kernel hands out.
pub const SLOTS: usize = 256;

static HANDLERS: [Once<Served>; SLOTS] = [const { Once::new() }; SLOTS];

struct Served {
    handler: Handler,
    /// The device, where the interrupt is a line of it.
    line_of: Option<&'static str>,
}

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
        HANDLERS[slot].call_once(|| Served {
            handler,
            line_of: None,
        });
    }
    Ok(vectors.into_iter().map(|(msi, _)| msi).collect())
}

/// Has `handler` run for the interrupt `slot`, which is a line of `device`.
pub fn serve(slot: usize, device: &'static str, handler: Handler) -> Result<(), &'static str> {
    let mut taken = true;
    HANDLERS[slot].call_once(|| {
        taken = false;
        Served {
            handler,
            line_of: Some(device),
        }
    });
    match taken {
        true => Err("the line has a handler"),
        false => Ok(()),
    }
}

/// Runs the handler of `slot`, from the architecture's interrupt entry.
pub fn dispatch(slot: usize) {
    if let Some(served) = HANDLERS.get(slot).and_then(Once::get) {
        count::of_device(slot);
        (served.handler)();
    }
}

/// Runs `handle`, which serves one interrupt that found the CPU where `from`
/// says, on the CPU's interrupt stack.
/// A received packet goes all the way to its socket there and what answers
/// it is sent, as are the segments of a TCP timer, which is more than a
/// task deep in a system call has room for on its own stack. When each
/// interrupt came goes to the random number generator.
pub(crate) fn on_interrupt_stack<F: FnMut()>(from: &Interrupted, mut handle: F) {
    let interrupt = profile::ON.then(|| Interrupt::enter(from));
    let cpu = percpu::this();
    cpu.served.enter(cpu.timing.interrupt());
    // SAFETY: an interrupt masks the others and none is served yet, so the
    // stack is free.
    unsafe { switch_stack(&mut handle) };
    cpu.served.leave();
    if let Some(interrupt) = interrupt {
        interrupt.leave();
    }
}

/// Whether what [`with_room`] runs finds `bytes` of the stack free.
pub(crate) fn has_room(bytes: usize) -> bool {
    let here = 0u8;
    let here = ptr::from_ref(&here).addr();
    let stack = &percpu::this().interrupt_stack;
    !stack.holds(here) || stack.holds(here - bytes)
}

/// Whether the caller is serving an interrupt or using its stack for
/// local packet delivery. Neither may wait for the interrupted task.
pub(crate) fn on_stack() -> bool {
    let here = 0u8;
    percpu::this()
        .interrupt_stack
        .holds(ptr::from_ref(&here).addr())
}

/// Runs `work` on the CPU's interrupt stack too, with interrupts masked
/// meanwhile: it needs more room than a task may have left on its own, and
/// is as short as what an interrupt does.
pub(crate) fn with_room(work: impl FnOnce()) {
    let mut work = Some(work);
    let mut work = || {
        if let Some(work) = work.take() {
            work();
        }
    };
    let enabled = CurrentArch::cpu().disable_interrupts();
    if on_stack() {
        work();
    } else {
        // SAFETY: interrupts are masked and none is being served, so the
        // stack is free.
        unsafe { switch_stack(&mut work) };
    }
    CurrentArch::cpu().restore_interrupts(enabled);
}

/// Calls `handle` on the calling CPU's interrupt stack.
///
/// # Safety
///
/// Interrupts are masked and nothing uses the stack. `handle` switches no
/// task: it sets `need_resched` at most.
unsafe fn switch_stack<F: FnMut()>(handle: &mut F) {
    extern "C" fn enter<F: FnMut()>(handle: usize) {
        // SAFETY: `switch_stack` holds it until this returns.
        let handle = unsafe { &mut *(handle as *mut F) };
        handle();
    }
    let handle = ptr::from_mut(handle).addr();
    let top = percpu::this().interrupt_stack.top();
    // SAFETY: the caller's.
    unsafe {
        // The last word leads to the interrupted stack, for whoever reads
        // the CPU's calls from outside. The stack stays 16-byte aligned.
        ptr::with_exposed_provenance_mut::<usize>(top - 8).write_volatile(handle);
        CurrentArch::call_on_stack(top - 16, enter::<F>, handle);
    }
}
