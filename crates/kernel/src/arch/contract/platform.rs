use alloc::vec::Vec;

use crate::{
    acpi::{Fadt, Madt},
    irq::Msi,
    time::Instant,
};

/// Interrupt controllers, the clock, the per-CPU timer and power.
pub trait Platform {
    /// Brings up the boot CPU's interrupt controllers, the clock and timer,
    /// and the console receive interrupt. Interrupts stay masked.
    fn init_platform(madt: &Madt);

    /// Brings up the calling CPU's part of the interrupt controller and its
    /// timer, after the boot CPU ran `init_platform`. Interrupts stay
    /// masked.
    fn init_secondary_platform();

    /// The interrupt controller's name for the calling CPU, as the MADT
    /// lists it: the local APIC ID, or the MPIDR affinity fields.
    fn hardware_id() -> u64;

    /// Sends the reschedule IPI to the CPU named `hardware_id`, whose
    /// handler calls `smp::on_kick`.
    fn send_kick(hardware_id: u64);

    /// Starts the CPU named `hardware_id`, which loads the kernel's
    /// exception vectors, address space and stack `stack_top` and calls
    /// `smp::secondary_main(arg)` with interrupts masked. Returns once the
    /// start is under way.
    ///
    /// # Safety
    ///
    /// `stack_top` is the top of a mapped stack that nothing else uses, and
    /// the CPU is not running.
    unsafe fn start_cpu(hardware_id: u64, stack_top: usize, arg: usize)
        -> Result<(), &'static str>;

    /// Message-signalled interrupts for the PCI function `requester_id`,
    /// one per entry of `cpus`, each delivered to the CPU it names by its
    /// kernel number. Each comes with the slot `irq::dispatch` runs when it
    /// arrives.
    fn allocate_msi(requester_id: u32, cpus: &[usize]) -> Result<Vec<(Msi, usize)>, &'static str>;

    /// Orders this CPU's earlier stores to memory before its next store
    /// to a device register, such as the doorbell that tells a device to
    /// read what was just written.
    fn io_barrier();

    /// A free-running counter that never goes backwards.
    fn clock_ticks() -> u64;

    fn clock_hz() -> u64;

    /// The counter behind `clock_ticks`, read as cheaply as can be: it may
    /// be read ahead of the instructions before.
    fn timing() -> u64;

    /// Fills `bytes`, a whole number of words, from the CPU's own random
    /// number generator, the one for seeds if it has that. Returns whether
    /// it did: a CPU without one, or whose generator fails, leaves zeros.
    fn hardware_random(bytes: &mut [u8]) -> bool;

    /// Arms this CPU's one-shot timer to interrupt at `deadline`, at once if
    /// it has passed.
    fn arm_timer(deadline: Instant);

    /// The wall clock, read from the real-time clock.
    fn rtc_unix_seconds() -> u64;

    /// Turns the machine off with the method `fadt` names. Returns when it
    /// names none or the machine stayed on.
    fn power_off(fadt: &Fadt);

    /// Resets the machine with the method `fadt` names, or the
    /// architecture's usual one. Returns when the machine kept running.
    fn reset(fadt: &Fadt);
}
