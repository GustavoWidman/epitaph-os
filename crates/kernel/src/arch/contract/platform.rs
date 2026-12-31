use alloc::vec::Vec;

use crate::{
    acpi::{Fadt, Madt},
    irq::{LineHandler, Msi},
    time::Instant,
};

/// A start of a CPU that is prepared.
#[derive(Clone, Copy)]
pub struct CpuStart {
    pub hardware_id: u64,
    /// The physical addresses of the first code that it runs and of what
    /// that code reads.
    pub code: u64,
    pub parameters: u64,
}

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

    /// Prepares a start of the CPU named `hardware_id`: it is to load the
    /// kernel's exception vectors, address space and stack `stack_top` and
    /// call `smp::secondary_main(arg)` with interrupts masked. A CPU of an
    /// earlier start that is not there yet either still finds what was
    /// prepared for it or stops.
    ///
    /// # Safety
    ///
    /// `stack_top` is the top of a mapped stack that nothing else ever uses,
    /// and the CPU is not running.
    unsafe fn prepare_cpu(
        hardware_id: u64,
        stack_top: usize,
        arg: usize,
    ) -> Result<CpuStart, &'static str>;

    /// Has the CPU go, and returns once the start is under way.
    fn start_cpu(start: CpuStart) -> Result<(), &'static str>;

    /// Message-signalled interrupts for the PCI function `requester_id`,
    /// one per entry of `cpus`, each delivered to the CPU it names by its
    /// kernel number. Each comes with the slot `irq::dispatch` runs when it
    /// arrives.
    fn allocate_msi(requester_id: u32, cpus: &[usize]) -> Result<Vec<(Msi, usize)>, &'static str>;

    /// What Linux calls the interrupt controller that the lines end at.
    const LINE_CONTROLLER: &'static str;

    /// Has `handler` run on the first CPU while the PCI interrupt pin `pin`
    /// of a root's bus is up, which is one of four. `line` is what the
    /// firmware says of where it leads. Others may share it.
    fn serve_pin(
        pin: u8,
        line: u8,
        device: &'static str,
        handler: LineHandler,
    ) -> Result<(), &'static str>;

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

    /// Arms the timer for `deadline` on a CPU that is to take no interrupt but
    /// the timer's from here on, even while it serves one, be it the timer's.
    /// Interrupts are masked until this is done. Each that comes then is for
    /// [`overdue`](crate::firmware::overdue).
    fn let_only_timer_in(deadline: Instant);

    /// Undoes [`Platform::let_only_timer_in`], for a test that goes on. Those
    /// that had to wait come now.
    #[cfg(feature = "ktest")]
    fn let_all_in();

    /// The wall clock, read from the real-time clock. `None` on a machine
    /// without one that the kernel is to read itself.
    fn rtc_unix_seconds() -> Option<u64>;

    /// Turns the machine off with the method `fadt` names. Returns when it
    /// names none or the machine stayed on.
    fn power_off(fadt: &Fadt);

    /// Resets the machine with the method `fadt` names, or the
    /// architecture's usual one. Returns when the machine kept running.
    fn reset(fadt: &Fadt);
}
