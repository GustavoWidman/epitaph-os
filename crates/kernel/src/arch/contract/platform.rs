use crate::{
    acpi::{Fadt, Madt},
    time::Instant,
};

/// Interrupt controllers, the clock, the per-CPU timer and power.
pub trait Platform {
    /// Brings up the boot CPU's interrupt controllers, the clock and timer,
    /// and the console receive interrupt. Interrupts stay masked.
    fn init_platform(madt: &Madt);

    /// A free-running counter that never goes backwards.
    fn clock_ticks() -> u64;

    fn clock_hz() -> u64;

    /// Arms this CPU's one-shot timer to interrupt at `deadline`, at once if
    /// it has passed, or stops it.
    fn arm_timer(deadline: Option<Instant>);

    /// The wall clock, read from the real-time clock.
    fn rtc_unix_seconds() -> u64;

    /// Turns the machine off with the method `fadt` names. Returns when it
    /// names none or the machine stayed on.
    fn power_off(fadt: &Fadt);

    /// Resets the machine with the method `fadt` names, or the
    /// architecture's usual one. Returns when the machine kept running.
    fn reset(fadt: &Fadt);
}
