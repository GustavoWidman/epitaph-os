pub trait Cpu {
    fn halt(self) -> !;

    /// Masks interrupts and reports whether they were enabled before.
    fn disable_interrupts(self) -> bool;

    fn restore_interrupts(self, enabled: bool);

    fn enable_interrupts(self);

    /// Enables interrupts and sleeps until one arrives, with no window for
    /// the interrupt to slip in before the sleep. Returns with interrupts
    /// enabled once the handler has run.
    fn wait_for_interrupt(self);
}
