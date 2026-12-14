pub trait Cpu {
    fn halt(self) -> !;

    /// Masks interrupts and reports whether they were enabled before.
    fn disable_interrupts(self) -> bool;

    fn restore_interrupts(self, enabled: bool);
}
