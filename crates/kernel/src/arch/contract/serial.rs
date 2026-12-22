/// What a serial line receives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Input {
    Byte(u8),
    /// The sender held the line low for longer than a byte takes.
    Break,
}

/// What Linux calls a serial port and the terminal on it.
pub struct Names {
    pub terminal: &'static str,
    /// The terminal's device number, major and minor.
    pub number: (u32, u32),
    /// The port among the platform's devices, and its driver.
    pub port: &'static str,
    pub driver: &'static str,
    pub modalias: &'static str,
}

pub trait Serial {
    /// What the port is called, unless the machine has none.
    fn names(&self) -> Option<&'static Names>;

    /// Whether the port is the console of a machine that has a screen too,
    /// unless `console=` names one.
    fn is_console(&self) -> bool {
        false
    }

    /// Makes the device reachable once the page allocator works. `rsdp` leads
    /// to the tables of ACPI, which may tell where it is.
    fn init(&self, _rsdp: u64) {}

    /// How many bytes the transmitter takes now, by one look at the device.
    /// A port that is missing takes any number of them.
    fn room(&self) -> usize;

    /// Sends a byte that there is room for.
    fn put(&self, byte: u8);

    /// How many bytes an empty transmitter takes.
    fn fifo(&self) -> usize;

    /// Whether everything is sent, to the last bit.
    fn is_idle(&self) -> bool;

    /// Whether the transmitter's interrupt gets through.
    fn can_interrupt(&self) -> bool;

    /// Turns the transmitter's interrupt on, which comes when there is room
    /// for more. `false` if it may only do so once some bytes were sent.
    fn start_sending(&self) -> bool;

    /// Turns the transmitter's interrupt off.
    fn stop_sending(&self);

    /// Ends serving the interrupt, after which the next one comes. That of
    /// the transmitter stays on if there is `more` to send.
    fn served(&self, more: bool);

    /// What was received next, if anything is waiting.
    fn read(&self) -> Option<Input>;
}
