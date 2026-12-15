/// What a serial line receives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Input {
    Byte(u8),
    /// The sender held the line low for longer than a byte takes.
    Break,
}

pub trait Serial {
    /// Makes the device reachable once the page allocator works.
    fn init(&self) {}

    fn write_byte(&self, byte: u8);

    /// What was received next, if anything is waiting.
    fn read(&self) -> Option<Input>;

    fn write_str(&self, message: &str) {
        for byte in message.bytes() {
            self.write_byte(byte);
        }
    }
}
