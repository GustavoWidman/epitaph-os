pub trait Serial {
    /// Makes the device reachable once the page allocator works.
    fn init(&self) {}

    fn write_byte(&self, byte: u8);

    /// The next received byte, if one is waiting.
    fn read_byte(&self) -> Option<u8>;

    fn write_str(&self, message: &str) {
        for byte in message.bytes() {
            self.write_byte(byte);
        }
    }
}
