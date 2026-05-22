pub trait Serial {
    fn write_byte(&self, byte: u8);

    fn write_str(&self, message: &str) {
        for byte in message.bytes() {
            self.write_byte(byte);
        }
    }
}
