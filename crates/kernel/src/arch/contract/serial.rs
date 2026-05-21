pub trait Serial {
    fn write_byte(byte: u8);

    fn write_str(message: &str) {
        for byte in message.bytes() {
            Self::write_byte(byte);
        }
    }
}

#[cfg(feature = "zombie-test")]
pub trait SerialInput {
    fn read_byte() -> Option<u8>;
}

pub fn write_byte<S>(byte: u8)
where
    S: Serial,
{
    S::write_byte(byte)
}

pub fn write_str<S>(message: &str)
where
    S: Serial,
{
    S::write_str(message)
}

#[cfg(feature = "zombie-test")]
pub fn read_byte<S>() -> Option<u8>
where
    S: SerialInput,
{
    S::read_byte()
}
