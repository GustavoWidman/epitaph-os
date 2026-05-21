use crate::serial;

pub(crate) fn write_byte(byte: u8) {
    serial::write_byte(byte)
}

pub(crate) fn write_str(message: &str) {
    serial::write_str(message)
}

pub(crate) fn read_u16() -> u16 {
    let mut bytes = [0u8; 2];
    read_exact(&mut bytes);
    u16::from_le_bytes(bytes)
}

pub(crate) fn read_u64() -> u64 {
    let mut bytes = [0u8; 8];
    read_exact(&mut bytes);
    u64::from_le_bytes(bytes)
}

pub(crate) fn read_exact(buffer: &mut [u8]) {
    for slot in buffer {
        *slot = read_required_byte();
    }
}

pub(crate) fn read_required_byte() -> u8 {
    loop {
        if let Some(byte) = serial::read_byte() {
            return byte;
        }
    }
}
