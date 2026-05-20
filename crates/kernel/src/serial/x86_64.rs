const COM1_DATA: u16 = 0x3f8;
#[cfg(feature = "zombie-test")]
const COM1_LINE_STATUS: u16 = 0x3fd;
#[cfg(feature = "zombie-test")]
const LINE_STATUS_DATA_READY: u8 = 1;

pub(crate) fn write_str(message: &str) {
    for byte in message.bytes() {
        write_byte(byte);
    }
}

pub(crate) fn write_byte(byte: u8) {
    unsafe {
        core::arch::asm!(
            "out dx, al",
            in("dx") COM1_DATA,
            in("al") byte,
            options(nomem, nostack, preserves_flags)
        );
    }
}

#[cfg(feature = "zombie-test")]
pub(crate) fn read_byte() -> Option<u8> {
    let mut status = 0u8;
    unsafe {
        core::arch::asm!(
            "in al, dx",
            in("dx") COM1_LINE_STATUS,
            out("al") status,
            options(nomem, nostack, preserves_flags)
        );
    }

    if status & LINE_STATUS_DATA_READY == 0 {
        return None;
    }

    let mut byte = 0u8;
    unsafe {
        core::arch::asm!(
            "in al, dx",
            in("dx") COM1_DATA,
            out("al") byte,
            options(nomem, nostack, preserves_flags)
        );
    }
    Some(byte)
}
