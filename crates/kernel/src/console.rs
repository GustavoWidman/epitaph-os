//! The kernel console on the boot serial port.

use core::fmt::{self, Write};

use crate::{
    arch::{Arch, CurrentArch},
    sync::IrqSpinLock,
};

/// Serializes whole messages, so lines from different CPUs and from
/// interrupt handlers do not interleave.
static OUTPUT: IrqSpinLock<()> = IrqSpinLock::new(());

#[macro_export]
macro_rules! kprint {
    ($($arg:tt)*) => {
        $crate::console::print(format_args!($($arg)*))
    };
}

#[macro_export]
macro_rules! kprintln {
    () => {
        $crate::kprint!("\n")
    };
    ($($arg:tt)*) => {
        $crate::console::print(format_args!("{}\n", format_args!($($arg)*)))
    };
}

pub fn print(args: fmt::Arguments<'_>) {
    let _guard = OUTPUT.lock();
    let _ = SerialWriter.write_fmt(args);
}

/// Writes without the output lock, for a panic that may have interrupted a
/// message on this CPU.
pub fn print_unlocked(args: fmt::Arguments<'_>) {
    let _ = SerialWriter.write_fmt(args);
}

struct SerialWriter;

impl Write for SerialWriter {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let serial = CurrentArch::serial();
        for byte in text.bytes() {
            if byte == b'\n' {
                serial.write_byte(b'\r');
            }
            serial.write_byte(byte);
        }
        Ok(())
    }
}
