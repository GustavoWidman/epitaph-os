//! The kernel console on the boot serial port: formatted output from any
//! context. Input goes to the console tty in `terminal::console`.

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

/// Hands the serial port to `report`, whose lines nothing else comes
/// between. Goes on without the output lock if a hung CPU holds it.
pub(crate) fn with_output(report: impl FnOnce(&mut dyn Write) -> fmt::Result) {
    let _guard = OUTPUT.lock_patiently();
    let _ = report(&mut SerialWriter);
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

/// Writes bytes the console tty has already processed for output.
pub(crate) fn write_raw(bytes: &[u8]) {
    let _guard = OUTPUT.lock();
    let serial = CurrentArch::serial();
    for &byte in bytes {
        serial.write_byte(byte);
    }
}

/// Blocks until the console tty has input, then reads up to
/// `buffer.len()` bytes of it and returns how many.
pub fn read(buffer: &mut [u8]) -> usize {
    crate::terminal::console::read(buffer)
}

/// The receive interrupt.
pub(crate) fn on_input_interrupt() {
    crate::terminal::console::receive();
}
