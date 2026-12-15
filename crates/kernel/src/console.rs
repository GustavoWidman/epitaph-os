//! The kernel console on the boot serial port, and the log that `syslog`
//! reads: formatted output from any context. Input goes to the console tty in
//! `terminal::console`.

use core::{
    fmt::{self, Write},
    sync::atomic::{AtomicU8, Ordering},
};

use klog::Ring;

use crate::{
    arch::{Arch, CurrentArch},
    sync::{IrqSpinLock, IrqSpinLockGuard},
    time,
};

/// Serializes whole messages, so lines from different CPUs and from
/// interrupt handlers do not interleave.
static OUTPUT: IrqSpinLock<()> = IrqSpinLock::new(());

/// How much the log holds.
pub const LOG_SIZE: usize = 128 << 10;
/// What [`print`] said. Its lock is the last that anyone takes.
pub static LOG: IrqSpinLock<Ring<LOG_SIZE>> = IrqSpinLock::new(Ring::new());

/// The console shows messages of a level below this, 1 to 8.
pub static CONSOLE_LEVEL: AtomicU8 = AtomicU8::new(7);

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
    let _ = LOG.lock().at(time::now().as_nanos()).write_fmt(args);
    if klog::LEVEL < CONSOLE_LEVEL.load(Ordering::Relaxed) {
        let _ = SerialWriter.write_fmt(args);
    }
}

/// Hands the serial port to `report`, whose lines nothing else comes
/// between. Goes on without the output lock if a hung CPU holds it.
pub(crate) fn with_output(report: impl FnOnce(&mut dyn Write) -> fmt::Result) {
    let _guard = hold();
    let _ = report(&mut SerialWriter);
}

/// Keeps the serial port from every other CPU while the guard lives, for
/// what a CPU prints with [`print_unlocked`] as it stops. There is no guard
/// when the holder does not let go, which may be a message on this CPU that
/// a panic interrupted.
pub(crate) fn hold() -> Option<IrqSpinLockGuard<'static, ()>> {
    OUTPUT.lock_patiently()
}

/// Writes without taking the output lock, for a caller that asked for it
/// with [`hold`].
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
