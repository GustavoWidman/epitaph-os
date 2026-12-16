//! The kernel console on the boot serial port: output from any context. What
//! the kernel says comes from [`log`]; input goes to the console tty in
//! `terminal::console`.

use core::fmt::{self, Write};

use klog::Level;

use crate::{
    arch::{Arch, CurrentArch},
    log,
    sync::{IrqSpinLock, IrqSpinLockGuard},
};

/// Serializes whole messages, so lines from different CPUs and from
/// interrupt handlers do not interleave.
static OUTPUT: IrqSpinLock<()> = IrqSpinLock::new(());

/// The serial port, for one message at a time.
pub(crate) struct Output(#[expect(dead_code)] IrqSpinLockGuard<'static, ()>);

pub(crate) fn lock() -> Output {
    Output(OUTPUT.lock())
}

impl Output {
    pub fn write(&mut self, bytes: &[u8]) {
        write_lines(bytes);
    }
}

impl Write for Output {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.write(text.as_bytes());
        Ok(())
    }
}

/// Hands the serial port to `report`, whose lines nothing else comes
/// between, and has the log keep them too. Goes on without the output lock
/// if a hung CPU holds it.
pub(crate) fn with_output(report: impl FnOnce(&mut dyn Write) -> fmt::Result) {
    let _guard = hold();
    let _ = report(&mut Report {
        line: [0; LINE_MAX],
        len: 0,
    });
}

/// The longest line of a report that the log keeps whole.
const LINE_MAX: usize = 512;

/// Writes to the serial port, and each line to the log.
struct Report {
    line: [u8; LINE_MAX],
    len: usize,
}

impl Write for Report {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        write_lines(text.as_bytes());
        for byte in text.bytes() {
            if byte == b'\n' {
                log::note(Level::Info, &self.line[..self.len]);
                self.len = 0;
            } else if self.len < LINE_MAX {
                self.line[self.len] = byte;
                self.len += 1;
            }
        }
        Ok(())
    }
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
        write_lines(text.as_bytes());
        Ok(())
    }
}

/// Writes `bytes`, whose lines end in a newline alone.
fn write_lines(bytes: &[u8]) {
    let serial = CurrentArch::serial();
    for &byte in bytes {
        if byte == b'\n' {
            serial.write_byte(b'\r');
        }
        serial.write_byte(byte);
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
    crate::irq::count::console();
    crate::terminal::console::receive();
}
