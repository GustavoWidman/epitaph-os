//! The kernel console on the boot serial port: output from any context. What
//! the kernel says comes from [`log`]; input goes to the console tty in
//! `terminal::console`, whose output goes to the [`port`] too.

pub(crate) mod port;

use core::fmt::{self, Write};

use klog::Level;

use crate::{
    arch::{Arch, Cpu, CurrentArch},
    log,
    terminal::hvc,
};

/// The serial port, for one message at a time.
pub(crate) struct Output {
    /// Something was written.
    has_begun: bool,
    _port: port::Guard,
}

/// Keeps every other message and all output of the terminal from the port,
/// so that lines from different CPUs and from interrupt handlers do not
/// interleave.
pub(crate) fn lock() -> Output {
    Output {
        has_begun: false,
        _port: port::lock(),
    }
}

impl Output {
    /// Adds to the message `bytes`, whose lines end in a newline alone.
    pub fn write(&mut self, bytes: &[u8]) {
        if !self.has_begun {
            port::begin_message();
            self.has_begun = true;
        }
        for line in bytes.split_inclusive(|&byte| byte == b'\n') {
            match line.strip_suffix(b"\n") {
                Some(line) => {
                    port::add_to_message(line);
                    port::add_to_message(b"\r\n");
                }
                None => port::add_to_message(line),
            }
        }
    }
}

impl Write for Output {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.write(text.as_bytes());
        Ok(())
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        if self.has_begun {
            port::end_message();
        }
    }
}

/// Hands the serial port to `report`, whose lines nothing else comes
/// between, and has the log keep them too. They are sent when this returns.
/// Goes on without the port's lock if a hung CPU holds it.
pub(crate) fn with_output(report: impl FnOnce(&mut dyn Write) -> fmt::Result) {
    // One that came while this gives up on the port would wait for it.
    let interrupts_enabled = CurrentArch::cpu().disable_interrupts();
    let guard = port::take_over();
    port::end_line();
    let _ = report(&mut Report::new());
    port::give_back(guard);
    CurrentArch::cpu().restore_interrupts(interrupts_enabled);
}

/// The longest line of a report that the log keeps whole.
const LINE_MAX: usize = 512;

/// Writes to the serial port directly, and each line to the log.
struct Report {
    line: [u8; LINE_MAX],
    len: usize,
}

impl Report {
    const fn new() -> Report {
        Report {
            line: [0; LINE_MAX],
            len: 0,
        }
    }
}

impl Write for Report {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let returns = |byte| (byte == b'\n').then_some(b'\r');
        port::send(
            text.bytes()
                .flat_map(|byte| returns(byte).into_iter().chain([byte])),
        );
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

/// Sends all that waits, and keeps the serial port from every other CPU while
/// the guard lives, for what a CPU prints with [`print_unlocked`] as it
/// stops. There is no guard when the holder does not let go, which may be a
/// message on this CPU that a panic interrupted. Nothing waits for an
/// interrupt to be sent any more.
pub(crate) fn hold() -> Option<port::Guard> {
    let guard = port::hold();
    port::end_line();
    guard
}

/// Sends all that the consoles have yet to send before the machine goes off or
/// starts again. The serial port is first, and needs nobody at its other end.
pub(crate) fn finish() {
    port::finish();
    hvc::finish();
}

/// Sends the report of a failure to the consoles that show the kernel's
/// messages, the serial port first and in full. The virtio console has it from
/// the log.
pub(crate) fn finish_report() {
    port::finish();
    if crate::terminal::console::host_output() {
        hvc::finish();
    }
}

/// Writes whole lines without taking the port's lock, for a caller that asked
/// for it with [`hold`], and has the log keep them.
pub fn print_unlocked(args: fmt::Arguments<'_>) {
    let _ = Report::new().write_fmt(args);
}

/// Blocks until the console tty has input, then reads up to
/// `buffer.len()` bytes of it and returns how many.
pub fn read(buffer: &mut [u8]) -> usize {
    crate::terminal::console::read(buffer)
}

/// The serial port's interrupt: there is input, or room for output.
pub(crate) fn on_interrupt() {
    crate::irq::count::console();
    crate::terminal::console::receive();
    port::serve();
}
