//! The kernel console on the boot serial port: formatted output from any
//! context, and input that the receive interrupt buffers for readers.

use core::fmt::{self, Write};

use crate::{
    arch::{Arch, CurrentArch, Serial},
    sched::WaitQueue,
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

const INPUT_CAPACITY: usize = 4096;

/// Received bytes not yet read. Bytes that arrive while it is full are
/// dropped.
struct InputBuffer {
    bytes: [u8; INPUT_CAPACITY],
    start: usize,
    len: usize,
}

impl InputBuffer {
    fn push(&mut self, byte: u8) {
        if self.len < INPUT_CAPACITY {
            self.bytes[(self.start + self.len) % INPUT_CAPACITY] = byte;
            self.len += 1;
        }
    }

    fn pop_into(&mut self, buffer: &mut [u8]) -> usize {
        let count = self.len.min(buffer.len());
        for slot in &mut buffer[..count] {
            *slot = self.bytes[self.start];
            self.start = (self.start + 1) % INPUT_CAPACITY;
        }
        self.len -= count;
        count
    }
}

static INPUT: IrqSpinLock<InputBuffer> = IrqSpinLock::new(InputBuffer {
    bytes: [0; INPUT_CAPACITY],
    start: 0,
    len: 0,
});
static READERS: WaitQueue = WaitQueue::new();

/// Blocks until input is available, then moves up to `buffer.len()` bytes
/// into `buffer` and returns how many.
pub fn read(buffer: &mut [u8]) -> usize {
    if buffer.is_empty() {
        return 0;
    }
    READERS.wait_until(|| match INPUT.lock().pop_into(buffer) {
        0 => None,
        count => Some(count),
    })
}

/// The receive interrupt: drains the device into the buffer.
pub(crate) fn on_input_interrupt() {
    let serial = CurrentArch::serial();
    let mut received = false;
    {
        let mut input = INPUT.lock();
        while let Some(byte) = serial.read_byte() {
            input.push(byte);
            received = true;
        }
    }
    if received {
        READERS.wake_all();
    }
}
