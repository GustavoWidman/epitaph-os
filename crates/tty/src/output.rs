use alloc::collections::VecDeque;

use abi::{LocalFlags, OutputFlags, Termios};

use crate::termios::{is_continuation, is_control, Modes};

/// What waits at most, here and on the line, so that a terminal nobody reads
/// from cannot take all memory with echoes. Those past it are lost, as on
/// Linux.
pub const LIMIT: usize = 4 * crate::OUTPUT_CAPACITY;

/// The transmit stream: written bytes and echoes, after output processing,
/// waiting for the UART.
#[derive(Debug, Default)]
pub(crate) struct Output {
    pub(crate) queue: VecDeque<u8>,
    /// What a line with a queue of its own took and has yet to send.
    pub(crate) on_line: usize,
    /// The terminal cursor column the queued bytes leave behind, for erasing tabs.
    pub(crate) column: usize,
}

impl Output {
    pub(crate) fn len(&self) -> usize {
        self.queue.len()
    }

    /// How much waits, here and on the line.
    pub(crate) fn unsent(&self) -> usize {
        self.queue.len() + self.on_line
    }

    pub(crate) fn clear(&mut self) {
        self.queue.clear();
    }

    pub(crate) fn transmit(&mut self, buf: &mut [u8]) -> usize {
        drain(&mut self.queue, buf)
    }

    /// Queues `byte` with `OPOST` processing.
    pub(crate) fn put(&mut self, termios: &Termios, byte: u8) {
        // A newline may take two.
        if self.unsent() + 2 > LIMIT {
            return;
        }
        if termios.oflag(OutputFlags::OPOST) {
            if byte == b'\n' && termios.oflag(OutputFlags::ONLCR) {
                self.queue.extend(*b"\r\n");
                self.column = 0;
                return;
            }
            if byte == b'\r' && termios.oflag(OutputFlags::OCRNL) {
                self.queue.push_back(b'\n');
                return;
            }
        }
        self.queue.push_back(byte);
        self.column = match byte {
            b'\r' => 0,
            b'\t' => (self.column | 7) + 1,
            0x08 => self.column.saturating_sub(1),
            _ if is_control(byte) || is_continuation(termios, byte) => self.column,
            _ => self.column + 1,
        };
    }

    /// Queues the printable ASCII characters `bytes` starts with, which no
    /// mode changes, at most `room` of them. Returns how many.
    pub(crate) fn put_plain(&mut self, bytes: &[u8], room: usize) -> usize {
        let plain = bytes
            .iter()
            .take(room)
            .take_while(|byte| matches!(byte, 0x20..=0x7e))
            .count();
        self.queue.extend(&bytes[..plain]);
        self.column += plain;
        plain
    }

    /// Echoes `byte`, as `^X` when `ECHOCTL` asks for visible control characters.
    pub(crate) fn echo(&mut self, termios: &Termios, byte: u8) {
        if termios.lflag(LocalFlags::ECHOCTL) && is_control(byte) && byte != b'\t' {
            self.put(termios, b'^');
            self.put(termios, byte ^ 0x40);
        } else {
            self.put(termios, byte);
        }
    }
}

/// Moves bytes from the front of `queue` into `buf`. Returns the byte count.
pub(crate) fn drain(queue: &mut VecDeque<u8>, buf: &mut [u8]) -> usize {
    let n = buf.len().min(queue.len());
    let (front, back) = queue.as_slices();
    let split = n.min(front.len());
    buf[..split].copy_from_slice(&front[..split]);
    buf[split..n].copy_from_slice(&back[..n - split]);
    queue.drain(..n);
    n
}
