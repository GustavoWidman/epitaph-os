//! The tty line discipline: Linux `N_TTY` semantics as a pure state machine.
//!
//! A [`Tty`] holds the termios, the window size, the foreground process group,
//! the input queue, and the transmit queue. The kernel wraps it with a UART
//! driver, wait queues, and signal delivery:
//!
//! - The receive interrupt passes each byte to [`Tty::receive`], which returns
//!   [`Received`]: a signal for the foreground process group, whether blocked
//!   readers can wake, and whether there is output to transmit.
//! - The transmit path drains [`Tty::transmit`]. Echoes and [`Tty::write`]
//!   output share that queue, in order.
//! - `read` calls [`Tty::read`], which never blocks: it returns [`Read::Block`]
//!   with the timeout the kernel applies from `VTIME`, after which the kernel
//!   calls [`Tty::read_timed_out`].
//! - `poll` asks [`Tty::readable`] and [`Tty::writable`].
//! - `ioctl` copies structures in and out and calls the helpers below. Session
//!   ioctls stay in the kernel, which keeps the foreground process group here.

#![no_std]

extern crate alloc;

mod input;
mod output;
mod termios;

use core::time::Duration;

use abi::{ControlChar, Errno, FlushQueue, InputFlags, LocalFlags, Signal, Termios, Winsize};

use crate::input::{Input, CAPACITY as INPUT_CAPACITY};
use crate::output::{drain, Output};
use crate::termios::{is_continuation, is_control, Modes};

pub use crate::termios::default_termios;

/// Bytes [`Tty::write`] queues for transmission at most. Echoes may exceed it.
pub const OUTPUT_CAPACITY: usize = 4096;

/// What one received byte did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[must_use]
pub struct Received {
    /// A signal for the foreground process group.
    pub signal: Option<Signal>,
    /// Input became available, or a timed read must restart its `VTIME` timer.
    pub wake_readers: bool,
    /// The transmit queue holds bytes, such as the echo of this one.
    pub transmit: bool,
}

/// The outcome of [`Tty::read`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Read {
    /// This many bytes were read. Zero is an end of file in canonical mode.
    Done(usize),
    /// Nothing to return yet. The kernel waits for [`Received::wake_readers`]
    /// and reads again, or returns `EAGAIN` for a non-blocking descriptor.
    /// With a timeout, it calls [`Tty::read_timed_out`] once the time passes
    /// without a wake.
    Block { timeout: Option<Duration> },
}

/// The kinds of canonical erase.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Erase {
    Char,
    Word,
    Line,
}

#[derive(Debug)]
pub struct Tty {
    termios: Termios,
    window: Winsize,
    foreground: Option<i32>,
    input: Input,
    output: Output,
}

impl Default for Tty {
    fn default() -> Tty {
        Tty::new()
    }
}

impl Tty {
    /// A tty with the termios of a new Linux tty and a zero window size.
    pub fn new() -> Tty {
        Tty {
            termios: default_termios(),
            window: Winsize {
                ws_row: 0,
                ws_col: 0,
                ws_xpixel: 0,
                ws_ypixel: 0,
            },
            foreground: None,
            input: Input::new(true),
            output: Output::default(),
        }
    }

    /// Processes one byte from the UART.
    pub fn receive(&mut self, byte: u8) -> Received {
        let t = self.termios;
        let mut c = byte;
        if t.iflag(InputFlags::ISTRIP) {
            c &= 0x7f;
        }
        let mut received = Received::default();

        if let Input::Canonical { literal_next, .. } = &mut self.input {
            if *literal_next {
                *literal_next = false;
                self.store(c);
                return self.finish(received);
            }
        }

        if t.lflag(LocalFlags::ISIG) {
            let signal = if t.is(ControlChar::VINTR, c) {
                Some(Signal::SIGINT)
            } else if t.is(ControlChar::VQUIT, c) {
                Some(Signal::SIGQUIT)
            } else if t.is(ControlChar::VSUSP, c) {
                Some(Signal::SIGTSTP)
            } else {
                None
            };
            if let Some(signal) = signal {
                if !t.lflag(LocalFlags::NOFLSH) {
                    self.input.clear();
                    self.output.clear();
                }
                if t.lflag(LocalFlags::ECHO) {
                    self.output.echo(&t, c);
                }
                received.signal = Some(signal);
                return self.finish(received);
            }
        }

        if c == b'\r' {
            if t.iflag(InputFlags::IGNCR) {
                return self.finish(received);
            }
            if t.iflag(InputFlags::ICRNL) {
                c = b'\n';
            }
        } else if c == b'\n' && t.iflag(InputFlags::INLCR) {
            c = b'\r';
        }

        match &mut self.input {
            Input::Raw(bytes) => {
                if t.lflag(LocalFlags::ECHO) {
                    if c == b'\n' {
                        self.output.put(&t, c);
                    } else {
                        self.output.echo(&t, c);
                    }
                }
                if bytes.len() < INPUT_CAPACITY {
                    bytes.push_back(c);
                }
                received.wake_readers = true;
            }
            Input::Canonical { .. } => received.wake_readers = self.receive_canonical(c),
        }
        self.finish(received)
    }

    fn finish(&self, mut received: Received) -> Received {
        received.transmit = self.output.len() > 0;
        received
    }

    /// Edits the current line with `c`. Returns whether a line was released.
    fn receive_canonical(&mut self, c: u8) -> bool {
        let t = self.termios;
        let iexten = t.lflag(LocalFlags::IEXTEN);
        let echo = t.lflag(LocalFlags::ECHO);
        if t.is(ControlChar::VERASE, c) {
            self.erase(Erase::Char);
        } else if t.is(ControlChar::VKILL, c) {
            self.erase(Erase::Line);
        } else if iexten && t.is(ControlChar::VWERASE, c) {
            self.erase(Erase::Word);
        } else if iexten && t.is(ControlChar::VLNEXT, c) {
            if let Input::Canonical { literal_next, .. } = &mut self.input {
                *literal_next = true;
            }
            if echo && t.lflag(LocalFlags::ECHOCTL) {
                self.output.put(&t, b'^');
                self.output.put(&t, 0x08);
            }
        } else if iexten && echo && t.is(ControlChar::VREPRINT, c) {
            self.reprint(c);
        } else if c == b'\n' {
            if echo || t.lflag(LocalFlags::ECHONL) {
                self.output.put(&t, c);
            }
            return self.release(Some(c));
        } else if t.is(ControlChar::VEOL, c) || (iexten && t.is(ControlChar::VEOL2, c)) {
            if echo {
                self.output.echo(&t, c);
            }
            return self.release(Some(c));
        } else if t.is(ControlChar::VEOF, c) {
            return self.release(None);
        } else {
            self.store(c);
        }
        false
    }

    /// Appends `c` to the line being edited, with its echo.
    fn store(&mut self, c: u8) {
        let full = self.input.len() >= INPUT_CAPACITY - 1;
        let Input::Canonical {
            editing,
            start_column,
            ..
        } = &mut self.input
        else {
            return;
        };
        if full {
            return;
        }
        if editing.is_empty() {
            *start_column = self.output.column;
        }
        editing.push(c);
        if self.termios.lflag(LocalFlags::ECHO) {
            self.output.echo(&self.termios, c);
        }
    }

    /// Ends the line being edited, with `terminator` unless it is an end of file.
    fn release(&mut self, terminator: Option<u8>) -> bool {
        let full = self.input.len() >= INPUT_CAPACITY;
        let Input::Canonical { lines, editing, .. } = &mut self.input else {
            return false;
        };
        if full {
            return false;
        }
        editing.extend(terminator);
        lines.push_back(core::mem::take(editing));
        true
    }

    fn erase(&mut self, kind: Erase) {
        let t = self.termios;
        let Input::Canonical {
            editing,
            start_column,
            ..
        } = &mut self.input
        else {
            return;
        };
        if editing.is_empty() {
            return;
        }
        let echo = t.lflag(LocalFlags::ECHO);
        let visual_kill =
            t.lflag(LocalFlags::ECHOK) && t.lflag(LocalFlags::ECHOKE) && t.lflag(LocalFlags::ECHOE);
        if kind == Erase::Line && !(echo && visual_kill) {
            editing.clear();
            if echo {
                if let Some(kill) = t.cc(ControlChar::VKILL) {
                    self.output.echo(&t, kill);
                }
                if t.lflag(LocalFlags::ECHOK) {
                    self.output.put(&t, b'\n');
                }
            }
            return;
        }

        let utf8 = t.iflag(InputFlags::IUTF8);
        let mut seen_word = false;
        while !editing.is_empty() {
            let mut start = editing.len() - 1;
            while utf8 && start > 0 && editing[start] & 0xc0 == 0x80 {
                start -= 1;
            }
            let lead = editing[start];
            if kind == Erase::Word {
                // Multi-byte characters count as word characters, so `^W`
                // erases a UTF-8 word as a whole.
                let word = lead.is_ascii_alphanumeric() || lead == b'_' || lead >= 0x80;
                if word {
                    seen_word = true;
                } else if seen_word {
                    break;
                }
            }
            if echo {
                if kind == Erase::Char && !t.lflag(LocalFlags::ECHOE) {
                    if let Some(erase) = t.cc(ControlChar::VERASE) {
                        self.output.echo(&t, erase);
                    }
                } else if lead == b'\t' {
                    let before = echo_width(&t, *start_column, &editing[..start]);
                    for _ in before..((before | 7) + 1) {
                        self.output.put(&t, 0x08);
                    }
                } else {
                    let columns = match is_control(lead) {
                        true if t.lflag(LocalFlags::ECHOCTL) => 2,
                        true => 0,
                        false => 1,
                    };
                    for _ in 0..columns {
                        for byte in *b"\x08 \x08" {
                            self.output.put(&t, byte);
                        }
                    }
                }
            }
            editing.truncate(start);
            if kind == Erase::Char {
                break;
            }
        }
    }

    /// `VREPRINT`: echoes the character, a newline, and the line so far.
    fn reprint(&mut self, c: u8) {
        let t = self.termios;
        self.output.echo(&t, c);
        self.output.put(&t, b'\n');
        if let Input::Canonical {
            editing,
            start_column,
            ..
        } = &mut self.input
        {
            *start_column = self.output.column;
            for &byte in editing.iter() {
                self.output.echo(&t, byte);
            }
        }
    }

    /// Reads into `buf`. Canonical mode returns at most one line.
    pub fn read(&mut self, buf: &mut [u8]) -> Read {
        if buf.is_empty() {
            return Read::Done(0);
        }
        let t = self.termios;
        match &mut self.input {
            Input::Canonical { lines, .. } => {
                let Some(line) = lines.front_mut() else {
                    return Read::Block { timeout: None };
                };
                let n = buf.len().min(line.len());
                buf[..n].copy_from_slice(&line[..n]);
                line.drain(..n);
                if line.is_empty() {
                    lines.pop_front();
                }
                Read::Done(n)
            }
            Input::Raw(bytes) => {
                let min = usize::from(t.c_cc[ControlChar::VMIN.0]);
                let time = t.c_cc[ControlChar::VTIME.0];
                let wanted = min.min(buf.len()).max(1);
                if bytes.len() >= wanted || (min == 0 && time == 0) {
                    return Read::Done(drain(bytes, buf));
                }
                // With VMIN > 0, VTIME times the gap after a byte, so it only
                // runs once a byte has arrived.
                let timeout = (time > 0 && (min == 0 || !bytes.is_empty()))
                    .then(|| Duration::from_millis(100 * u64::from(time)));
                Read::Block { timeout }
            }
        }
    }

    /// Reads what is available after a [`Read::Block`] timeout passed.
    pub fn read_timed_out(&mut self, buf: &mut [u8]) -> usize {
        match &mut self.input {
            Input::Raw(bytes) => drain(bytes, buf),
            Input::Canonical { .. } => match self.read(buf) {
                Read::Done(n) => n,
                Read::Block { .. } => 0,
            },
        }
    }

    /// Queues `bytes` for transmission with output processing. Returns how many
    /// were taken, which is fewer when the queue fills: the writer waits for
    /// [`Tty::writable`].
    pub fn write(&mut self, bytes: &[u8]) -> usize {
        let mut written = 0;
        for &byte in bytes {
            if self.output.len() >= OUTPUT_CAPACITY {
                break;
            }
            self.output.put(&self.termios, byte);
            written += 1;
        }
        written
    }

    /// Moves queued output into `buf` for the UART. Returns the byte count.
    pub fn transmit(&mut self, buf: &mut [u8]) -> usize {
        self.output.transmit(buf)
    }

    /// Bytes waiting for the UART. `TCSETSW` and `TCSETSF` wait for zero.
    pub fn pending_output(&self) -> usize {
        self.output.len()
    }

    /// Whether a read would return now, for `poll`.
    pub fn readable(&self) -> bool {
        match &self.input {
            Input::Canonical { lines, .. } => !lines.is_empty(),
            Input::Raw(bytes) => {
                let min = self.termios.c_cc[ControlChar::VMIN.0];
                let time = self.termios.c_cc[ControlChar::VTIME.0];
                let wanted = if time == 0 { min.max(1) } else { 1 };
                bytes.len() >= usize::from(wanted)
            }
        }
    }

    /// Whether a write would take bytes, for `poll`.
    pub fn writable(&self) -> bool {
        self.output.len() < OUTPUT_CAPACITY
    }

    /// `TCGETS`.
    pub fn termios(&self) -> Termios {
        self.termios
    }

    /// `TCSETS`. For `TCSETSW` the kernel first waits for
    /// [`Tty::pending_output`] to drain; for `TCSETSF` it also flushes input
    /// with [`Tty::flush`]. `TOSTOP` is the kernel's to read from
    /// [`Tty::termios`].
    pub fn set_termios(&mut self, termios: Termios) {
        self.termios = termios;
        self.input
            .set_canonical(termios.lflag(LocalFlags::ICANON), self.output.column);
    }

    /// `TCFLSH`.
    pub fn flush(&mut self, queue: FlushQueue) -> Result<(), Errno> {
        match queue {
            FlushQueue::TCIFLUSH => self.input.clear(),
            FlushQueue::TCOFLUSH => self.output.clear(),
            FlushQueue::TCIOFLUSH => {
                self.input.clear();
                self.output.clear();
            }
            _ => return Err(Errno::EINVAL),
        }
        Ok(())
    }

    /// `TIOCGWINSZ`.
    pub fn window_size(&self) -> Winsize {
        self.window
    }

    /// `TIOCSWINSZ`. A change of size returns `SIGWINCH` for the foreground
    /// process group.
    pub fn set_window_size(&mut self, window: Winsize) -> Option<Signal> {
        let changed = window != self.window;
        self.window = window;
        changed.then_some(Signal::SIGWINCH)
    }

    /// `FIONREAD`: bytes a reader can take now.
    pub fn bytes_available(&self) -> usize {
        self.input.available()
    }

    /// The foreground process group, which the kernel's `TIOCGPGRP` reads.
    pub fn foreground_group(&self) -> Option<i32> {
        self.foreground
    }

    /// Sets the foreground process group for `TIOCSPGRP` and `TIOCSCTTY`.
    pub fn set_foreground_group(&mut self, group: Option<i32>) {
        self.foreground = group;
    }
}

/// The column the echo of `line` ends at when it starts at `start`.
fn echo_width(termios: &Termios, start: usize, line: &[u8]) -> usize {
    line.iter().fold(start, |column, &byte| match byte {
        b'\t' => (column | 7) + 1,
        _ if is_control(byte) && termios.lflag(LocalFlags::ECHOCTL) => column + 2,
        _ if is_control(byte) || is_continuation(termios, byte) => column,
        _ => column + 1,
    })
}
