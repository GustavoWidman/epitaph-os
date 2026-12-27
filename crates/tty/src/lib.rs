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
//! - A pseudo-terminal has a master where the UART would be: what it writes
//!   goes to [`Tty::receive`], as much as [`Tty::input_room`] says, what it
//!   reads comes from [`Tty::transmit`], and in packet mode it reads what
//!   [`Tty::take_packet_status`] says first.
//! - A serial line has a queue of its own, a [`line::Queue`], which takes all
//!   that [`Tty::transmit`] gives. The tty counts what is left there as its
//!   own output ([`Tty::set_unsent`]), and leaves orders for that queue:
//!   [`Tty::take_discard`], [`Tty::take_urgent`], and [`Tty::is_stopped`].
//! - `ioctl` copies structures in and out and calls the helpers below. Session
//!   ioctls stay in the kernel, which keeps the foreground process group here.

#![no_std]

extern crate alloc;

mod input;
pub mod line;
mod output;
mod record;
mod termios;

use core::time::Duration;

use abi::{
    ControlChar, ControlFlags, Errno, Flow, FlushQueue, InputFlags, LocalFlags, PacketStatus,
    Signal, Termios, Termios2, Winsize,
};

use crate::input::{Input, CAPACITY as INPUT_CAPACITY};
use crate::output::{drain, Output};
use crate::termios::{is_continuation, is_control, Modes};

pub use crate::output::LIMIT as OUTPUT_LIMIT;
pub use crate::record::Waiting;
pub use crate::termios::default_termios;

/// Bytes [`Tty::write`] queues for transmission at most. Echoes may exceed it.
pub const OUTPUT_CAPACITY: usize = 4096;
/// A serial line is ready for a writer once fewer bytes than this are left,
/// as on Linux. One woken for each byte sent would do little else.
pub const WAKE_BELOW: usize = 256;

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
    /// How long the line was that it erased from or printed again.
    pub edited: usize,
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

/// What the queue of a serial line is to do, beyond taking output.
#[derive(Debug, Default)]
struct Orders {
    /// Throw away the output it has.
    discard: bool,
    /// Send this before all others, even while the output is stopped.
    urgent: Option<u8>,
}

#[derive(Debug)]
pub struct Tty {
    /// What a hangup goes back to.
    initial: Termios,
    termios: Termios,
    /// What of it no program can change, by the bits that are set.
    locks: Termios,
    window: Winsize,
    foreground: Option<i32>,
    input: Input,
    output: Output,
    /// `c_ispeed` and `c_ospeed`.
    speeds: [u32; 2],
    /// `VSTOP` or `TCOOFF` holds the output back.
    stopped: bool,
    /// It was `TCOOFF`, which only `TCOON` takes back.
    stopped_by_call: bool,
    /// `TIOCPKT_*` bits a master in packet mode has not read.
    packet: u8,
    /// For the queue of a serial line, which other terminals do not have.
    line: Option<Orders>,
}

impl Default for Tty {
    fn default() -> Tty {
        Tty::new()
    }
}

impl Tty {
    /// A tty with the termios of a new Linux tty and a zero window size.
    pub fn new() -> Tty {
        Tty::with(default_termios())
    }

    /// The terminal on a serial line with a queue of its own.
    pub fn serial() -> Tty {
        Tty {
            line: Some(Orders::default()),
            ..Tty::new()
        }
    }

    /// The terminal side of a new pseudo-terminal, which has no line to
    /// hang up.
    pub fn pseudo() -> Tty {
        let mut termios = default_termios();
        termios.c_cflag &= !ControlFlags::HUPCL.0;
        Tty::with(termios)
    }

    fn with(termios: Termios) -> Tty {
        Tty {
            initial: termios,
            termios,
            locks: termios::NO_LOCKS,
            window: Winsize {
                ws_row: 0,
                ws_col: 0,
                ws_xpixel: 0,
                ws_ypixel: 0,
            },
            foreground: None,
            input: Input::new(true),
            output: Output::default(),
            speeds: termios::speeds(&termios, [0; 2]),
            stopped: false,
            stopped_by_call: false,
            packet: 0,
            line: None,
        }
    }

    /// What a hangup leaves: a new terminal of the same size and with the same
    /// settings locked. A serial line goes on to send what others wrote to it.
    pub fn hang_up(&mut self) {
        let mut new = Tty::with(self.initial);
        new.window = self.window;
        new.locks = self.locks;
        if self.line.is_some() {
            new.line = self.line.take();
            new.output = core::mem::take(&mut self.output);
        }
        *self = new;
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

        if t.iflag(InputFlags::IXON) {
            if t.is(ControlChar::VSTART, c) {
                self.start();
                return self.finish(received);
            }
            if t.is(ControlChar::VSTOP, c) {
                self.stop();
                return self.finish(received);
            }
            if t.iflag(InputFlags::IXANY) && !self.stopped_by_call {
                self.start();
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
                    self.flush_input();
                    self.flush_output();
                }
                if t.iflag(InputFlags::IXON) && !self.stopped_by_call {
                    self.start();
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
            Input::Canonical { .. } => self.receive_canonical(c, &mut received),
        }
        self.finish(received)
    }

    fn finish(&self, mut received: Received) -> Received {
        received.transmit = self.pending_output() > 0;
        received
    }

    /// Edits the current line with `c`, or releases it.
    fn receive_canonical(&mut self, c: u8, received: &mut Received) {
        let t = self.termios;
        let iexten = t.lflag(LocalFlags::IEXTEN);
        let echo = t.lflag(LocalFlags::ECHO);
        if t.is(ControlChar::VERASE, c) {
            received.edited = self.erase(Erase::Char);
        } else if t.is(ControlChar::VKILL, c) {
            received.edited = self.erase(Erase::Line);
        } else if iexten && t.is(ControlChar::VWERASE, c) {
            received.edited = self.erase(Erase::Word);
        } else if iexten && t.is(ControlChar::VLNEXT, c) {
            if let Input::Canonical { literal_next, .. } = &mut self.input {
                *literal_next = true;
            }
            if echo && t.lflag(LocalFlags::ECHOCTL) {
                self.output.put(&t, b'^');
                self.output.put(&t, 0x08);
            }
        } else if iexten && echo && t.is(ControlChar::VREPRINT, c) {
            received.edited = self.reprint(c);
        } else if c == b'\n' {
            if echo || t.lflag(LocalFlags::ECHONL) {
                self.output.put(&t, c);
            }
            received.wake_readers = self.release(Some(c));
        } else if t.is(ControlChar::VEOL, c) || (iexten && t.is(ControlChar::VEOL2, c)) {
            if echo {
                self.output.echo(&t, c);
            }
            received.wake_readers = self.release(Some(c));
        } else if t.is(ControlChar::VEOF, c) {
            received.wake_readers = self.release(None);
        } else {
            self.store(c);
        }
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
        lines.push(core::mem::take(editing));
        true
    }

    /// Erases from the end of the line and returns how long it was.
    fn erase(&mut self, kind: Erase) -> usize {
        let t = self.termios;
        let Input::Canonical {
            editing,
            start_column,
            ..
        } = &mut self.input
        else {
            return 0;
        };
        if editing.is_empty() {
            return 0;
        }
        let length = editing.len();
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
            return length;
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
        length
    }

    /// `VREPRINT`: echoes the character, a newline, and the line so far.
    /// Returns how long that is.
    fn reprint(&mut self, c: u8) -> usize {
        let t = self.termios;
        self.output.echo(&t, c);
        self.output.put(&t, b'\n');
        let Input::Canonical {
            editing,
            start_column,
            ..
        } = &mut self.input
        else {
            return 0;
        };
        *start_column = self.output.column;
        for &byte in editing.iter() {
            self.output.echo(&t, byte);
        }
        editing.len()
    }

    /// Reads into `buf`. Canonical mode returns at most one line.
    pub fn read(&mut self, buf: &mut [u8]) -> Read {
        if buf.is_empty() {
            return Read::Done(0);
        }
        let t = self.termios;
        match &mut self.input {
            Input::Canonical { lines, .. } => match lines.read(buf) {
                Some(n) => Read::Done(n),
                None => Read::Block { timeout: None },
            },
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
    /// [`Tty::writable`]. While the output is stopped only a serial line takes
    /// any.
    pub fn write(&mut self, bytes: &[u8]) -> usize {
        let mut written = 0;
        while let Some(&byte) = bytes.get(written) {
            let room = OUTPUT_CAPACITY.saturating_sub(self.output.unsent());
            if room == 0 || self.stopped && self.line.is_none() {
                break;
            }
            match self.output.put_plain(&bytes[written..], room) {
                0 => {
                    self.output.put(&self.termios, byte);
                    written += 1;
                }
                plain => written += plain,
            }
        }
        written
    }

    /// Queues `bytes` as [`Tty::write`] does, for a writer that waits for
    /// room: a serial line takes only the lines that it has room for. The
    /// kernel's messages go to the same port, and one that comes while the
    /// writer waits would be in the middle of a line that was cut. Only a line
    /// too long for a queue that is [`Tty::writable`] is.
    pub fn write_lines(&mut self, bytes: &[u8]) -> usize {
        let fits = self.whole_lines(bytes);
        self.write(&bytes[..fits])
    }

    /// How much of `bytes` [`Tty::write_lines`] takes at most.
    fn whole_lines(&self, bytes: &[u8]) -> usize {
        let mut room = OUTPUT_CAPACITY.saturating_sub(self.output.unsent());
        if self.line.is_none() || 2 * bytes.len() <= room {
            return bytes.len();
        }
        let most = bytes.len().min(OUTPUT_CAPACITY);
        let mut end = 0;
        for line in bytes[..most].split_inclusive(|&byte| byte == b'\n') {
            // A newline may take two.
            let size = line.len() + usize::from(line.ends_with(b"\n"));
            if size > room {
                let is_too_long = size > OUTPUT_CAPACITY - WAKE_BELOW;
                return match end == 0 && is_too_long {
                    true => bytes.len(),
                    false => end,
                };
            }
            room -= size;
            end += line.len();
        }
        end
    }

    /// Moves queued output into `buf` for the UART. Returns the byte count,
    /// which is 0 while the output is stopped.
    pub fn transmit(&mut self, buf: &mut [u8]) -> usize {
        match self.stopped {
            true => 0,
            false => self.output.transmit(buf),
        }
    }

    /// Bytes the UART would get now.
    pub fn pending_output(&self) -> usize {
        match self.stopped {
            true => 0,
            false => self.output.len(),
        }
    }

    /// Whether the output is stopped, which goes for what the line has too.
    pub fn is_stopped(&self) -> bool {
        self.stopped
    }

    /// Output that waits, here and on the line: `TIOCOUTQ`.
    pub fn unsent(&self) -> usize {
        self.output.unsent()
    }

    /// Says how much of the output the line's own queue has yet to send.
    pub fn set_unsent(&mut self, on_line: usize) {
        self.output.on_line = on_line;
    }

    /// Whether [`Tty::take_discard`] or [`Tty::take_urgent`] has anything.
    pub fn has_orders(&self) -> bool {
        self.line
            .as_ref()
            .is_some_and(|orders| orders.discard || orders.urgent.is_some())
    }

    /// Whether the line is to throw away the output it has, which comes
    /// before taking more.
    pub fn take_discard(&mut self) -> bool {
        self.line
            .as_mut()
            .is_some_and(|orders| core::mem::take(&mut orders.discard))
    }

    /// A character for the line to send before all others.
    pub fn take_urgent(&mut self) -> Option<u8> {
        self.line.as_mut()?.urgent.take()
    }

    /// How many more bytes [`Tty::receive`] takes before a reader must make
    /// room. A full line without its end takes the rest and loses it, so
    /// that the end can arrive.
    pub fn input_room(&self) -> usize {
        let room = INPUT_CAPACITY.saturating_sub(self.input.len() + 1);
        match &self.input {
            Input::Canonical { lines, .. } if lines.is_empty() => room.max(1),
            _ => room,
        }
    }

    fn stop(&mut self) {
        if !self.stopped {
            self.stopped = true;
            self.note(PacketStatus::TIOCPKT_STOP, PacketStatus::TIOCPKT_START);
        }
    }

    fn start(&mut self) {
        if self.stopped {
            self.stopped = false;
            self.note(PacketStatus::TIOCPKT_START, PacketStatus::TIOCPKT_STOP);
        }
    }

    /// `TCXONC`: stops or starts the output, or sends the character that
    /// asks the other side to stop or start sending.
    pub fn flow(&mut self, action: Flow) -> Result<(), Errno> {
        let send = |tty: &mut Tty, index: ControlChar| {
            let byte = tty.termios.cc(index);
            match (&mut tty.line, byte) {
                (_, None) => {}
                (Some(line), _) => line.urgent = byte,
                (None, Some(byte)) => tty.output.put(&tty.termios, byte),
            }
        };
        match action {
            Flow::TCOOFF => {
                self.stop();
                self.stopped_by_call = true;
            }
            Flow::TCOON if self.stopped_by_call => {
                self.stopped_by_call = false;
                self.start();
            }
            Flow::TCOON => {}
            Flow::TCIOFF => send(self, ControlChar::VSTOP),
            Flow::TCION => send(self, ControlChar::VSTART),
            _ => return Err(Errno::EINVAL),
        }
        Ok(())
    }

    /// The last program is about to close a serial line, which waits for its
    /// output, but not for what a call stopped: that is lost, as on Linux.
    pub fn closing(&mut self) {
        if self.stopped && self.stopped_by_call {
            self.flush_output();
        }
    }

    /// The last program closed the line. Whoever opens it next finds it
    /// sending.
    pub fn closed(&mut self) {
        self.stopped_by_call = false;
        self.start();
    }

    /// Notes for a master in packet mode that `event` happened, which makes
    /// `opposite` stale.
    fn note(&mut self, event: PacketStatus, opposite: PacketStatus) {
        self.packet = self.packet & !opposite.0 | event.0;
    }

    /// Whether [`Tty::take_packet_status`] has anything to say.
    pub fn has_packet_status(&self) -> bool {
        self.packet != 0
    }

    /// What happened since the last call, in `TIOCPKT_*` bits.
    pub fn take_packet_status(&mut self) -> u8 {
        core::mem::take(&mut self.packet)
    }

    fn flush_input(&mut self) {
        self.input.clear();
        self.packet |= PacketStatus::TIOCPKT_FLUSHREAD.0;
    }

    fn flush_output(&mut self) {
        self.output.clear();
        self.output.on_line = 0;
        if let Some(line) = &mut self.line {
            line.discard = true;
        }
        self.packet |= PacketStatus::TIOCPKT_FLUSHWRITE.0;
    }

    /// Throws away the output nobody has read, without a word about it: a
    /// master's `TCIFLUSH`.
    pub fn discard_output(&mut self) {
        self.output.clear();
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
        match self.line {
            Some(_) => self.output.unsent() < WAKE_BELOW,
            None => !self.stopped && self.output.len() < OUTPUT_CAPACITY,
        }
    }

    /// `TCGETS`.
    pub fn termios(&self) -> Termios {
        self.termios
    }

    /// `TCGETS2`.
    pub fn termios2(&self) -> Termios2 {
        let [c_ispeed, c_ospeed] = self.speeds;
        Termios2 {
            termios: self.termios,
            c_ispeed,
            c_ospeed,
        }
    }

    /// `TCSETS2`.
    pub fn set_termios2(&mut self, new: Termios2) {
        self.speeds = [new.c_ispeed, new.c_ospeed];
        self.set_termios(new.termios);
    }

    /// `TIOCGLCKTRMIOS`.
    pub fn locks(&self) -> Termios {
        self.locks
    }

    /// `TIOCSLCKTRMIOS`: keeps the settings that `locks` has set as they are.
    pub fn set_locks(&mut self, locks: Termios) {
        self.locks = locks;
    }

    /// The last program that had the terminal open closed it.
    pub fn unlock(&mut self) {
        self.locks = termios::NO_LOCKS;
    }

    /// `TCSETS`. For `TCSETSF` the kernel flushes input with [`Tty::flush`]
    /// first. `TOSTOP` is the kernel's to read from [`Tty::termios`].
    pub fn set_termios(&mut self, termios: Termios) {
        let termios = termios::locked(&self.locks, &self.termios, termios);
        // What a master that does the flow control itself goes by.
        let usual_flow = |t: &Termios| {
            t.iflag(InputFlags::IXON)
                && t.is(ControlChar::VSTOP, 0x13)
                && t.is(ControlChar::VSTART, 0x11)
        };
        let (dostop, nostop) = (PacketStatus::TIOCPKT_DOSTOP, PacketStatus::TIOCPKT_NOSTOP);
        match (usual_flow(&self.termios), usual_flow(&termios)) {
            (false, true) => self.note(dostop, nostop),
            (true, false) => self.note(nostop, dostop),
            _ => {}
        }
        if (self.termios.c_lflag | termios.c_lflag) & LocalFlags::EXTPROC.0 != 0 {
            self.packet |= PacketStatus::TIOCPKT_IOCTL.0;
        }
        if !termios.iflag(InputFlags::IXON)
            && self.termios.iflag(InputFlags::IXON)
            && !self.stopped_by_call
        {
            self.start();
        }
        self.speeds = termios::speeds(&termios, self.speeds);
        self.termios = termios;
        self.input
            .set_canonical(termios.lflag(LocalFlags::ICANON), self.output.column);
    }

    /// `TCFLSH`.
    pub fn flush(&mut self, queue: FlushQueue) -> Result<(), Errno> {
        match queue {
            FlushQueue::TCIFLUSH => self.flush_input(),
            FlushQueue::TCOFLUSH => self.flush_output(),
            FlushQueue::TCIOFLUSH => {
                self.flush_input();
                self.flush_output();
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
