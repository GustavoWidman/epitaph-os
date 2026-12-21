//! The serial console as a terminal, which has two names: that of the serial
//! port, and `/dev/console`, which never becomes anyone's controlling
//! terminal by being opened, as on Linux: a session leader takes it with
//! `TIOCSCTTY`.

use alloc::sync::Arc;

use abi::{Errno, OpenFlags};
use spin::Once;
use tty::Tty;
use vfs::Dev;

use super::{Line, Terminal, TerminalFile, INPUT, OUTPUT};
use crate::{
    arch::{Arch, CurrentArch, Input, Serial, SerialNames},
    sysrq,
};

/// `/dev/console`
pub const DEV: Dev = Dev::new(5, 1);
pub const NAMES: SerialNames = CurrentArch::SERIAL;
/// The serial port's terminal.
pub const SERIAL: Dev = Dev::new(NAMES.number.0, NAMES.number.1);

static CONSOLE: Once<Arc<Terminal>> = Once::new();

/// Sets up the line discipline. Runs before the receive interrupt is on.
pub fn init() {
    CONSOLE.call_once(|| Arc::new(Terminal::new(SERIAL, Line::Serial, Tty::serial())));
}

fn terminal() -> &'static Arc<Terminal> {
    CONSOLE.get().expect("console tty not initialized")
}

/// Opens `/dev/console`, which outlives every hangup.
pub fn open() -> TerminalFile {
    let terminal = if CHOICE.get().is_some_and(|choice| choice.foreground) {
        super::vt::open_console()
    } else {
        terminal().state.lock().ends.opened();
        terminal().clone()
    };
    TerminalFile {
        terminal,
        hangups: None,
    }
}

/// Opens the serial port's terminal, which a session leader gets as its own.
pub fn open_serial(flags: OpenFlags) -> Result<TerminalFile, Errno> {
    TerminalFile::open(terminal().clone(), flags, false)
}

/// The receive interrupt: feeds every waiting byte to the line discipline,
/// but for the commands to the kernel itself.
pub(crate) fn receive() {
    let serial = CurrentArch::serial();
    let mut command = None;
    let mut next = || loop {
        match serial.read()? {
            Input::Break => sysrq::on_break(),
            Input::Byte(byte) if sysrq::takes_next() => command = Some(byte),
            Input::Byte(byte) => return Some(byte),
        }
    };
    match CONSOLE.get() {
        Some(terminal) => terminal.receive(|_| next()),
        None => while next().is_some() {},
    }
    if let Some(key) = command {
        sysrq::run_typed(key);
    }
}

/// The port has sent what a writer waited for, or all there was.
pub(crate) fn sent() {
    if let Some(terminal) = CONSOLE.get() {
        terminal.side.announce(OUTPUT);
    }
}

/// Writes to the terminal of the serial port, as a program does that does
/// not wait. Returns how much was taken.
#[cfg(feature = "ktest")]
pub(crate) fn write(bytes: &[u8]) -> usize {
    terminal().change(|state, _| state.tty.write(bytes))
}

/// `TCXONC` on the terminal of the serial port.
#[cfg(feature = "ktest")]
pub(crate) fn flow(action: abi::Flow) {
    let _ = terminal().change(|state, _| state.tty.flow(action));
}

/// Reads like `read(2)` on the console for a kernel thread: blocks for
/// input, honoring canonical mode, `VMIN` and `VTIME`.
pub fn read(buf: &mut [u8]) -> usize {
    let terminal = selected();
    let side = &terminal.side;
    let wait = |seen, deadline| {
        let changed = || (side.changes() != seen).then_some(());
        Ok(side.head.wait_kernel(INPUT, deadline, changed).is_some())
    };
    terminal.read(buf, false, || false, wait).unwrap_or(0)
}

/// Kernel output can go to both devices. The last one is /dev/console.
#[derive(Default)]
struct Choice {
    serial: bool,
    screen: bool,
    foreground: bool,
}

static CHOICE: Once<Choice> = Once::new();

/// Called when the firmware display becomes usable, before its first message.
pub(crate) fn select() {
    CHOICE.call_once(|| {
        let mut choice = Choice::default();
        for option in crate::cmdline::options() {
            let Some(value) = option.strip_prefix("console=") else {
                continue;
            };
            let name = value.split(',').next().unwrap_or_default();
            if name == NAMES.terminal {
                choice.serial = true;
                choice.foreground = false;
            } else if name == "tty0" {
                choice.screen = true;
                choice.foreground = true;
            }
        }
        if !choice.serial {
            choice.screen = true;
            choice.foreground = true;
        }
        choice
    });
}

/// Before display discovery and on headless machines the UART is the console.
pub(crate) fn serial_output() -> bool {
    CHOICE.get().is_none_or(|choice| choice.serial)
}

/// Whether the display worker should read kernel messages.
pub(crate) fn screen_output() -> bool {
    CHOICE.get().is_some_and(|choice| choice.screen)
}

fn selected() -> Arc<Terminal> {
    if CHOICE.get().is_some_and(|choice| choice.foreground) {
        if let Ok(front) = super::vt::get(0) {
            return front;
        }
    }
    terminal().clone()
}

/// Enabled consoles in command line order, preferred console last.
pub(crate) fn active() -> alloc::string::String {
    let port = NAMES.terminal;
    match CHOICE.get() {
        Some(c) if !c.serial => "tty0\n".into(),
        Some(c) if c.screen && c.foreground => alloc::format!("{port} tty0\n"),
        Some(c) if c.screen => alloc::format!("tty0 {port}\n"),
        _ => alloc::format!("{port}\n"),
    }
}

/// /proc/consoles lists the preferred console first.
pub(crate) fn consoles() -> alloc::string::String {
    use core::fmt::Write;
    let mut out = alloc::string::String::new();
    for (index, name) in active().split_whitespace().rev().enumerate() {
        let (ops, dev) = if name == "tty0" {
            ("-WU", Dev::new(4, super::vt::active()))
        } else {
            ("-W-", SERIAL)
        };
        let preferred = if index == 0 { 'C' } else { ' ' };
        let _ = writeln!(
            out,
            "{name:<21}{ops} (E{preferred} p  ) {:4}:{}",
            dev.major, dev.minor
        );
    }
    out
}
