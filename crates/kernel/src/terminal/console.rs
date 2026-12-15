//! The serial console as a terminal. `/dev/console` never becomes anyone's
//! controlling terminal by being opened, as on Linux: a session leader
//! takes it with `TIOCSCTTY`.

use alloc::sync::Arc;

use spin::Once;
use tty::Tty;
use vfs::Dev;

use super::{Line, Terminal, TerminalFile, INPUT};
use crate::{
    arch::{Arch, CurrentArch, Serial},
    console,
};

pub const DEV: Dev = Dev::new(5, 1);

static CONSOLE: Once<Arc<Terminal>> = Once::new();

/// Sets up the line discipline. Runs before the receive interrupt is on.
pub fn init() {
    CONSOLE.call_once(|| Arc::new(Terminal::new(DEV, Line::Serial, Tty::new())));
}

fn terminal() -> &'static Arc<Terminal> {
    CONSOLE.get().expect("console tty not initialized")
}

/// Opens `/dev/console`, which outlives every hangup.
pub fn open() -> TerminalFile {
    TerminalFile {
        terminal: terminal().clone(),
        hangups: None,
    }
}

/// The receive interrupt: feeds every waiting byte to the line discipline.
pub(crate) fn receive() {
    let serial = CurrentArch::serial();
    match CONSOLE.get() {
        Some(terminal) => terminal.receive(|_| serial.read_byte()),
        None => while serial.read_byte().is_some() {},
    }
}

/// Sends everything the line discipline queued to the UART, in order.
pub(super) fn transmit(tty: &mut Tty) {
    let mut chunk = [0u8; 64];
    loop {
        let count = tty.transmit(&mut chunk);
        if count == 0 {
            return;
        }
        console::write_raw(&chunk[..count]);
    }
}

/// Reads like `read(2)` on the console for a kernel thread: blocks for
/// input, honoring canonical mode, `VMIN` and `VTIME`.
pub fn read(buf: &mut [u8]) -> usize {
    let terminal = terminal();
    let side = &terminal.side;
    let wait = |seen, deadline| {
        let changed = || (side.changes() != seen).then_some(());
        Ok(side.head.wait_kernel(INPUT, deadline, changed).is_some())
    };
    terminal.read(buf, false, || false, wait).unwrap_or(0)
}
