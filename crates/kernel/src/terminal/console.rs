//! The serial console as a terminal, which has two names: that of the serial
//! port, and `/dev/console`, which never becomes anyone's controlling
//! terminal by being opened, as on Linux: a session leader takes it with
//! `TIOCSCTTY`.

use alloc::{string::String, sync::Arc, vec::Vec};

use abi::{Errno, OpenFlags};
use spin::Once;
use tty::Tty;
use vfs::Dev;

use super::{hvc, Line, Terminal, TerminalFile, INPUT, OUTPUT};
use crate::{
    arch::{Arch, CurrentArch, Input, Serial, SerialNames},
    sysrq,
};

/// `/dev/console`
pub const DEV: Dev = Dev::new(5, 1);

/// What the serial port is called, unless the machine has none.
pub fn names() -> Option<&'static SerialNames> {
    CurrentArch::serial().names()
}

/// The serial port's terminal.
pub fn serial() -> Option<Dev> {
    names().map(|names| Dev::new(names.number.0, names.number.1))
}

static CONSOLE: Once<Arc<Terminal>> = Once::new();

/// Sets up the line discipline. Runs before the receive interrupt is on.
pub fn init() {
    // Without a port, the terminal takes all output and has no input.
    let dev = serial().unwrap_or(DEV);
    CONSOLE.call_once(|| Arc::new(Terminal::new(dev, Line::Serial, Tty::serial())));
}

fn terminal() -> &'static Arc<Terminal> {
    CONSOLE.get().expect("console tty not initialized")
}

/// The line out of the machine whose device number is `dev`.
pub fn line(dev: Dev) -> Option<Arc<Terminal>> {
    let mut lines = [CONSOLE.get(), hvc::get()].into_iter().flatten();
    lines.find(|terminal| terminal.dev == dev).cloned()
}

/// Opens `/dev/console`, which outlives every hangup.
pub fn open() -> TerminalFile {
    let terminal = match preferred() {
        Device::Screen => super::vt::open_console(),
        _ => {
            let terminal = selected();
            terminal.state.lock().ends.opened();
            terminal
        }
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

/// What a `console=` can name.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Device {
    Serial,
    Screen,
    /// The virtio console, whose place the serial port takes until there is
    /// one.
    Host,
}

impl Device {
    fn named(name: &str) -> Option<Device> {
        match name {
            "tty0" => Some(Device::Screen),
            hvc::NAME => Some(Device::Host),
            _ => (names()?.terminal == name).then_some(Device::Serial),
        }
    }

    /// None for the serial port of a machine without one.
    fn name(self) -> Option<&'static str> {
        match self {
            Device::Serial => names().map(|names| names.terminal),
            Device::Screen => Some("tty0"),
            Device::Host => Some(hvc::NAME),
        }
    }
}

/// The devices that kernel output goes to, in the order of the command line.
/// The last one is /dev/console.
static CHOICE: Once<Vec<Device>> = Once::new();

fn named() -> impl Iterator<Item = Device> {
    crate::cmdline::options().filter_map(|option| {
        let name = option.strip_prefix("console=")?.split(',').next()?;
        Device::named(name)
    })
}

/// Called when the firmware display becomes usable, before its first message.
pub(crate) fn select() {
    CHOICE.call_once(|| {
        let mut devices = Vec::new();
        for device in named() {
            if device == Device::Screen && crate::display::get().is_none() {
                continue;
            }
            devices.retain(|&other| other != device);
            devices.push(device);
        }
        if devices.is_empty() {
            devices.push(Device::Screen);
            if CurrentArch::serial().is_console() {
                devices.push(Device::Serial);
            }
        }
        devices
    });
}

/// Called once there is a virtio console. Returns whether it gets the
/// kernel's messages.
pub(super) fn select_host() -> bool {
    let is_named = named().any(|device| device == Device::Host);
    if is_named {
        select();
    }
    is_named
}

/// The devices in use. Before display discovery and on headless machines the
/// UART is the console, unless the command line names a virtio console.
fn devices() -> impl DoubleEndedIterator<Item = Device> + Clone {
    let chosen = CHOICE.get().map_or(&[Device::Serial][..], Vec::as_slice);
    chosen.iter().filter_map(|&device| match device {
        Device::Host if hvc::get().is_none() => {
            (!chosen.contains(&Device::Serial)).then_some(Device::Serial)
        }
        device => Some(device),
    })
}

pub(crate) fn serial_output() -> bool {
    devices().any(|device| device == Device::Serial)
}

/// Whether the virtio console shows the kernel's messages.
pub(crate) fn host_output() -> bool {
    devices().any(|device| device == Device::Host)
}

/// Whether the display worker should read kernel messages.
pub(crate) fn screen_output() -> bool {
    devices().any(|device| device == Device::Screen)
}

/// Which device is `/dev/console`.
fn preferred() -> Device {
    devices().next_back().unwrap_or(Device::Serial)
}

fn selected() -> Arc<Terminal> {
    let other = match preferred() {
        Device::Serial => None,
        Device::Screen => super::vt::get(0).ok(),
        Device::Host => hvc::get().cloned(),
    };
    other.unwrap_or_else(|| terminal().clone())
}

/// Enabled consoles in command line order, preferred console last.
pub(crate) fn active() -> String {
    let names: Vec<&str> = devices().filter_map(Device::name).collect();
    if names.is_empty() {
        return String::new();
    }
    names.join(" ") + "\n"
}

/// /proc/consoles lists the preferred console first.
pub(crate) fn consoles() -> String {
    use core::fmt::Write;
    let mut out = String::new();
    let named = devices().filter_map(|device| Some((device, device.name()?)));
    for (index, (device, name)) in named.rev().enumerate() {
        let (ops, dev) = match device {
            Device::Serial => ("-W-", terminal().dev),
            Device::Screen => ("-WU", Dev::new(4, super::vt::active())),
            Device::Host => ("-W-", hvc::DEV),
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
