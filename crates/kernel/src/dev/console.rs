//! The serial console as a terminal: the N_TTY line discipline between the
//! UART and whoever reads and writes `/dev/console` or `/dev/tty`.

use core::sync::atomic::{AtomicU64, Ordering};

use abi::{Errno, FlushQueue, Ioctl, Termios, Winsize};
use spin::Once;
use tty::{Read, Tty};
use vfs::{FileOps, OpenFile, PollEvents};

use crate::{
    arch::{Arch, CurrentArch, Serial},
    console, poll,
    process::{self, Group, Pid},
    sched::WaitQueue,
    sync::IrqSpinLock,
    time, uaccess,
};

struct Console {
    tty: Tty,
    /// The session whose controlling terminal the console is.
    session: Option<Pid>,
}

static CONSOLE: Once<IrqSpinLock<Console>> = Once::new();
/// Moves whenever readers may find new input, or must restart a `VTIME`
/// timer.
static INPUT: AtomicU64 = AtomicU64::new(0);
static READERS: WaitQueue = WaitQueue::new();

/// Sets up the line discipline. Runs before the receive interrupt is on.
pub fn init() {
    CONSOLE.call_once(|| {
        IrqSpinLock::new(Console {
            tty: Tty::new(),
            session: None,
        })
    });
}

fn console() -> &'static IrqSpinLock<Console> {
    CONSOLE.get().expect("console tty not initialized")
}

/// Makes the console the controlling terminal of `group`'s session, with
/// `group` in the foreground.
pub fn set_session(group: Group) {
    let mut console = console().lock();
    console.session = Some(group.sid);
    console.tty.set_foreground_group(Some(group.pgid));
}

/// The receive interrupt: feeds every waiting byte to the line discipline.
pub(crate) fn receive() {
    let serial = CurrentArch::serial();
    let Some(console) = CONSOLE.get() else {
        while serial.read_byte().is_some() {}
        return;
    };
    let mut wake = false;
    {
        let mut console = console.lock();
        while let Some(byte) = serial.read_byte() {
            // `received.signal` goes to the foreground process group once
            // the kernel delivers signals.
            let received = console.tty.receive(byte);
            wake |= received.wake_readers;
            if received.transmit {
                transmit(&mut console.tty);
            }
        }
    }
    if wake {
        INPUT.fetch_add(1, Ordering::AcqRel);
        READERS.wake_all();
        poll::notify();
    }
}

/// Sends everything the line discipline queued to the UART, in order.
fn transmit(tty: &mut Tty) {
    let mut chunk = [0u8; 64];
    loop {
        let count = tty.transmit(&mut chunk);
        if count == 0 {
            return;
        }
        console::write_raw(&chunk[..count]);
    }
}

/// Reads like `read(2)` on the console: blocks for input unless
/// `nonblocking`, honoring canonical mode, `VMIN` and `VTIME`.
pub fn read(buf: &mut [u8], nonblocking: bool) -> Result<usize, Errno> {
    loop {
        let seen = INPUT.load(Ordering::Acquire);
        let outcome = console().lock().tty.read(buf);
        let timeout = match outcome {
            Read::Done(count) => return Ok(count),
            Read::Block { .. } if nonblocking => return Err(Errno::EAGAIN),
            Read::Block { timeout } => timeout,
        };
        let deadline = timeout.map(|timeout| time::now() + timeout);
        let woke = READERS.wait_until_deadline(deadline, || {
            (INPUT.load(Ordering::Acquire) != seen).then_some(())
        });
        if woke.is_none() {
            return Ok(console().lock().tty.read_timed_out(buf));
        }
    }
}

fn write(buf: &[u8]) -> usize {
    let mut console = console().lock();
    let mut written = 0;
    while written < buf.len() {
        written += console.tty.write(&buf[written..]);
        transmit(&mut console.tty);
    }
    written
}

/// Input became readable without a new byte, as after a mode change.
fn input_changed() {
    INPUT.fetch_add(1, Ordering::AcqRel);
    READERS.wake_all();
    poll::notify();
}

fn ioctl(cmd: u32, arg: u64) -> Result<u64, Errno> {
    match Ioctl(cmd) {
        Ioctl::TCGETS => {
            let termios = console().lock().tty.termios();
            uaccess::write(arg, &termios)?;
        }
        Ioctl::TCSETS | Ioctl::TCSETSW | Ioctl::TCSETSF => {
            let termios: Termios = uaccess::read(arg)?;
            let mut console = console().lock();
            // Output reaches the UART as it is written, so there is never
            // any left to drain for TCSETSW.
            if Ioctl(cmd) == Ioctl::TCSETSF {
                console.tty.flush(FlushQueue::TCIFLUSH)?;
            }
            console.tty.set_termios(termios);
            drop(console);
            input_changed();
        }
        Ioctl::TIOCGWINSZ => {
            let window = console().lock().tty.window_size();
            uaccess::write(arg, &window)?;
        }
        Ioctl::TIOCSWINSZ => {
            let window: Winsize = uaccess::read(arg)?;
            // The SIGWINCH it returns goes to the foreground group once
            // signals exist.
            let _ = console().lock().tty.set_window_size(window);
        }
        Ioctl::FIONREAD => {
            let available = console().lock().tty.bytes_available();
            uaccess::write(arg, &(available as i32))?;
        }
        Ioctl::TIOCGPGRP => {
            let group = console().lock().tty.foreground_group().unwrap_or(0);
            uaccess::write(arg, &group)?;
        }
        Ioctl::TIOCSPGRP => {
            let group: i32 = uaccess::read(arg)?;
            if group < 0 {
                return Err(Errno::EINVAL);
            }
            console().lock().tty.set_foreground_group(Some(group));
        }
        Ioctl::TIOCSCTTY => set_session(process::current().process().group()),
        Ioctl::TIOCGSID => {
            let session = console().lock().session.ok_or(Errno::ENOTTY)?;
            uaccess::write(arg, &session)?;
        }
        Ioctl::TCFLSH => {
            console().lock().tty.flush(FlushQueue(arg as u32))?;
        }
        Ioctl::TCSBRK | Ioctl::TCSBRKP | Ioctl::TCXONC | Ioctl::TIOCNOTTY => {}
        _ => return Err(Errno::ENOTTY),
    }
    Ok(0)
}

/// `/dev/console` and `/dev/tty`.
pub struct ConsoleFile;

impl FileOps for ConsoleFile {
    fn read(&self, file: &OpenFile, buf: &mut [u8]) -> vfs::Result<usize> {
        read(buf, file.nonblocking())
    }

    fn write(&self, _file: &OpenFile, buf: &[u8]) -> vfs::Result<usize> {
        Ok(write(buf))
    }

    fn ioctl(&self, _file: &OpenFile, cmd: u32, arg: u64) -> vfs::Result<u64> {
        ioctl(cmd, arg)
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        let mut events = PollEvents::OUT | PollEvents::WRNORM;
        if console().lock().tty.readable() {
            events = events | PollEvents::IN | PollEvents::RDNORM;
        }
        events
    }
}
