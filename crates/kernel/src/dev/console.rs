//! The serial console as a terminal: the N_TTY line discipline between the
//! UART and whoever reads and writes `/dev/console` or `/dev/tty`, and job
//! control for the session whose controlling terminal it is.
//!
//! The console starts as nobody's controlling terminal, as on Linux, where
//! opening `/dev/console` never makes it one. A session leader takes it
//! with `TIOCSCTTY`. From then on `^C`, `^Z` and `^\` signal the
//! foreground process group, and a background group that reads, or writes
//! under `TOSTOP`, gets `SIGTTIN` or `SIGTTOU`.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};

use abi::{Errno, FlushQueue, Ioctl, LocalFlags, Signal, Termios, Winsize};
use cred::Capability;
use spin::Once;
use tty::{Read, Tty};
use vfs::{FileOps, OpenFile, PollEvents, PollHead};

use crate::{
    arch::{Arch, CurrentArch, Serial},
    console,
    poll::Head,
    process::{
        self,
        signal::{self, Restart, SIG_IGN, SI_KERNEL},
        Pid,
    },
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
/// Readers and pollers wait here for `IN`; output never waits.
static HEAD: Once<Arc<Head>> = Once::new();

const INPUT_READY: PollEvents = PollEvents(PollEvents::IN.0 | PollEvents::RDNORM.0);

/// Sets up the line discipline. Runs before the receive interrupt is on.
pub fn init() {
    HEAD.call_once(|| Arc::new(Head::new()));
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

fn head() -> &'static Arc<Head> {
    HEAD.get().expect("console tty not initialized")
}

/// The leader of session `sid` has exited: the console stops being its
/// controlling terminal, and its foreground group gets `SIGHUP` and
/// `SIGCONT`, as on Linux.
pub fn session_ended(sid: Pid) {
    let foreground = {
        let mut console = console().lock();
        if console.session != Some(sid) {
            return;
        }
        console.session = None;
        let foreground = console.tty.foreground_group();
        console.tty.set_foreground_group(None);
        foreground
    };
    if let Some(pgid) = foreground {
        for signal in [Signal::SIGHUP, Signal::SIGCONT] {
            let _ = signal::send_group(pgid, Some(signal::info(signal, SI_KERNEL)), false);
        }
    }
}

/// Sends `signal` from the terminal to the foreground process group.
fn signal_foreground(foreground: Option<Pid>, signal: Signal) {
    if let Some(pgid) = foreground {
        let _ = signal::send_group(pgid, Some(signal::info(signal, SI_KERNEL)), false);
    }
}

/// Whether the caller's session has the console as its controlling
/// terminal.
fn is_controlling_terminal() -> bool {
    let sid = process::current().process().group().sid;
    console().lock().session == Some(sid)
}

/// Job control for a caller about to read (`SIGTTIN`) or write
/// (`SIGTTOU`): a process in a background group of the console's session
/// signals its group and restarts the call once it is in the foreground.
/// One that ignores or blocks the signal, or whose group no shell will
/// continue, fails with `EIO` reading and goes ahead writing.
fn check_foreground(job_signal: Signal) -> Result<(), Errno> {
    let current = process::current();
    let process = current.process();
    let group = process.group();
    let foreground = {
        let console = console().lock();
        if console.session != Some(group.sid) {
            return Ok(());
        }
        console.tty.foreground_group()
    };
    if foreground.is_none_or(|pgid| pgid == group.pgid) {
        return Ok(());
    }
    let blocked = current
        .thread()
        .with_signals(|signals| signals.mask & signal::bit(job_signal) != 0);
    let ignored = process.signal_handlers().action(job_signal).sa_handler == SIG_IGN;
    let reading = job_signal == Signal::SIGTTIN;
    if blocked || ignored {
        return if reading { Err(Errno::EIO) } else { Ok(()) };
    }
    if signal::orphaned(group.pgid) {
        return Err(Errno::EIO);
    }
    let _ = signal::send_group(group.pgid, Some(signal::info(job_signal, SI_KERNEL)), false);
    Err(signal::interrupted(Restart::Sys))
}

/// The receive interrupt: feeds every waiting byte to the line discipline.
pub(crate) fn receive() {
    let serial = CurrentArch::serial();
    let Some(console) = CONSOLE.get() else {
        while serial.read_byte().is_some() {}
        return;
    };
    let mut wake = false;
    let mut signals = [None; 3];
    let foreground;
    {
        let mut console = console.lock();
        while let Some(byte) = serial.read_byte() {
            let received = console.tty.receive(byte);
            wake |= received.wake_readers;
            if received.transmit {
                transmit(&mut console.tty);
            }
            if let Some(signal) = received.signal {
                if let Some(slot) = signals.iter_mut().find(|slot| slot.is_none()) {
                    *slot = Some(signal);
                }
            }
        }
        foreground = console.session.and(console.tty.foreground_group());
    }
    for signal in signals.into_iter().flatten() {
        signal_foreground(foreground, signal);
    }
    if wake {
        INPUT.fetch_add(1, Ordering::AcqRel);
        head().notify(INPUT_READY);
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

/// Reads like `read(2)` on the console for a kernel thread: blocks for
/// input, honoring canonical mode, `VMIN` and `VTIME`.
pub fn read(buf: &mut [u8]) -> usize {
    read_input(buf, false, |seen, deadline| {
        Ok(head()
            .wait_kernel(INPUT_READY, deadline, || woken(seen))
            .is_some())
    })
    .unwrap_or(0)
}

/// `read(2)` on `/dev/console`: job control first, then a read that
/// blocks unless `nonblocking`, until input or a signal.
fn read_user(buf: &mut [u8], nonblocking: bool) -> Result<usize, Errno> {
    check_foreground(Signal::SIGTTIN)?;
    read_input(buf, nonblocking, |seen, deadline| {
        Ok(head()
            .wait(INPUT_READY, deadline, Restart::Sys, || woken(seen))?
            .is_some())
    })
}

fn woken(seen: u64) -> Option<()> {
    (INPUT.load(Ordering::Acquire) != seen).then_some(())
}

/// The read loop: `wait(seen, deadline)` blocks until input after `seen`
/// arrives (`true`) or `deadline` passes (`false`).
fn read_input(
    buf: &mut [u8],
    nonblocking: bool,
    wait: impl Fn(u64, Option<time::Instant>) -> Result<bool, Errno>,
) -> Result<usize, Errno> {
    loop {
        let seen = INPUT.load(Ordering::Acquire);
        let outcome = console().lock().tty.read(buf);
        let timeout = match outcome {
            Read::Done(count) => return Ok(count),
            Read::Block { .. } if nonblocking => return Err(Errno::EAGAIN),
            Read::Block { timeout } => timeout,
        };
        let deadline = timeout.map(|timeout| time::now() + timeout);
        if !wait(seen, deadline)? {
            return Ok(console().lock().tty.read_timed_out(buf));
        }
    }
}

fn write(buf: &[u8]) -> Result<usize, Errno> {
    if console().lock().tty.termios().c_lflag & LocalFlags::TOSTOP.0 != 0 {
        check_foreground(Signal::SIGTTOU)?;
    }
    Ok(write_unchecked(buf))
}

fn write_unchecked(buf: &[u8]) -> usize {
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
    head().notify(INPUT_READY);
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
            let (signal, foreground) = {
                let mut console = console().lock();
                let signal = console.tty.set_window_size(window);
                (signal, console.session.and(console.tty.foreground_group()))
            };
            if let Some(signal) = signal {
                signal_foreground(foreground, signal);
            }
        }
        Ioctl::FIONREAD => {
            let available = console().lock().tty.bytes_available();
            uaccess::write(arg, &(available as i32))?;
        }
        Ioctl::TIOCGPGRP => {
            if !is_controlling_terminal() {
                return Err(Errno::ENOTTY);
            }
            // No foreground group reads as a pid no process has.
            let group = console()
                .lock()
                .tty
                .foreground_group()
                .unwrap_or(0x7fff_ffff);
            uaccess::write(arg, &group)?;
        }
        Ioctl::TIOCSPGRP => set_foreground(arg)?,
        Ioctl::TIOCSCTTY => take_as_controlling_terminal(arg)?,
        Ioctl::TIOCNOTTY => {
            let process = process::current().process().clone();
            let group = process.group();
            if !is_controlling_terminal() {
                return Err(Errno::ENOTTY);
            }
            if group.sid == process.pid() {
                session_ended(group.sid);
            }
        }
        Ioctl::TIOCGSID => {
            if !is_controlling_terminal() {
                return Err(Errno::ENOTTY);
            }
            let session = console().lock().session.ok_or(Errno::ENOTTY)?;
            uaccess::write(arg, &session)?;
        }
        Ioctl::TCFLSH => {
            console().lock().tty.flush(FlushQueue(arg as u32))?;
        }
        Ioctl::TCSBRK | Ioctl::TCSBRKP | Ioctl::TCXONC => {}
        _ => return Err(Errno::ENOTTY),
    }
    Ok(0)
}

/// `TIOCSPGRP`: puts a process group of the caller's session in the
/// foreground. A background caller gets `SIGTTOU` first, as for a write.
fn set_foreground(arg: u64) -> Result<(), Errno> {
    if !is_controlling_terminal() {
        return Err(Errno::ENOTTY);
    }
    let pgid: i32 = uaccess::read(arg)?;
    if pgid < 0 {
        return Err(Errno::EINVAL);
    }
    check_foreground(Signal::SIGTTOU)?;
    let sid = process::current().process().group().sid;
    if !process::group_exists(pgid, Some(sid)) {
        return Err(Errno::EPERM);
    }
    console().lock().tty.set_foreground_group(Some(pgid));
    Ok(())
}

/// `TIOCSCTTY`: a session leader makes the console its controlling
/// terminal, with its group in the foreground. Taking it from another
/// session needs `arg` 1 and `CAP_SYS_ADMIN`.
fn take_as_controlling_terminal(arg: u64) -> Result<(), Errno> {
    let process = process::current().process().clone();
    let group = process.group();
    if group.sid != process.pid() {
        return Err(Errno::EPERM);
    }
    let mut console = console().lock();
    match console.session {
        Some(sid) if sid == group.sid => return Ok(()),
        Some(_) if arg != 1 || !process::capable(Capability::SysAdmin) => return Err(Errno::EPERM),
        _ => {}
    }
    console.session = Some(group.sid);
    console.tty.set_foreground_group(Some(group.pgid));
    Ok(())
}

/// `/dev/console` and `/dev/tty`.
pub struct ConsoleFile;

impl FileOps for ConsoleFile {
    fn read(&self, file: &OpenFile, buf: &mut [u8]) -> vfs::Result<usize> {
        read_user(buf, file.nonblocking())
    }

    fn write(&self, _file: &OpenFile, buf: &[u8]) -> vfs::Result<usize> {
        write(buf)
    }

    fn ioctl(&self, _file: &OpenFile, cmd: u32, arg: u64) -> vfs::Result<u64> {
        ioctl(cmd, arg)
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        Some(head().clone())
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        let mut events = PollEvents::OUT | PollEvents::WRNORM;
        if console().lock().tty.readable() {
            events = events | PollEvents::IN | PollEvents::RDNORM;
        }
        events
    }
}
