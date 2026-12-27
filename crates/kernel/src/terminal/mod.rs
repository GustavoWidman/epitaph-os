//! Terminals: the N_TTY line discipline between the programs on a terminal
//! and what is at its other end, the serial port, the host of a virtual
//! machine or the master of a pseudo-terminal.
//!
//! A [`Terminal`] has one lock around its [`Tty`] and who controls it.
//! Every change to it goes through [`Terminal::change`], which compares
//! what readers and writers could do before and after, and wakes those who
//! can go on.
//!
//! The serial port sends its terminal's output from an interrupt, out of a
//! queue of its own ([`port`]). Its lock is taken after that of the
//! terminal, never before.

pub mod console;
pub(crate) mod hvc;
pub mod job;
pub mod pty;
pub mod vt;

use alloc::{boxed::Box, sync::Arc};
use core::{
    cell::Cell,
    sync::atomic::{AtomicU32, AtomicU64, Ordering},
    time::Duration,
};

use abi::{
    Errno, Flow, FlushQueue, Ioctl, LocalFlags, OpenFlags, Signal, Termio, Termios, Termios2,
    Winsize,
};
use cred::Capability;
use tty::{Read, Tty, Waiting};
use vfs::{Dev, FileOps, OpenFile, PollEvents, PollHead};

use self::pty::{Ends, Master};
use crate::{
    console::port,
    poll::{self, Head},
    process::{
        self,
        signal::{self, Restart, SI_KERNEL},
        Group, Pid,
    },
    sched,
    sync::{IrqSpinLock, IrqSpinLockGuard},
    time::{self, Instant},
    uaccess,
};

const INPUT: PollEvents = PollEvents(PollEvents::IN.0 | PollEvents::RDNORM.0);
const OUTPUT: PollEvents = PollEvents(PollEvents::OUT.0 | PollEvents::WRNORM.0);
/// What a file whose terminal hung up is ready for: every call returns.
const HUNG_UP: PollEvents = PollEvents(INPUT.0 | OUTPUT.0 | PollEvents::ERR.0 | PollEvents::HUP.0);

/// How long the last `close` of a serial port waits for its output to go out
/// at most.
const CLOSING: Duration = Duration::from_secs(30);
/// The same for a host, which gets what is left later: `HVC_CLOSE_WAIT`.
const HOST_CLOSING: Duration = Duration::from_millis(10);

/// One end of a terminal: who waits there, and how often something
/// happened that they wait for.
struct Side {
    changes: AtomicU64,
    head: Arc<Head>,
}

impl Side {
    fn new() -> Side {
        Side {
            changes: AtomicU64::new(0),
            head: Arc::new(Head::new()),
        }
    }

    fn changes(&self) -> u64 {
        self.changes.load(Ordering::Acquire)
    }

    fn announce(&self, events: PollEvents) {
        self.changes.fetch_add(1, Ordering::AcqRel);
        self.head.notify(events);
    }

    /// Blocks until something happens after `seen`; `false` once
    /// `deadline` passes.
    fn wait(
        &self,
        events: PollEvents,
        seen: u64,
        deadline: Option<time::Instant>,
    ) -> Result<bool, Errno> {
        let changed = || (self.changes() != seen).then_some(());
        let woken = self.head.wait(events, deadline, Restart::Sys, changed)?;
        Ok(woken.is_some())
    }
}

/// What is at the other end of a terminal.
enum Line {
    Serial,
    Host(Box<hvc::Host>),
    Virtual,
    Pty(Master),
}

struct State {
    tty: Tty,
    screen: Option<alloc::boxed::Box<vt::Screen>>,
    /// The session whose controlling terminal this is.
    session: Option<Pid>,
    /// `TIOCEXCL`: only `CAP_SYS_ADMIN` opens it again.
    exclusive: bool,
    ends: Ends,
}

impl State {
    /// The process group the keys and a change of size signal.
    fn foreground(&self) -> Option<Group> {
        Some(Group {
            pgid: self.tty.foreground_group()?,
            sid: self.session?,
        })
    }

    /// Whether a master has something to read.
    fn master_readable(&self) -> bool {
        self.tty.pending_output() > 0 || self.ends.packet && self.tty.has_packet_status()
    }
}

/// Who a change may have let go on, beyond what [`Terminal::change`] sees
/// for itself.
#[derive(Default)]
struct News {
    /// The programs reading from the terminal.
    readers: bool,
    redraw: bool,
}

pub struct Terminal {
    /// The device number, which `/proc/<pid>/stat` shows.
    dev: Dev,
    line: Line,
    state: IrqSpinLock<State>,
    /// Where the programs on the terminal wait.
    side: Side,
    /// How often the terminal hung up. A file opened before the last time
    /// reads nothing and writes nowhere.
    hangups: AtomicU32,
}

/// What `copy` has of `state`, with what waits in its terminal. Asks for memory
/// while the lock is free, as others wait for that with interrupts masked.
fn copied<T>(
    state: &IrqSpinLock<State>,
    copy: impl Fn(&State, &mut Waiting) -> Option<T>,
) -> Result<(T, Waiting), Errno> {
    let mut waiting = Waiting::default();
    loop {
        let copied = copy(&state.lock(), &mut waiting);
        if let Some(copied) = copied {
            return Ok((copied, waiting));
        }
        waiting.make_room()?;
    }
}

impl Terminal {
    fn new(dev: Dev, line: Line, tty: Tty) -> Terminal {
        Terminal {
            dev,
            line,
            state: IrqSpinLock::new(State {
                tty,
                screen: None,
                session: None,
                exclusive: false,
                ends: Ends::default(),
            }),
            side: Side::new(),
            hangups: AtomicU32::new(0),
        }
    }

    /// It in the form that the next kernel reads, with the number `number`.
    /// `None` for a virtual one.
    pub fn recorded(&self, number: u32) -> Option<Result<handover::parts::Terminal, Errno>> {
        // Without `..`, as whoever adds a field has to see to it here.
        let Terminal {
            dev,
            line,
            state,
            // Who waits there, which is nobody.
            side: _,
            // Each file says whether it is from before the last one.
            hangups: _,
        } = self;
        match line {
            Line::Serial | Line::Host(_) | Line::Pty(_) => {}
            Line::Virtual => return None,
        }
        let copied = copied(state, |state, waiting| {
            let State {
                tty,
                session,
                exclusive,
                // Only a virtual one has it.
                screen: _,
                // `recorded_with_master` has them.
                ends: _,
            } = state;
            Some(handover::parts::Terminal {
                number,
                device: dev.encode(),
                session: session.unwrap_or(0),
                is_exclusive: *exclusive,
                ..tty.recorded(waiting)?
            })
        });
        Some(copied.and_then(|(mut terminal, waiting)| {
            waiting.put_into(&mut terminal)?;
            Ok(terminal)
        }))
    }

    /// Goes on as the terminal that the last kernel recorded as `left`. Says
    /// what is wrong with one that no kernel records.
    pub fn go_on_as(&self, left: &handover::parts::Terminal) -> Result<(), &'static str> {
        self.change(|state, news| {
            state.tty.go_on_as(left)?;
            state.session = (left.session != 0).then_some(left.session);
            state.exclusive = left.is_exclusive;
            news.readers = true;
            Ok(())
        })
    }

    pub fn dev(&self) -> Dev {
        self.dev
    }

    /// Whether it has a screen and a keyboard, and no line or master.
    pub fn is_virtual(&self) -> bool {
        matches!(self.line, Line::Virtual)
    }

    fn master(&self) -> Option<&Master> {
        match &self.line {
            Line::Serial | Line::Host(_) | Line::Virtual => None,
            Line::Pty(master) => Some(master),
        }
    }

    /// The device number and the foreground process group, 0 for none.
    pub fn dev_and_foreground(&self) -> (Dev, Pid) {
        let foreground = self.state.lock().foreground();
        (self.dev, foreground.map_or(0, |group| group.pgid))
    }

    /// The state, which knows how much of the output the line has sent.
    fn current(&self) -> IrqSpinLockGuard<'_, State> {
        let mut state = self.state.lock();
        if matches!(self.line, Line::Serial) {
            state.tty.set_unsent(port::unsent());
        }
        state
    }

    /// Runs `f` on the state, sends what it left to send, and wakes who
    /// may go on.
    fn change<R>(&self, f: impl FnOnce(&mut State, &mut News) -> R) -> R {
        let mut news = News::default();
        let (result, writers, master_readers, master_writers);
        {
            let mut state = self.current();
            let writable = state.tty.writable();
            let room = state.tty.input_room() > 0;
            let available = state.tty.bytes_available();
            let output = state.tty.pending_output();
            let status = state.tty.has_packet_status();
            result = f(&mut state, &mut news);
            let mut sent = false;
            match &self.line {
                Line::Serial => sent = port::transmit(&mut state.tty),
                Line::Host(host) => sent = host.transmit(&mut state.tty),
                Line::Virtual => vt::transmit(&mut state, &mut news),
                Line::Pty(_) => {}
            }
            news.readers |= state.tty.bytes_available() > available;
            writers = sent || !writable && state.tty.writable();
            master_readers = state.tty.pending_output() > output
                || state.ends.packet && !status && state.tty.has_packet_status();
            master_writers = !room && state.tty.input_room() > 0;
        }
        if news.redraw {
            vt::changed(self.dev.minor);
        }
        if news.readers {
            self.side.announce(INPUT);
        }
        if writers {
            self.side.announce(OUTPUT);
        }
        match &self.line {
            Line::Pty(master) => {
                if master_readers {
                    master.side.announce(INPUT | PollEvents::PRI);
                }
                if master_writers {
                    master.side.announce(OUTPUT);
                }
            }
            Line::Host(_) if master_writers => self.take_from_host(),
            _ => {}
        }
        result
    }

    /// Feeds the bytes `next` gives to the line discipline, as typed, and
    /// signals the foreground process group for those that ask it.
    fn receive(&self, mut next: impl FnMut(&Tty) -> Option<u8>) {
        while self.receive_some(&mut next) {}
    }

    /// Feeds what the host of a virtual machine sent, as far as there is room.
    fn take_from_host(&self) {
        if let Line::Host(host) = &self.line {
            self.receive(|tty| match tty.input_room() {
                0 => None,
                _ => host.next(),
            });
        }
    }

    /// Does as much of [`Terminal::receive`] as fits in the time for which
    /// interrupts can wait. Returns whether there may be more.
    fn receive_some(&self, next: &mut impl FnMut(&Tty) -> Option<u8>) -> bool {
        /// In characters. Each byte is one, and those that it has the line
        /// discipline go through again.
        const AT_ONCE: usize = 4096;
        let mut signals = [None; 3];
        let mut done = 0;
        let (foreground, is_over) = self.change(|state, news| {
            while done < AT_ONCE {
                let Some(byte) = next(&state.tty) else {
                    return (state.foreground(), true);
                };
                let received = state.tty.receive(byte);
                done += 1 + received.edited;
                news.readers |= received.wake_readers;
                if let Some(slot) = signals.iter_mut().find(|slot| slot.is_none()) {
                    *slot = received.signal;
                }
            }
            (state.foreground(), false)
        });
        for signal in signals.into_iter().flatten() {
            signal_group(foreground, signal);
        }
        !is_over
    }

    /// The read loop: `wait(seen, deadline)` blocks until something happens
    /// after `seen` (`true`) or `deadline` passes (`false`). `gone` says
    /// whether the file reading has hung up.
    fn read(
        &self,
        buf: &mut [u8],
        nonblocking: bool,
        gone: impl Fn() -> bool,
        wait: impl Fn(u64, Option<time::Instant>) -> Result<bool, Errno>,
    ) -> Result<usize, Errno> {
        loop {
            let seen = self.side.changes();
            if gone() {
                return Ok(0);
            }
            let (outcome, closed) =
                self.change(|state, _| (state.tty.read(buf), state.ends.master_closed));
            let timeout = match outcome {
                Read::Done(count) => return Ok(count),
                Read::Block { .. } if closed => return Err(Errno::EIO),
                Read::Block { .. } if nonblocking => return Err(Errno::EAGAIN),
                Read::Block { timeout } => timeout,
            };
            let deadline = timeout.map(|timeout| time::now() + timeout);
            if !wait(seen, deadline)? {
                return Ok(self.change(|state, _| state.tty.read_timed_out(buf)));
            }
        }
    }

    /// Writes `buf` and says how much of it was taken. While there is no room,
    /// `wait` waits for a change after the one it is given, until a deadline,
    /// and returns `false` once that passed. With `gives_up` there is one for a
    /// host that reads nothing, after which the rest is lost. `gone` says
    /// whether the file writing has hung up.
    fn write(
        &self,
        buf: &[u8],
        nonblocking: bool,
        gives_up: bool,
        gone: impl Fn() -> bool,
        wait: impl Fn(u64, Option<Instant>) -> Result<bool, Errno>,
    ) -> Result<usize, Errno> {
        let mut written = 0;
        // What a write that cannot go on returns.
        let so_far = |written: usize, err: Errno| match written {
            0 => Err(err),
            _ => Ok(written),
        };
        let take = |rest: &[u8], waits: bool| {
            self.change(|state, _| {
                if state.ends.master_closed || gone() {
                    return (None, false);
                }
                let taken = match waits {
                    true => state.tty.write_lines(rest),
                    false => state.tty.write(rest),
                };
                (Some(taken), !state.tty.writable())
            })
        };
        let host = match &self.line {
            Line::Host(host) if gives_up => Some(host),
            _ => None,
        };
        loop {
            let seen = self.side.changes();
            let (taken, full) = take(&buf[written..], !nonblocking);
            match taken {
                None => return so_far(written, Errno::EIO),
                Some(taken) => written += taken,
            }
            if written == buf.len() {
                return Ok(written);
            }
            // The line may have sent what filled the queue by now.
            if full && self.current().tty.writable() {
                continue;
            }
            if nonblocking {
                return so_far(written, Errno::EAGAIN);
            }
            match wait(seen, host.map(|host| host.deadline())) {
                Ok(true) => {}
                Ok(false) => {
                    if let Some(host) = host {
                        host.gave_up();
                    }
                    return Ok(buf.len());
                }
                Err(err) => {
                    // The rest does not follow, so nothing is gained from a
                    // line that is held back.
                    let (taken, _) = take(&buf[written..], false);
                    return so_far(written + taken.unwrap_or(0), err);
                }
            }
        }
    }
}

/// Whether a program closes a file here, and not the end of a task or a CPU
/// that cannot sleep.
fn may_wait() -> bool {
    sched::with_current(|task| task.user().is_some()) && sched::may_wait()
}

/// Sends `signal` from a terminal to a process group. Once a group has ended,
/// its number may name another one. The session, whose leader is there as
/// long as a terminal names it, keeps the signal from other sessions. A new
/// group of the same session may get it. That does no harm, as the terminal
/// is that session's own.
fn signal_group(group: Option<Group>, signal: Signal) {
    if let Some(group) = group {
        signal::send_to_group(group, signal::info(signal, SI_KERNEL));
    }
}

/// A terminal as the programs on it have it open: `/dev/console`,
/// `/dev/tty` and `/dev/pts/<n>`.
pub struct TerminalFile {
    terminal: Arc<Terminal>,
    /// The terminal's hangups when the file was opened; `None` for a file
    /// no hangup ends, as `/dev/console`.
    hangups: Option<u32>,
}

impl TerminalFile {
    pub fn terminal(&self) -> &Arc<Terminal> {
        &self.terminal
    }

    /// Opens `terminal`. The leader of a session without a controlling
    /// terminal that may read it gets it as its own, unless `flags` or
    /// `keep_off` say not to.
    pub fn open(
        terminal: Arc<Terminal>,
        flags: OpenFlags,
        keep_off: bool,
    ) -> Result<TerminalFile, Errno> {
        // Read first, so that a hangup meanwhile ends this file too.
        let hangups = terminal.hangups.load(Ordering::Acquire);
        {
            let mut state = terminal.state.lock();
            state.ends.check_open()?;
            if state.exclusive && !process::capable(Capability::SysAdmin) {
                return Err(Errno::EBUSY);
            }
            state.ends.opened();
        }
        let readable = flags & OpenFlags::O_ACCMODE != OpenFlags::O_WRONLY;
        if readable && !keep_off && !flags.contains(OpenFlags::O_NOCTTY) {
            job::take_if_free(&terminal);
        }
        Ok(TerminalFile {
            hangups: Some(hangups),
            terminal,
        })
    }

    /// One that a program had open under the last kernel, on which the terminal
    /// `is_hung_up` or not.
    pub fn arrived(
        terminal: Arc<Terminal>,
        outlives_hangup: bool,
        is_hung_up: bool,
    ) -> TerminalFile {
        terminal.state.lock().ends.opened();
        let hangups = terminal.hangups.load(Ordering::Acquire);
        let hangups = hangups.wrapping_sub(is_hung_up.into());
        TerminalFile {
            hangups: (!outlives_hangup).then_some(hangups),
            terminal,
        }
    }

    /// Whether it goes on after a hangup.
    pub fn outlives_hangup(&self) -> bool {
        self.hangups.is_none()
    }

    /// Whether its terminal hung up since it was opened.
    pub fn hung_up(&self) -> bool {
        self.hangups
            .is_some_and(|at_open| at_open != self.terminal.hangups.load(Ordering::Acquire))
    }
}

impl FileOps for TerminalFile {
    fn read(&self, file: &OpenFile, buf: &mut [u8]) -> vfs::Result<usize> {
        if self.hung_up() {
            return Ok(0);
        }
        let terminal = &self.terminal;
        job::check_foreground(terminal, Signal::SIGTTIN)?;
        // The first wait of a read that a rest interrupted ends when it was to.
        let until = Cell::new(signal::left().and_then(|left| left.until));
        let wait = |seen, deadline: Option<Instant>| {
            let deadline = deadline.map(|deadline| until.take().unwrap_or(deadline));
            terminal.side.wait(INPUT, seen, deadline)
        };
        terminal.read(buf, file.nonblocking(), || self.hung_up(), wait)
    }

    fn write(&self, file: &OpenFile, buf: &[u8]) -> vfs::Result<usize> {
        let terminal = &self.terminal;
        if self.hung_up() {
            return Err(Errno::EIO);
        }
        if terminal.state.lock().tty.termios().c_lflag & LocalFlags::TOSTOP.0 != 0 {
            job::check_foreground(terminal, Signal::SIGTTOU)?;
        }
        // What `/dev/console` is given is lost if there is no host to read it,
        // as the first process must not wait for one.
        let gives_up = self.hangups.is_none();
        let wait = |seen, deadline| terminal.side.wait(OUTPUT, seen, deadline);
        terminal.write(buf, file.nonblocking(), gives_up, || self.hung_up(), wait)
    }

    fn ioctl(&self, file: &OpenFile, cmd: u32, arg: u64) -> vfs::Result<u64> {
        if self.hung_up() {
            return Err(match Ioctl(cmd) {
                Ioctl::TIOCSPGRP => Errno::ENOTTY,
                _ => Errno::EIO,
            });
        }
        match Ioctl(cmd) {
            Ioctl::TCSETS
            | Ioctl::TCSETA
            | Ioctl::TCSETAW
            | Ioctl::TCSETAF
            | Ioctl::TCSETSW
            | Ioctl::TCSETSF
            | Ioctl::TCSETS2
            | Ioctl::TCSETSW2
            | Ioctl::TCSETSF2
            | Ioctl::TCFLSH
            | Ioctl::TCXONC
            | Ioctl::TCSBRK
            | Ioctl::TCSBRKP
            | Ioctl::TIOCSETD
            | Ioctl::TIOCSBRK
            | Ioctl::TIOCCBRK => job::check_foreground(&self.terminal, Signal::SIGTTOU)?,
            _ => {}
        }
        match Ioctl(cmd) {
            Ioctl::FIONREAD => {
                let available = self.terminal.state.lock().tty.bytes_available();
                uaccess::write(arg, &(available as i32))?;
            }
            Ioctl::TCFLSH => {
                let queue = FlushQueue(arg as u32);
                self.terminal.change(|state, _| state.tty.flush(queue))?;
            }
            Ioctl::TCXONC => {
                let action = Flow(arg as u32);
                self.terminal.change(|state, _| state.tty.flow(action))?;
            }
            Ioctl::TIOCNOTTY => job::give_up(&self.terminal)?,
            Ioctl::TIOCGPGRP | Ioctl::TIOCGSID if !job::is_controlling(&self.terminal) => {
                return Err(Errno::ENOTTY)
            }
            _ => return self.terminal.ioctl(file, cmd, arg),
        }
        Ok(0)
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        Some(self.terminal.side.head.clone())
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        let state = self.terminal.current();
        if self.hung_up() || state.ends.master_closed {
            return HUNG_UP;
        }
        let mut events = PollEvents(0);
        if state.tty.readable() {
            events = events | INPUT;
        }
        if state.tty.writable() {
            events = events | OUTPUT;
        }
        events
    }

    fn release(&self, _file: &OpenFile) {
        self.terminal.closed(self.hung_up());
    }
}

impl Terminal {
    /// The calls that mean the same on a terminal and on its master.
    fn ioctl(self: &Arc<Self>, file: &OpenFile, cmd: u32, arg: u64) -> Result<u64, Errno> {
        match Ioctl(cmd) {
            Ioctl::TCGETA => {
                let t = self.state.lock().tty.termios();
                let mut old = Termio {
                    flags: [t.c_iflag, t.c_oflag, t.c_cflag, t.c_lflag].map(|flag| flag as u16),
                    line: t.c_line,
                    cc: [0; 8],
                    pad: 0,
                };
                old.cc.copy_from_slice(&t.c_cc[..8]);
                uaccess::write(arg, &old)?;
            }
            Ioctl::TCSETA | Ioctl::TCSETAW | Ioctl::TCSETAF => {
                let old: Termio = uaccess::read(arg)?;
                self.set_termios(Ioctl(cmd), |tty| {
                    let mut t = tty.termios();
                    let flags = [
                        &mut t.c_iflag,
                        &mut t.c_oflag,
                        &mut t.c_cflag,
                        &mut t.c_lflag,
                    ];
                    for (flag, low) in flags.into_iter().zip(old.flags) {
                        *flag = (*flag & 0xffff_0000) | u32::from(low);
                    }
                    t.c_line = old.line;
                    t.c_cc[..8].copy_from_slice(&old.cc);
                    tty.set_termios(t);
                })?;
            }
            Ioctl::TCGETS => {
                let termios = self.state.lock().tty.termios();
                uaccess::write(arg, &termios)?;
            }
            Ioctl::TCGETS2 => {
                let termios = self.state.lock().tty.termios2();
                uaccess::write(arg, &termios)?;
            }
            Ioctl::TCSETS | Ioctl::TCSETSW | Ioctl::TCSETSF => {
                let termios: Termios = uaccess::read(arg)?;
                self.set_termios(Ioctl(cmd), |tty| tty.set_termios(termios))?;
            }
            Ioctl::TCSETS2 | Ioctl::TCSETSW2 | Ioctl::TCSETSF2 => {
                let termios: Termios2 = uaccess::read(arg)?;
                self.set_termios(Ioctl(cmd), |tty| tty.set_termios2(termios))?;
            }
            Ioctl::TIOCGLCKTRMIOS => {
                let locks = self.state.lock().tty.locks();
                uaccess::write(arg, &locks)?;
            }
            Ioctl::TIOCSLCKTRMIOS => {
                let may = [Capability::CheckpointRestore, Capability::SysAdmin];
                if !may.into_iter().any(process::capable) {
                    return Err(Errno::EPERM);
                }
                let locks: Termios = uaccess::read(arg)?;
                self.state.lock().tty.set_locks(locks);
            }
            Ioctl::TIOCGWINSZ => {
                let window = self.state.lock().tty.window_size();
                uaccess::write(arg, &window)?;
            }
            Ioctl::TIOCSWINSZ => {
                let window: Winsize = uaccess::read(arg)?;
                let (signal, foreground) = self.change(|state, _| {
                    let signal = state.tty.set_window_size(window);
                    (signal, state.foreground())
                });
                if let Some(signal) = signal {
                    signal_group(foreground, signal);
                }
            }
            Ioctl::TIOCGPGRP => {
                // No foreground group reads as 0.
                let group = self.state.lock().foreground();
                uaccess::write(arg, &group.map_or(0, |group| process::shown(group.pgid)))?;
            }
            Ioctl::TIOCSPGRP => job::set_foreground(self, arg)?,
            Ioctl::TIOCSCTTY => job::take(self, file, arg == 1)?,
            Ioctl::TIOCGSID => {
                let session = self.state.lock().session.ok_or(Errno::ENOTTY)?;
                uaccess::write(arg, &process::shown(session))?;
            }
            Ioctl::TIOCEXCL => self.state.lock().exclusive = true,
            Ioctl::TIOCNXCL => self.state.lock().exclusive = false,
            Ioctl::TIOCGEXCL => {
                let exclusive = self.state.lock().exclusive;
                uaccess::write(arg, &i32::from(exclusive))?;
            }
            Ioctl::TIOCGETD => uaccess::write(arg, &0i32)?,
            Ioctl::TIOCSETD => {
                self.drain(Restart::Never, None)?;
                // N_TTY is the only line discipline.
                if uaccess::read::<i32>(arg)? != 0 {
                    return Err(Errno::EINVAL);
                }
            }
            Ioctl::TIOCGDEV => uaccess::write(arg, &(self.dev.encode() as u32))?,
            Ioctl::TIOCOUTQ => {
                // The others give 0 on Linux too.
                let unsent = match self.line {
                    Line::Serial => self.current().tty.unsent(),
                    Line::Host(_) | Line::Virtual | Line::Pty(_) => 0,
                };
                uaccess::write(arg, &(unsent as i32))?;
            }
            Ioctl::TIOCSTI => {
                // A program that could type for someone else would get at
                // the shell root started it from.
                process::require(Capability::SysAdmin).map_err(|_| Errno::EIO)?;
                let mut byte = Some(uaccess::read::<u8>(arg)?);
                self.receive(|_| byte.take());
            }
            Ioctl::TIOCVHANGUP => {
                process::require(Capability::SysAdmin)?;
                job::hang_up(self, false);
            }
            Ioctl::TCSBRK | Ioctl::TCSBRKP | Ioctl::TIOCSBRK => {
                self.drain(Restart::Never, None)?;
            }
            Ioctl::TIOCCBRK => {}
            _ if matches!(self.line, Line::Virtual) => return vt::ioctl(self, cmd, arg),
            _ => return Err(Errno::ENOTTY),
        }
        Ok(0)
    }

    /// Waits until a serial port has sent all output, or `deadline` passes. A
    /// signal ends the wait, which restarts as `restart` says. A master sees
    /// output as it is written, and so does a screen. A host may read nothing
    /// for as long as it likes and gets it all the same, so nobody waits long.
    fn drain(&self, restart: Restart, deadline: Option<Instant>) -> Result<(), Errno> {
        if let Line::Host(host) = &self.line {
            let patience = host.deadline();
            let deadline = Some(deadline.map_or(patience, |deadline| deadline.min(patience)));
            self.side.head.wait(OUTPUT, deadline, restart, || {
                let is_empty = self.state.lock().tty.pending_output() == 0;
                (is_empty && host.has_read()).then_some(())
            })?;
            return Ok(());
        }
        if !matches!(self.line, Line::Serial) {
            return Ok(());
        }
        self.side.head.wait(OUTPUT, deadline, restart, || {
            // Said first, or the end could come unheard after the look.
            port::await_end();
            (self.current().tty.unsent() == 0).then_some(())
        })?;
        // No interrupt tells when the last bytes have left the transmitter.
        let last = time::now() + port::LAST_BYTES;
        while !port::is_idle() && time::now() < last {
            let soon = time::now() + Duration::from_millis(1);
            let is_idle = || port::is_idle().then_some(());
            poll::block_until(Some(soon), Some(restart), is_idle)?;
        }
        Ok(())
    }

    /// Changes the termios with `set`, for the call `how`, which may be to
    /// wait for the output first, and to throw away input.
    fn set_termios(&self, how: Ioctl, set: impl Fn(&mut Tty)) -> Result<(), Errno> {
        let flushes = matches!(how, Ioctl::TCSETSF | Ioctl::TCSETAF | Ioctl::TCSETSF2);
        let waits = flushes || matches!(how, Ioctl::TCSETSW | Ioctl::TCSETAW | Ioctl::TCSETSW2);
        loop {
            if waits {
                self.drain(Restart::Sys, None)?;
            }
            let is_done = self.change(|state, news| {
                // Someone may have written since.
                if waits && matches!(self.line, Line::Serial) && state.tty.unsent() != 0 {
                    return Ok(false);
                }
                if flushes {
                    state.tty.flush(FlushQueue::TCIFLUSH)?;
                }
                set(&mut state.tty);
                // Input may be readable by the new rules.
                news.readers = true;
                Ok(true)
            })?;
            if is_done {
                return Ok(());
            }
        }
    }

    /// A program closed the terminal, on which its file had `hung_up` or not.
    /// When it was the last to have a pseudo-terminal open, the master reads
    /// the end, and the terminal stops controlling a session.
    fn closed(&self, hung_up: bool) {
        {
            let mut state = self.state.lock();
            if !state.ends.closed() {
                return;
            }
            // Its master has a pseudo-terminal open still.
            if !matches!(self.line, Line::Pty(_)) {
                state.tty.unlock();
            }
        }
        match &self.line {
            Line::Virtual => {}
            Line::Serial | Line::Host(_) if hung_up => {}
            Line::Host(_) => {
                if may_wait() {
                    let _ = self.drain(Restart::Never, Some(time::now() + HOST_CLOSING));
                }
            }
            Line::Serial => self.finish_output(),
            Line::Pty(master) => {
                job::release(self);
                master.side.announce(INPUT | PollEvents::HUP);
            }
        }
    }

    /// What the last `close` of a serial port does: waits for the output, and
    /// leaves the port sending, for whoever opens it next.
    fn finish_output(&self) {
        self.change(|state, _| state.tty.closing());
        if may_wait() {
            let _ = self.drain(Restart::Never, Some(time::now() + CLOSING));
        }
        self.change(|state, _| {
            if !state.ends.in_use() {
                state.tty.closed();
            }
        });
    }
}
