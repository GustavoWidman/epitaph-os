//! Pseudo-terminals: a terminal whose other end is a file, the master,
//! which a program such as `sshd` or a terminal emulator holds. Opening
//! `/dev/ptmx` makes one, and gives the terminal a name in the `devpts`
//! mounted at `pts` beside it.

use alloc::sync::Arc;

use abi::{Errno, FlushQueue, Ioctl, OpenFlags, PacketStatus, Signal};
use tty::Tty;
use vfs::{Dev, FileOps, OpenFile, Path, PollEvents, PollHead};

use super::{job, signal_group, Line, Side, Terminal, TerminalFile, INPUT, OUTPUT};
use crate::{
    fs::{
        devpts::{DevPts, Number},
        vfs,
    },
    process::{self, signal},
    sched, uaccess,
};

pub const PTMX: Dev = Dev::new(5, 2);
/// The major number of the terminals; the minor is the number in `pts`.
pub const MAJOR: u32 = 136;

/// The master's end of a pseudo-terminal.
pub struct Master {
    pub(super) side: Side,
    /// The terminal's name. Other terminals do not get it before every
    /// file of this one is closed.
    number: Number,
}

/// Who has the two ends open. A terminal without a master leaves this as it
/// starts.
#[derive(Default)]
pub(super) struct Ends {
    /// `TIOCSPTLCK`: the terminal does not open yet.
    locked: bool,
    /// `TIOCPKT`: the master reads a status byte first.
    pub(super) packet: bool,
    pub(super) master_closed: bool,
    /// Files open on the terminal.
    files: usize,
    /// There were some, and the last one is closed.
    left: bool,
}

impl Ends {
    pub(super) fn check_open(&self) -> Result<(), Errno> {
        match self.locked || self.master_closed {
            true => Err(Errno::EIO),
            false => Ok(()),
        }
    }

    /// Whether a process holds the terminal open.
    pub(super) fn in_use(&self) -> bool {
        self.files != 0
    }

    pub(super) fn opened(&mut self) {
        self.files += 1;
        self.left = false;
    }

    /// Whether the file closed was the last.
    pub(super) fn closed(&mut self) -> bool {
        self.files -= 1;
        self.left = self.files == 0;
        self.left
    }
}

/// The devpts whose terminals opening `node`, a `ptmx` device, makes: its
/// own, or the one mounted at `pts` in the same directory.
fn instance(node: &Path) -> Result<(Path, Arc<DevPts>), Errno> {
    let root = match DevPts::of(node) {
        Some(_) => vfs().parent_of(node)?,
        None => vfs()
            .entry(&vfs().parent_of(node)?, b"pts")
            .ok()
            .filter(Path::is_mount_root)
            .ok_or(Errno::ENODEV)?,
    };
    let instance = DevPts::of(&root).ok_or(Errno::ENODEV)?;
    Ok((root, instance))
}

/// Opens `node`, a `ptmx` device: makes a pseudo-terminal, locked, and
/// returns its master.
pub fn open_master(node: &Path) -> Result<MasterFile, Errno> {
    let (_, instance) = instance(node)?;
    let number = instance.number()?;
    let dev = Dev::new(MAJOR, number.get());
    let master = Master {
        side: Side::new(),
        number,
    };
    let terminal = Arc::new(Terminal::new(dev, Line::Pty(master), Tty::pseudo()));
    terminal.state.lock().ends.locked = true;
    instance.add(dev, &terminal);
    Ok(MasterFile { terminal })
}

/// Opens the terminal at `node`, in a devpts.
pub fn open_terminal(node: &Path, flags: OpenFlags) -> Result<TerminalFile, Errno> {
    let terminal = DevPts::terminal(node).ok_or(Errno::EIO)?;
    TerminalFile::open(terminal, flags, false)
}

/// The master's file.
pub struct MasterFile {
    terminal: Arc<Terminal>,
}

impl MasterFile {
    fn master(&self) -> &Master {
        self.terminal.master().expect("a master has one")
    }

    /// `TIOCGPTPEER`: opens the terminal through the devpts beside `file`,
    /// whatever its mode lets the caller do. A Landlock domain still has its
    /// say.
    fn open_peer(&self, file: &OpenFile, flags: OpenFlags) -> Result<u64, Errno> {
        let (root, _) = instance(file.path().ok_or(Errno::EIO)?)?;
        let name = alloc::format!("{}", self.master().number.get());
        let node = vfs().entry(&root, name.as_bytes())?;
        let own = DevPts::terminal(&node).is_some_and(|found| Arc::ptr_eq(&found, &self.terminal));
        if !own {
            return Err(Errno::ENODEV);
        }
        let peer = vfs().open_device(node, &process::cred(), flags)?;
        let close_on_exec = flags.contains(OpenFlags::O_CLOEXEC);
        let fd = process::install(peer, close_on_exec)?;
        Ok(fd as u64)
    }
}

impl FileOps for MasterFile {
    fn read(&self, file: &OpenFile, buf: &mut [u8]) -> vfs::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let side = &self.master().side;
        loop {
            let seen = side.changes();
            let (read, left) = self.terminal.change(|state, _| {
                if !state.ends.packet {
                    return (state.tty.transmit(buf), state.ends.left);
                }
                if state.tty.has_packet_status() {
                    buf[0] = state.tty.take_packet_status();
                    return (1, false);
                }
                buf[0] = PacketStatus::TIOCPKT_DATA.0;
                let read = match state.tty.transmit(&mut buf[1..]) {
                    0 => 0,
                    read => read + 1,
                };
                (read, state.ends.left)
            });
            if read > 0 {
                return Ok(read);
            }
            if left {
                return Err(Errno::EIO);
            }
            if file.nonblocking() {
                return Err(Errno::EAGAIN);
            }
            side.wait(INPUT, seen, None)?;
        }
    }

    fn write(&self, file: &OpenFile, buf: &[u8]) -> vfs::Result<usize> {
        let side = &self.master().side;
        let mut written = 0;
        loop {
            let seen = side.changes();
            while self.terminal.receive_some(&mut |tty| {
                let byte = *buf.get(written)?;
                (tty.input_room() > 0).then(|| {
                    written += 1;
                    byte
                })
            }) {
                sched::reschedule_if_needed();
                if signal::pending() {
                    return Ok(signal::cut_short(written));
                }
            }
            let stuck = match written == buf.len() {
                true => return Ok(written),
                false if file.nonblocking() => Err(Errno::EAGAIN),
                false => side.wait(OUTPUT, seen, None),
            };
            if let Err(err) = stuck {
                return match written {
                    0 => Err(err),
                    _ => Ok(written),
                };
            }
        }
    }

    fn ioctl(&self, file: &OpenFile, cmd: u32, arg: u64) -> vfs::Result<u64> {
        let terminal = &self.terminal;
        match Ioctl(cmd) {
            Ioctl::TIOCGPTN => uaccess::write(arg, &self.master().number.get())?,
            Ioctl::TIOCSPTLCK => {
                let locked = uaccess::read::<i32>(arg)? != 0;
                terminal.state.lock().ends.locked = locked;
            }
            Ioctl::TIOCGPTLCK => {
                let locked = terminal.state.lock().ends.locked;
                uaccess::write(arg, &i32::from(locked))?;
            }
            Ioctl::TIOCPKT => {
                let packet = uaccess::read::<i32>(arg)? != 0;
                let mut state = terminal.state.lock();
                if packet && !state.ends.packet {
                    state.tty.take_packet_status();
                }
                state.ends.packet = packet;
            }
            Ioctl::TIOCGPKT => {
                let packet = terminal.state.lock().ends.packet;
                uaccess::write(arg, &i32::from(packet))?;
            }
            Ioctl::TIOCGPTPEER => return self.open_peer(file, OpenFlags(arg as u32)),
            Ioctl::TIOCSIG => {
                let signal = Signal(arg as u32);
                if !matches!(signal, Signal::SIGINT | Signal::SIGQUIT | Signal::SIGTSTP) {
                    return Err(Errno::EINVAL);
                }
                let foreground = terminal.state.lock().foreground();
                signal_group(foreground, signal);
            }
            Ioctl::FIONREAD => {
                let available = terminal.state.lock().tty.pending_output();
                uaccess::write(arg, &(available as i32))?;
            }
            Ioctl::TCFLSH => match FlushQueue(arg as u32) {
                FlushQueue::TCIFLUSH | FlushQueue::TCIOFLUSH => {
                    terminal.change(|state, _| state.tty.discard_output());
                }
                // What the master wrote is input by now.
                FlushQueue::TCOFLUSH => {}
                _ => return Err(Errno::EINVAL),
            },
            Ioctl::TCXONC | Ioctl::TIOCNOTTY => return Err(Errno::ENOTTY),
            _ => return terminal.ioctl(file, cmd, arg),
        }
        Ok(0)
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        Some(self.master().side.head.clone())
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        let state = self.terminal.state.lock();
        let mut events = PollEvents(0);
        if state.master_readable() {
            events = events | INPUT;
        }
        if state.ends.packet && state.tty.has_packet_status() {
            events = events | PollEvents::PRI;
        }
        if state.ends.left {
            events = events | PollEvents::HUP;
        }
        if state.tty.input_room() > 0 {
            events = events | OUTPUT;
        }
        events
    }

    fn watched(&self) -> bool {
        false
    }

    /// The terminal goes with its master: its name at once, and the
    /// programs on it hear a hangup.
    fn release(&self, _file: &OpenFile) {
        self.terminal.state.lock().ends.master_closed = true;
        self.master().number.forget();
        job::hang_up(&self.terminal, false);
    }
}
