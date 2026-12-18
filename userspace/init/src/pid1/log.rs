//! The journal and everything that arrives for it: services' output, the
//! sockets of `syslog(3)` and of journald, and the manager's own messages.

use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{symlink, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::rc::Rc;

use unit::journal::{
    kernel, native, prefixed, syslog, Entry, Journal, Lines, Output, StreamHeader, Transport,
};
use unit::manager::Pid;
use unit::name::Name;

use super::sockets::unix;
use crate::sys::{self, Message, Sender};

/// How much the journal keeps.
const KEPT: usize = 8 << 20;
/// How much is taken of a native message too large for a datagram.
const PASSED_MAX: u64 = 1 << 20;

pub struct Log {
    pub journal: Journal,
    pub hostname: String,
    pub boot_id: String,
    console: Option<File>,
    /// Entries of the manager's that the console shows: those at least this
    /// important.
    status: u8,
    /// An idle child timed out and a unit still owns the console.
    pub hide_status: bool,
    /// The console shows every entry.
    echo: bool,
    /// Which source in the event loop is the socket of `syslog(3)`.
    pub syslog_token: u64,
    /// The number of the kernel's next message.
    kernel_next: u64,
    /// What the last message of a socket went into.
    buffer: Vec<u8>,
}

/// The sockets programs log to.
pub struct Endpoints {
    pub syslog: OwnedFd,
    pub native: OwnedFd,
    pub streams: OwnedFd,
}

impl Endpoints {
    pub fn open() -> io::Result<Endpoints> {
        std::fs::create_dir_all("/run/systemd/journal")?;
        let open = |name: &str, kind| -> io::Result<OwnedFd> {
            let path = format!("/run/systemd/journal/{name}");
            let socket = unix(&path, kind)?;
            std::fs::set_permissions(&path, PermissionsExt::from_mode(0o666))?;
            sys::set_option(&socket, libc::SOL_SOCKET, libc::SO_PASSCRED, 1)?;
            Ok(socket)
        };
        let endpoints = Endpoints {
            syslog: open("dev-log", libc::SOCK_DGRAM)?,
            native: open("socket", libc::SOCK_DGRAM)?,
            streams: open("stdout", libc::SOCK_STREAM)?,
        };
        use std::os::fd::AsRawFd;
        // SAFETY: no pointers.
        sys::check(unsafe { libc::listen(endpoints.streams.as_raw_fd(), 128) })?;
        let _ = std::fs::remove_file("/dev/log");
        let _ = symlink("/run/systemd/journal/dev-log", "/dev/log");
        Ok(endpoints)
    }
}

/// The kernel's log, if it has one to read from. Programs may write to it as
/// much as they like from then on.
pub fn open_kernel() -> Option<File> {
    let log = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open("/dev/kmsg")
        .ok()?;
    // A container may have something else there.
    let is_log = |found: &Metadata| found.rdev() == libc::makedev(1, 11);
    log.metadata().ok().filter(is_log)?;
    let _ = std::fs::write("/proc/sys/kernel/printk_devkmsg", "on\n");
    Some(log)
}

impl Log {
    pub fn new(hostname: String, boot_id: String, command_line: &str) -> Log {
        let has = |word: &str| command_line.split_whitespace().any(|held| held == word);
        let on = |option: &str| {
            has(option)
                || ["1", "yes", "true"]
                    .iter()
                    .any(|v| has(&format!("{option}={v}")))
        };
        let console = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK)
            .open("/dev/console");
        Log {
            journal: Journal::new(KEPT),
            hostname,
            boot_id,
            console: console.ok(),
            hide_status: false,
            status: match on("systemd.show_status") {
                true => 6,
                false => 3,
            },
            echo: on("systemd.journald.forward_to_console"),
            syslog_token: 0,
            kernel_next: 0,
            buffer: vec![0; 64 << 10],
        }
    }

    /// Adds an entry as of this moment.
    pub fn add(&mut self, mut entry: Entry) {
        entry.clock = sys::clock();
        self.keep(entry);
    }

    fn keep(&mut self, entry: Entry) {
        if !self.journal.admits(&entry) {
            return;
        }
        let is_managers = entry.pid == Some(1);
        // The console has what the kernel said.
        let echo = self.echo && entry.transport != Transport::Kernel;
        if echo || is_managers && !self.hide_status && entry.priority <= self.status {
            let mut line = String::new();
            Output::ShortMonotonic.print(
                &entry,
                &self.hostname,
                &self.boot_id,
                self.journal.range().end,
                false,
                &mut line,
            );
            if let Some(console) = &mut self.console {
                // A console that takes nothing must not hold up the system.
                let _ = console.write_all(line.replace('\n', "\r\n").as_bytes());
            }
        }
        self.journal.add(entry);
    }

    /// Adds a message of the manager's own.
    pub fn say(&mut self, unit: Option<&Name>, priority: u8, text: impl Into<String>) {
        let name: Option<Rc<str>> = unit.map(|unit| unit.as_str().into());
        let text = match unit {
            Some(unit) => format!("{unit}: {}", text.into()),
            None => text.into(),
        };
        self.add(Entry::manager(name, priority, text));
    }

    /// Takes one message of the kernel's log. Returns whether there may be
    /// more.
    pub fn read_kernel(&mut self, log: &mut File) -> bool {
        let length = match log.read(&mut self.buffer) {
            Ok(length) => length,
            // The next one is gone. A read goes on with what is left.
            Err(error) => return error.raw_os_error() == Some(libc::EPIPE),
        };
        let Some((number, mut entry)) = kernel(&self.buffer[..length]) else {
            return length > 0;
        };
        let missed = number.saturating_sub(self.kernel_next);
        self.kernel_next = number + 1;
        if missed > 0 {
            self.say(None, 4, format!("missed {missed} messages of the kernel"));
        }
        // What this process says is here by another way.
        if entry.pid != Some(1) {
            let now = sys::clock();
            let ago = now.monotonic.saturating_sub(entry.clock.monotonic);
            entry.clock.realtime = now.realtime.saturating_sub(ago);
            self.keep(entry);
        }
        true
    }

    /// Takes one datagram of a socket. `None` if none is left.
    fn receive(&mut self, socket: &OwnedFd) -> Option<(Message, Vec<u8>)> {
        let message = sys::receive(socket, &mut self.buffer).ok()?;
        let data = self.buffer[..message.length].to_vec();
        Some((message, data))
    }

    pub fn read_syslog(&mut self, socket: &OwnedFd, unit_of: &dyn Fn(Pid) -> Option<Name>) -> bool {
        let Some((message, data)) = self.receive(socket) else {
            return false;
        };
        let mut entry = syslog(&data);
        attribute(&mut entry, message.sender, unit_of);
        self.add(entry);
        true
    }

    pub fn read_native(&mut self, socket: &OwnedFd, unit_of: &dyn Fn(Pid) -> Option<Name>) -> bool {
        let Some((message, mut data)) = self.receive(socket) else {
            return false;
        };
        // A large message comes as a file with its fields.
        if let (true, Some(file)) = (data.is_empty(), message.descriptors.into_iter().next()) {
            let mut file = File::from(file);
            let is_file = file.metadata().is_ok_and(|found| found.is_file());
            if is_file && file.rewind().is_ok() {
                let _ = file.take(PASSED_MAX).read_to_end(&mut data);
            }
        }
        let trusted = message.sender.is_some_and(|sender| sender.uid == 0);
        if let Some(mut entry) = native(&data, trusted) {
            attribute(&mut entry, message.sender, unit_of);
            self.add(entry);
        }
        true
    }
}

/// Says who sent an entry, where the kernel knows better than the message.
fn attribute(entry: &mut Entry, sender: Option<Sender>, unit_of: &dyn Fn(Pid) -> Option<Name>) {
    if let Some(sender) = sender.filter(|sender| sender.pid > 0) {
        entry.pid = Some(sender.pid);
        if entry.unit.is_none() {
            entry.unit = unit_of(sender.pid).map(|unit| unit.as_str().into());
        }
    }
}

/// Output on its way to the journal, line by line.
pub struct Stream {
    pub socket: OwnedFd,
    /// The process it was made for.
    pub pid: Option<Pid>,
    lines: Lines,
    unit: Option<Rc<str>>,
    identifier: Option<Rc<str>>,
    priority: u8,
    prefixed: bool,
    /// The least important priority kept.
    most: u8,
    /// The lines read so far of a header that is still to come.
    header: Option<Vec<String>>,
}

impl Stream {
    /// The output of a unit's process.
    pub fn of_unit(
        socket: OwnedFd,
        unit: &Name,
        identifier: &str,
        exec: &unit::config::exec::Exec,
    ) -> Stream {
        Stream {
            socket,
            pid: None,
            lines: Lines::default(),
            unit: Some(unit.as_str().into()),
            identifier: Some(identifier.into()),
            priority: exec.syslog_level,
            prefixed: exec.syslog_prefix,
            most: exec.log_level_max,
            header: None,
        }
    }

    /// A connection to `/run/systemd/journal/stdout`, which says first what
    /// it is for.
    pub fn connected(
        socket: OwnedFd,
        sender: Option<Sender>,
        unit_of: &dyn Fn(Pid) -> Option<Name>,
    ) -> Stream {
        let pid = sender.map(|sender| sender.pid);
        Stream {
            socket,
            pid,
            lines: Lines::default(),
            unit: pid.and_then(unit_of).map(|unit| unit.as_str().into()),
            identifier: None,
            priority: 6,
            prefixed: false,
            most: 7,
            header: Some(Vec::new()),
        }
    }

    /// Reads what is there, up to a limit so that others get their turn.
    /// Returns whether more can come.
    pub fn read(&mut self, log: &mut Log) -> bool {
        let mut buffer = [0; 16 << 10];
        for _ in 0..16 {
            let message = match sys::receive(&self.socket, &mut buffer) {
                Ok(message) => message,
                Err(error) => return error.kind() == io::ErrorKind::WouldBlock,
            };
            let ended = message.length == 0;
            let mut lines = Vec::new();
            let mut line = |text: &[u8]| lines.push(text.to_vec());
            match ended {
                true => self.lines.finish(&mut line),
                false => self.lines.push(&buffer[..message.length], &mut line),
            }
            // Processes of the unit share the stream.
            let sender = message.sender.map(|sender| sender.pid);
            let pid = sender.filter(|pid| *pid > 0).or(self.pid);
            for line in lines {
                if !self.line(&line, pid, log) {
                    return false;
                }
            }
            if ended {
                return false;
            }
        }
        true
    }

    /// Returns whether the line makes sense where it stands.
    fn line(&mut self, text: &[u8], pid: Option<Pid>, log: &mut Log) -> bool {
        if let Some(header) = &mut self.header {
            header.push(String::from_utf8_lossy(text).into_owned());
            if header.len() == StreamHeader::LINES {
                let Some(header) = StreamHeader::parse(header) else {
                    return false;
                };
                self.identifier = header.identifier.map(Rc::from);
                self.priority = header.priority;
                self.prefixed = header.prefixed;
                self.header = None;
            }
            return true;
        }
        let (own, text) = match self.prefixed {
            true => prefixed(text),
            false => (None, text),
        };
        let priority = own.unwrap_or(self.priority);
        if !text.is_empty() && priority <= self.most {
            log.add(Entry {
                clock: Default::default(),
                priority,
                unit: self.unit.clone(),
                identifier: self.identifier.clone(),
                pid,
                transport: Transport::Stdout,
                message: text.to_vec(),
            });
        }
        true
    }
}
