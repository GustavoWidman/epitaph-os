//! The journal and everything that arrives for it: services' output, the
//! sockets of `syslog(3)` and of journald, and the manager's own messages.

use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{symlink, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::rc::Rc;

use unit::journal::{
    kernel, native, prefixed, syslog, Attribution, Description, Entry, Fields, Identity, Journal,
    Lines, Origin, Output, Process, Record, SourceTime, StreamHeader, Transport,
};
use unit::manager::{show_status, Line, Pid};
use unit::name::Name;
use unit::quota::Place;
use unit::system_conf::SystemConf;

use super::console::{Console, Terminal};
use super::sockets::unix;
use super::writer::Supervisor;
use super::Units;
use crate::sys::{self, Sender};
use journal::handoff::Admission;

/// How much the journal keeps.
const KEPT: usize = 8 << 20;

pub struct Log {
    pub journal: Journal,
    pub(super) attribution: Attribution,
    pub(super) writer: Option<Supervisor>,
    pub identity: Identity,
    console: Option<Console>,
    /// Where forwarded entries go in place of the console.
    terminal: Option<Terminal>,
    /// The place of both in the event loop.
    pub console_token: u64,
    /// Entries of the manager's that the console shows: those at least this
    /// important.
    status: u8,
    console_name: Option<String>,
    /// Whether every process that could use the console has ended.
    is_console_free: bool,
    /// Forwarding before the writer reports its policy, or without a writer.
    forward_console: bool,
    /// The least important priority that the console gets of others.
    console_level: u8,
    /// Whether lines say when they were sent, as those of the kernel do.
    console_time: bool,
    /// The native socket stays ready while a packet has more records.
    pub native_token: u64,
    /// The number of the kernel's next message.
    kernel_next: u64,
    pub native_time: u64,
    pub syslog_time: u64,
    /// What the last message of a socket went into.
    buffer: Vec<u8>,
    /// A multi-record packet can span several turns of the event loop.
    pending: Option<Packet>,
}

struct Packet {
    data: Vec<u8>,
    offset: usize,
    sender: Option<Sender>,
    source: SourceTime,
    known: Description,
}

/// Looks a process up, with the unit that is known already if there is one.
pub type Lookup<'a> = &'a dyn Fn(Pid, Option<&str>) -> (Option<Name>, Process);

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
            // Match ReceiveBuffer=8M on the journal socket units. A
            // container may only be allowed the normal unprivileged limit.
            let receive = |option| sys::set_option(&socket, libc::SOL_SOCKET, option, 8 << 20);
            receive(libc::SO_RCVBUFFORCE).or_else(|_| receive(libc::SO_RCVBUF))?;
            sys::set_option(&socket, libc::SOL_SOCKET, libc::SO_PASSCRED, 1)?;
            if kind == libc::SOCK_DGRAM {
                let _ = sys::set_option(&socket, libc::SOL_SOCKET, libc::SO_TIMESTAMP, 1);
            }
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
    let log = kernel_log()?;
    let _ = std::fs::write("/proc/sys/kernel/printk_devkmsg", "on\n");
    Some(log)
}

fn kernel_log() -> Option<File> {
    let log = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open("/dev/kmsg")
        .ok()?;
    // A container may have something else there.
    let is_log = |found: &Metadata| found.rdev() == libc::makedev(1, 11);
    log.metadata().ok().filter(is_log)?;
    Some(log)
}

/// Where the kernel's log ended at one moment. The stamps of its messages
/// cannot tell, as Linux takes them from a clock of its own.
pub struct KernelEnd {
    log: File,
    next: Option<u64>,
}

impl KernelEnd {
    pub fn new() -> Option<KernelEnd> {
        let mut log = kernel_log()?;
        log.seek(SeekFrom::End(0)).ok()?;
        Some(KernelEnd { log, next: None })
    }

    /// The number of the first message behind it, once there is one.
    fn next(&mut self) -> Option<u64> {
        if self.next.is_none() {
            // More than the longest message, which a read gives whole.
            let mut buffer = [0; 8 << 10];
            let length = self.log.read(&mut buffer).ok()?;
            self.next = kernel(&buffer[..length]).map(|(number, _)| number);
        }
        self.next
    }
}

impl Log {
    pub fn new(
        identity: Identity,
        command_line: &str,
        settings: &SystemConf,
        problems: &mut Vec<String>,
    ) -> Log {
        let (config, notices) =
            journal::config::Config::for_boot(std::path::Path::new("/"), command_line);
        // NixOS links systemd's journalctl there, which reads the files.
        let reader = std::path::Path::new("/etc/epitaph/journalctl").exists();
        let writer =
            journal::config::writes_files(command_line, reader).then(|| Supervisor::new(true));
        if writer.is_none() {
            problems.extend(notices);
        }
        Log {
            journal: Journal::new(KEPT),
            attribution: Attribution::default(),
            writer,
            identity,
            console: Console::open(journal::config::CONSOLE),
            terminal: Terminal::new(config.console),
            console_token: 0,
            console_name: std::fs::read_to_string("/sys/class/tty/console/active")
                .ok()
                .and_then(|names| names.split_whitespace().next_back().map(str::to_owned)),
            is_console_free: false,
            status: show_status(settings, command_line),
            forward_console: config.forward_console,
            console_level: config.max_level_console,
            console_time: std::fs::read("/sys/module/printk/parameters/time")
                .map_or(true, |on| on.starts_with(b"Y")),
            native_token: 0,
            kernel_next: 0,
            native_time: 0,
            syslog_time: 0,
            buffer: vec![0; 256 << 10],
            pending: None,
        }
    }

    /// Has the console get messages whatever unit uses it by its state: a
    /// forced shutdown ends the processes of units without a change of that.
    pub fn free_console(&mut self) {
        self.is_console_free = true;
    }

    /// The terminals that messages may wait for.
    pub fn consoles(&mut self) -> impl Iterator<Item = &mut Console> {
        let terminal = self.terminal.as_mut().and_then(Terminal::console);
        self.console.iter_mut().chain(terminal)
    }

    /// Takes over the settings that a writer started with.
    pub fn configure(&mut self, policy: Admission, first: bool) {
        let command_line = std::fs::read_to_string("/proc/cmdline").unwrap_or_default();
        let (config, _) =
            journal::config::Config::for_boot(std::path::Path::new("/"), &command_line);
        let is_same = |terminal: &Terminal| terminal.is_at(&config.console);
        if !self.terminal.as_ref().is_some_and(is_same) {
            self.terminal = Terminal::new(config.console);
        }
        self.journal.set_default_rate(policy.rate);
        if first || !policy.store {
            self.journal
                .retain(|e| policy.keeps(e.priority, e.transport == Transport::Kernel));
        }
    }

    /// Adds an entry as of this moment.
    pub(super) fn add(&mut self, manager: &Units, record: Record<'_>) {
        self.submit(manager, record, true);
    }

    /// Whether the writer is behind and programs have to wait for it.
    pub fn is_full(&mut self) -> bool {
        self.writer.as_mut().is_some_and(Supervisor::is_full)
    }

    /// A storage failure cannot recursively generate more writer traffic.
    pub fn writer_notice(&mut self, manager: &Units, text: String) {
        self.submit(manager, Entry::manager(None, 4, text).into(), false);
    }

    fn submit(&mut self, manager: &Units, mut record: Record<'_>, persist: bool) {
        record.entry.clock = sys::clock();
        let policy = self.writer.as_ref().and_then(Supervisor::policy);
        if record.entry.transport == Transport::Kernel && policy.is_some_and(|p| !p.read_kmsg) {
            return;
        }
        let mut forward = |sequence: u64, record: &Record<'_>| {
            let entry = &record.entry;
            let (all, level) = policy.map_or((self.forward_console, self.console_level), |p| {
                (p.console, p.console_level)
            });
            let forward = (all || record.console) && entry.priority <= level;
            let forward = match &mut self.terminal {
                Some(terminal) => {
                    if entry.show_on_console(0, forward, || true) {
                        terminal.show(&entry.console_line(self.console_time));
                    }
                    false
                }
                None => forward,
            };
            let Some(console) = &mut self.console else {
                return;
            };
            let status = if record.quiet { 0 } else { self.status };
            if entry.show_on_console(status, forward, || {
                !self.is_console_free && manager.uses_console(self.console_name.as_deref())
            }) {
                if entry.origin != Origin::Manager {
                    console.show(&entry.console_line(self.console_time));
                    return;
                }
                let mut line = String::new();
                Output::ShortMonotonic.print(entry, &self.identity, sequence - 1, false, &mut line);
                console.show(&line.replace('\n', "\r\n"));
            }
        };
        let entry = &record.entry;
        let muted = entry.origin == Origin::Manager && !manager.logs(entry.priority);
        if muted || policy.is_some_and(|p| !p.store || entry.priority > p.level) {
            forward(self.journal.range().end.saturating_add(1), &record);
            return;
        }
        self.journal.submit(record, |sequence, record| {
            if let Some(writer) = self.writer.as_mut().filter(|_| persist) {
                writer.enqueue(sequence, record, &self.identity);
            }
            forward(sequence, record);
        });
    }

    /// Adds a message of the manager's own.
    pub fn say(
        &mut self,
        manager: &Units,
        unit: Option<&Name>,
        priority: u8,
        text: impl Into<String>,
    ) {
        self.write(manager, Line::new(unit.cloned(), priority, text));
    }

    /// Adds a message of the manager's own that has fields.
    pub fn write(&mut self, manager: &Units, line: Line) {
        let unit = line.unit.as_ref().and_then(|unit| manager.find(unit));
        if unit.is_some_and(|unit| line.priority > manager.log_level_max(unit)) {
            return;
        }
        let name: Option<Rc<str>> = line.unit.map(|unit| unit.as_str().into());
        let mut record = Record::from(Entry::manager(name, line.priority, line.text));
        record.details = &line.fields;
        record.quiet = !line.status;
        let fields = unit.map_or(&[][..], |unit| manager.log_fields(unit));
        if !fields.is_empty() {
            record.sender = Some(Rc::new(Fields::of_unit(fields)));
        }
        self.add(manager, record);
    }

    /// Whether all messages of the kernel from before `end` were read.
    pub fn is_past(&self, end: &mut KernelEnd) -> bool {
        end.next().is_some_and(|next| self.kernel_next >= next)
    }

    /// Takes one message of the kernel's log. Returns whether there may be
    /// more.
    pub fn read_kernel(&mut self, manager: &Units, log: &mut File) -> bool {
        let length = match log.read(&mut self.buffer) {
            Ok(length) => length,
            // The next one is gone. A read goes on with what is left.
            Err(error) => return error.raw_os_error() == Some(libc::EPIPE),
        };
        let Some((number, entry)) = kernel(&self.buffer[..length]) else {
            return length > 0;
        };
        let missed = number.saturating_sub(self.kernel_next);
        self.kernel_next = number.saturating_add(1);
        if missed > 0 {
            self.say(
                manager,
                None,
                4,
                format!("missed {missed} messages of the kernel"),
            );
        }
        self.add(manager, entry.into());
        true
    }

    fn describe(&mut self, sender: Sender, unit: Option<&str>, lookup: Lookup<'_>) -> Description {
        let now = sys::clock().monotonic;
        self.attribution
            .describe(sender, now, |pid| lookup(pid, unit))
    }

    pub fn read_syslog(
        &mut self,
        manager: &Units,
        socket: &OwnedFd,
        lookup: Lookup<'_>,
    ) -> Option<usize> {
        let message = sys::receive(socket, &mut self.buffer).ok()?;
        self.syslog_time = if let SourceTime::Socket(t) = message.source {
            t
        } else {
            0
        };
        if !message.truncated {
            let mut record = Record::from(syslog(&self.buffer[..message.length]));
            record.entry.source = message.source;
            if let Some(sender) = message.sender.filter(|s| s.pid > 0) {
                let known = self.describe(sender, None, lookup);
                record.entry.origin = Origin::Process(sender);
                record.entry.unit = known.unit;
                record.sender = Some(known.fields);
            }
            self.add(manager, record);
        }
        Some(message.length)
    }

    /// Takes at most one record, keeping the original attribution even if
    /// the sender exits before the rest of the packet is handled.
    pub fn read_native(
        &mut self,
        manager: &Units,
        socket: &OwnedFd,
        lookup: Lookup<'_>,
    ) -> Option<usize> {
        if let Some(mut packet) = self.pending.take() {
            let used = self.next_native(
                manager,
                &packet.data[packet.offset..],
                packet.sender,
                packet.source,
                &packet.known,
            );
            packet.offset += used;
            if packet.offset < packet.data.len() {
                self.pending = Some(packet);
            }
            return Some(used);
        }
        let message = sys::receive(socket, &mut self.buffer).ok()?;
        self.native_time = if let SourceTime::Socket(t) = message.source {
            t
        } else {
            0
        };
        let length = message.length;
        if !message.truncated {
            let sender = message.sender.filter(|s| s.pid > 0);
            let source = message.source;
            let known = sender
                .map(|sender| self.describe(sender, None, lookup))
                .unwrap_or_default();
            if message.descriptors.len() == 1 {
                if length == 0 {
                    if let Some(sender) = sender {
                        self.writer
                            .get_or_insert_with(|| Supervisor::new(false))
                            .pass(
                                message.descriptors.into_iter().next().unwrap(),
                                sender,
                                source,
                                known,
                            );
                    }
                }
            } else if message.descriptors.is_empty() {
                // Parse the first record in the receive buffer. Only a
                // multi-record datagram needs storage across turns.
                let buffer = std::mem::take(&mut self.buffer);
                let used = self.next_native(manager, &buffer[..length], sender, source, &known);
                if used < length {
                    self.pending = Some(Packet {
                        data: buffer[used..length].to_vec(),
                        offset: 0,
                        sender,
                        source,
                        known,
                    });
                }
                self.buffer = buffer;
                return Some(used);
            }
        }
        Some(length)
    }

    pub fn pending(&self) -> bool {
        self.pending.is_some()
    }

    fn next_native(
        &mut self,
        manager: &Units,
        data: &[u8],
        sender: Option<Sender>,
        source: SourceTime,
        known: &Description,
    ) -> usize {
        let Some((mut record, rest)) = native(data) else {
            return data.len();
        };
        record.entry.source = source;
        if let Some(sender) = sender {
            record.entry.origin = Origin::Process(sender);
            record.entry.unit = known.unit.clone();
            record.sender = Some(known.fields.clone());
        }
        self.add(manager, record);
        data.len() - rest.len()
    }
}

/// Output on its way to the journal, line by line.
pub struct Stream {
    pub socket: OwnedFd,
    /// The process it was made for.
    pub pid: Option<Pid>,
    lines: Lines,
    /// Credentials of the bytes still in `lines`, including at EOF.
    sender: Option<Sender>,
    /// Only PID 1's own service socketpairs have a fixed unit.
    fixed_unit: bool,
    /// How much of what came was handled.
    pub handled: u64,
    /// What was read and there is no room for yet.
    rest: Vec<u8>,
    unit: Option<Rc<str>>,
    /// What the lines of that sender say of it.
    known: Option<Rc<Fields>>,
    identifier: Option<Rc<str>>,
    priority: u8,
    facility: Option<u16>,
    prefixed: bool,
    /// The console is to have the lines as well.
    console: bool,
    /// The least important priority kept.
    most: u8,
    /// The lines read so far of a header that is still to come.
    header: Option<Vec<String>>,
    /// Those of the manager's own services need none.
    _place: Option<Place>,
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
            sender: None,
            handled: 0,
            rest: Vec::new(),
            fixed_unit: true,
            lines: Lines::default(),
            unit: Some(unit.as_str().into()),
            known: None,
            identifier: Some(identifier.into()),
            priority: exec.syslog_level,
            facility: Some(exec.syslog_facility),
            prefixed: exec.syslog_prefix,
            // The two streams of a process share a socket.
            console: [&exec.stdout, &exec.stderr].contains(&&unit::config::exec::Stream::Console),
            most: exec.log_level_max,
            header: None,
            _place: None,
        }
    }

    /// A connection to `/run/systemd/journal/stdout`, which says first what
    /// it is for.
    pub fn connected(socket: OwnedFd, sender: Sender, place: Place) -> Stream {
        Stream {
            socket,
            pid: Some(sender.pid),
            sender: Some(sender),
            handled: 0,
            rest: Vec::new(),
            fixed_unit: false,
            lines: Lines::default(),
            unit: None,
            known: None,
            identifier: None,
            priority: 6,
            facility: None,
            prefixed: false,
            console: false,
            most: 7,
            header: Some(Vec::new()),
            _place: Some(place),
        }
    }

    /// Reads what is there, up to a limit so that others get their turn.
    /// Returns whether more can come.
    pub fn read(&mut self, log: &mut Log, manager: &Units, lookup: Lookup<'_>) -> bool {
        let rest = std::mem::take(&mut self.rest);
        if !self.split(&rest, log, manager) {
            return false;
        }
        let mut buffer = [0; 16 << 10];
        for _ in 0..16 {
            if log.is_full() {
                break;
            }
            let message = match sys::receive(&self.socket, &mut buffer) {
                Ok(message) => message,
                Err(error) => return error.kind() == io::ErrorKind::WouldBlock,
            };
            if message.truncated {
                return false;
            }
            let sender = message.sender.filter(|s| s.pid > 0);
            if message.length == 0 || sender != self.sender {
                let mut valid = true;
                let mut lines = std::mem::take(&mut self.lines);
                lines.finish(|text| valid = self.line(text, log, manager));
                if !valid || message.length == 0 {
                    return false;
                }
                self.sender = sender;
            }
            let fixed = self.unit.as_deref().filter(|_| self.fixed_unit);
            if self.has_lines(&buffer[..message.length]) {
                let known = sender.map(|sender| log.describe(sender, fixed, lookup));
                if !self.fixed_unit {
                    self.unit = known.as_ref().and_then(|known| known.unit.clone());
                }
                self.known = known.map(|known| known.fields);
            }
            if !self.split(&buffer[..message.length], log, manager) {
                return false;
            }
        }
        true
    }

    /// Whether there is more than the header. That comes from who starts the
    /// program, in the process that only then becomes the program.
    fn has_lines(&self, bytes: &[u8]) -> bool {
        let left = self
            .header
            .as_ref()
            .map_or(0, |header| StreamHeader::LINES - header.len());
        bytes
            .split_inclusive(|byte| *byte == b'\n')
            .nth(left)
            .is_some()
    }

    pub fn unhandled(&self) -> u64 {
        self.rest.len() as u64
    }

    /// Hands over the lines of what was read, and keeps those that there is
    /// no room for. One read can hold more of them than the writer's queue.
    /// Returns whether they make sense.
    fn split(&mut self, bytes: &[u8], log: &mut Log, manager: &Units) -> bool {
        let mut lines = std::mem::take(&mut self.lines);
        let mut used = 0;
        for piece in bytes.split_inclusive(|byte| *byte == b'\n') {
            if log.is_full() {
                break;
            }
            used += piece.len();
            let mut valid = true;
            lines.push(piece, |text| {
                valid = valid && self.line(text, log, manager);
            });
            if !valid {
                return false;
            }
        }
        self.lines = lines;
        self.handled += used as u64;
        self.rest = bytes[used..].to_vec();
        true
    }

    /// Returns whether the line makes sense where it stands.
    fn line(&mut self, text: &[u8], log: &mut Log, manager: &Units) -> bool {
        if let Some(header) = &mut self.header {
            header.push(String::from_utf8_lossy(text).into_owned());
            if header.len() == StreamHeader::LINES {
                let Some(header) = StreamHeader::parse(header) else {
                    return false;
                };
                self.identifier = header.identifier.map(Rc::from);
                self.priority = header.priority;
                self.facility = header.facility;
                self.prefixed = header.prefixed;
                self.console = header.console;
                self.header = None;
            }
            return true;
        }
        let (own, text) = match self.prefixed {
            true => prefixed(text),
            false => (None, text),
        };
        let priority = own.map_or(self.priority, |n| (n & 7) as u8);
        if !text.is_empty() && priority <= self.most {
            let mut record = Record::from(Entry {
                clock: Default::default(),
                priority,
                unit: self.unit.clone(),
                identifier: self.identifier.clone(),
                origin: self.sender.map_or(Origin::Unknown, Origin::Process),
                facility: own.filter(|n| *n > 7).map(|n| n >> 3).or(self.facility),
                transport: Transport::Stdout,
                message: text.to_vec(),
                ..Default::default()
            });
            record.sender = self.known.clone();
            record.console = self.console;
            log.add(manager, record);
        }
        true
    }
}
