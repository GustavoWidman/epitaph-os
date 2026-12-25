//! The tables of descriptors, the files behind them, and the terminals, pipes
//! and the like behind those.

use alloc::{sync::Arc, vec::Vec};

use abi::OpenFlags;
use handover::{
    parts::{self, Line, To, UnixSocket},
    section::Section,
    Error, Record,
};
use vfs::{Dev, FdTable, FileOps, OpenFile, PollHead};

use super::{of, wrong, Made, Numbered};
use crate::{
    epoll::Epoll,
    eventfd::EventFd,
    exec::HOST_PERSONALITY,
    fs::places,
    inet::tcp::{record::take_ports, TcpSocket},
    pidfd::record::Targets,
    pipe::Pipe,
    poll::Head,
    process::{limits::RLIMIT_NOFILE, Pid, Process},
    sched::reschedule_if_needed,
    signalfd::SignalFd,
    terminal::{console, Terminal, TerminalFile},
    timerfd::TimerFd,
    unix,
};

/// The terminals of a record.
pub struct Terminals(Numbered<Arc<Terminal>>);

impl Terminals {
    /// This kernel finds the lines out of the machine anew. The record has the
    /// device number of each.
    pub fn of(record: &Record) -> Made<Terminals> {
        let line = |left: &parts::Terminal| {
            let terminal = console::line(Dev::decode(left.device));
            terminal.ok_or(wrong("a line that is not there"))
        };
        Numbered::of(&record.terminals, |left| left.number, line).map(Terminals)
    }

    pub fn get(&self, number: u32) -> Made<Arc<Terminal>> {
        self.0.get(number)
    }

    /// Gives each the state that it had.
    pub fn go_on(&self, record: &Record) -> Made<()> {
        for ((_, terminal), left) in self.0 .0.iter().zip(&record.terminals) {
            terminal.go_on_as(left).map_err(wrong)?;
        }
        Ok(())
    }
}

/// The open files of a record.
pub struct Files {
    pub all: Numbered<Arc<OpenFile>>,
    /// Those that do not run yet.
    pub timers: Vec<Arc<TimerFd>>,
    /// Those that watch nothing yet.
    pub epolls: Numbered<Arc<Epoll>>,
    /// Those that have no messages yet.
    unix: Numbered<Arc<unix::Socket>>,
}

impl Files {
    /// Gives the sockets their messages, in which there may be any file.
    pub fn fill(&self, record: &Record, targets: &Targets) -> Made<()> {
        let socket = |number| self.unix.get(number);
        unix::record::fill(record, socket, |number| self.all.get(number), targets)
    }

    /// Has the epolls watch what they did. That may be any file, another epoll
    /// among them, and the signals of one of the `processes`, which are in the
    /// order of their ids.
    pub fn watch(&self, record: &Record, processes: &[Arc<Process>]) -> Made<()> {
        for parts::Interests { epoll, interests } in &record.interests {
            let epoll = self.epolls.get(*epoll)?;
            for left in interests {
                let file = self.all.get(left.file)?;
                let head = if file.is_ops::<SignalFd>() {
                    signals_of(left.signals_of, processes)
                } else {
                    let head = file.poll_head();
                    head.ok_or(wrong("a file that nobody can wait for"))?
                };
                epoll.go_on_with(left, &file, head).map_err(wrong)?;
                reschedule_if_needed();
            }
        }
        Ok(())
    }
}

/// What calls for the signals of process `pid`, or never if that is gone.
fn signals_of(pid: Pid, processes: &[Arc<Process>]) -> Arc<dyn PollHead> {
    match processes.binary_search_by_key(&pid, |process| process.pid()) {
        Ok(at) => processes[at].signal_head().clone(),
        Err(_) => Arc::new(Head::new()),
    }
}

/// The open files of `record`, those with a name each at its place `among`
/// those that came along.
pub fn open(
    record: &Record,
    terminals: &Terminals,
    targets: &Targets,
    among: &mut places::Arrived,
) -> Result<Files, Error> {
    let behind = Behind::of(record, targets)?;
    let all = Numbered::of(
        &record.files,
        |left| left.number,
        |left| opened(left, terminals, targets, &behind, among),
    );
    let timers = behind.timerfds.0.into_iter().map(|(_, timer)| timer);
    Ok(Files {
        all: all.map_err(of("file"))?,
        timers: timers.collect(),
        epolls: behind.epolls,
        unix: behind.unix,
    })
}

/// The table `left`, whose descriptors name some of `files`.
pub fn table(left: &parts::Descriptors, files: &Numbered<Arc<OpenFile>>) -> Made<FdTable> {
    // The limit may be below a descriptor that was open before it.
    let table = FdTable::new(u32::MAX);
    for descriptor in &left.descriptors {
        // Without `..`, as whoever adds a field has to see to it here.
        let parts::Descriptor {
            number,
            is_closed_by_exec,
            file,
        } = *descriptor;
        let number = i32::try_from(number).map_err(|_| wrong("no such descriptor"))?;
        table
            .insert_at(number, files.get(file)?, is_closed_by_exec)
            .map_err(|_| wrong("no place for a descriptor"))?;
    }
    Ok(table)
}

/// Gives `table` the limit of `process`, which has it.
pub fn set_limit(table: &FdTable, process: &parts::Process) {
    let [limit, _] = process.limits[RLIMIT_NOFILE];
    table.set_limit(u32::try_from(limit).unwrap_or(u32::MAX));
}

/// What the files lead to.
struct Behind {
    pipes: Numbered<Arc<Pipe>>,
    eventfds: Numbered<Arc<EventFd>>,
    timerfds: Numbered<Arc<TimerFd>>,
    tcp_sockets: Numbered<Arc<TcpSocket>>,
    epolls: Numbered<Arc<Epoll>>,
    unix: Numbered<Arc<unix::Socket>>,
}

impl Behind {
    fn of(record: &Record, targets: &Targets) -> Result<Self, Error> {
        let pipes = Numbered::of(
            &record.pipes,
            |left| left.number,
            |left| Pipe::arrived(left, record),
        );
        let eventfds = Numbered::of(
            &record.eventfds,
            |left| left.number,
            |left| Ok(EventFd::arrived(left)),
        );
        let timerfds = Numbered::of(&record.timerfds, |left| left.number, TimerFd::arrived);
        let sockets = &record.tcp_sockets;
        let tcp_sockets = Numbered::of(sockets, |left| left.number, TcpSocket::arrived);
        let tcp_sockets = tcp_sockets.and_then(|made| {
            let made_ones = made.0.iter().map(|(_, socket)| socket);
            take_ports(sockets.iter().zip(made_ones))?;
            Ok(made)
        });
        let epolls = Numbered::of(
            &record.epolls,
            |left| left.number,
            |left| Ok(Epoll::arrived(left)),
        );
        Ok(Self {
            tcp_sockets: tcp_sockets.map_err(of("tcp socket"))?,
            pipes: pipes.map_err(of("pipe"))?,
            eventfds: eventfds.map_err(of("eventfd"))?,
            timerfds: timerfds.map_err(of("timerfd"))?,
            epolls: epolls.map_err(of("epoll"))?,
            unix: unix_sockets(record, targets).map_err(of(UnixSocket::NAME))?,
        })
    }
}

/// The UNIX sockets, which lead to each other.
fn unix_sockets(record: &Record, targets: &Targets) -> Made<Numbered<Arc<unix::Socket>>> {
    let all = Numbered::of(
        &record.unix_sockets,
        |left| left.number,
        unix::Socket::arrived,
    )?;
    for ((_, socket), left) in all.0.iter().zip(&record.unix_sockets) {
        socket.go_on_as(left, |number| all.get(number), targets)?;
        reschedule_if_needed();
    }
    Ok(all)
}

fn opened(
    left: &parts::File,
    terminals: &Terminals,
    targets: &Targets,
    behind: &Behind,
    among: &mut places::Arrived,
) -> Made<Arc<OpenFile>> {
    // Without `..`, as whoever adds a field has to see to it here.
    let parts::File {
        number: _,
        flags,
        notice: _,
        to,
    } = left;
    let flags = OpenFlags::decode(HOST_PERSONALITY, *flags);
    let ops: Arc<dyn FileOps> = match to {
        To::Line(line) => return on_line(line, flags, terminals, among),
        To::Pipe(end) => behind.pipes.get(end.pipe)?.end_again(end, flags)?,
        To::EventFd(number) => behind.eventfds.get(*number)?,
        To::TimerFd(number) => behind.timerfds.get(*number)?,
        To::Signals(mask) => SignalFd::new(*mask),
        To::TcpSocket(number) => behind.tcp_sockets.get(*number)?,
        To::Epoll(number) => behind.epolls.get(*number)?,
        To::PidFd(serial) => targets.pidfd(*serial)?,
        To::Unix(number) => behind.unix.get(*number)?,
        To::Node(_) => return Err(wrong("a file that is no terminal")),
    };
    OpenFile::anonymous(ops, flags).map_err(|_| wrong("one that does not open"))
}

fn on_line(
    left: &Line,
    flags: OpenFlags,
    terminals: &Terminals,
    among: &mut places::Arrived,
) -> Made<Arc<OpenFile>> {
    let Line {
        place,
        terminal,
        outlives_hangup,
    } = left;
    let on_terminal = TerminalFile::arrived(terminals.get(*terminal)?, *outlives_hangup);
    let file = OpenFile::arrived(among.path(place)?, Arc::new(on_terminal), flags);
    file.map_err(|_| wrong("one that does not open"))
}
