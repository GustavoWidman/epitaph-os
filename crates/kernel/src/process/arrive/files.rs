//! The tables of descriptors, the files behind them, and the terminals, pipes
//! and the like behind those.

use alloc::{sync::Arc, vec::Vec};

use abi::OpenFlags;
use handover::{
    parts::{self, Line, To},
    Error, Record,
};
use vfs::{Dev, FdTable, FileOps, OpenFile};

use super::{of, wrong, Made, Numbered};
use crate::{
    eventfd::EventFd,
    exec::HOST_PERSONALITY,
    fs::places,
    inet::tcp::{record::take_ports, TcpSocket},
    pipe::Pipe,
    process::limits::RLIMIT_NOFILE,
    signalfd::SignalFd,
    terminal::{console, Terminal, TerminalFile},
    timerfd::TimerFd,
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
}

/// The open files of `record`, those with a name each at its place `among`
/// those that came along.
pub fn open(
    record: &Record,
    terminals: &Terminals,
    among: &mut places::Arrived,
) -> Result<Files, Error> {
    let behind = Behind::of(record)?;
    let all = Numbered::of(
        &record.files,
        |left| left.number,
        |left| opened(left, terminals, &behind, among),
    );
    let timers = behind.timerfds.0.into_iter().map(|(_, timer)| timer);
    Ok(Files {
        all: all.map_err(of("file"))?,
        timers: timers.collect(),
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
}

impl Behind {
    fn of(record: &Record) -> Result<Self, Error> {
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
        Ok(Self {
            tcp_sockets: tcp_sockets.map_err(of("tcp socket"))?,
            pipes: pipes.map_err(of("pipe"))?,
            eventfds: eventfds.map_err(of("eventfd"))?,
            timerfds: timerfds.map_err(of("timerfd"))?,
        })
    }
}

fn opened(
    left: &parts::File,
    terminals: &Terminals,
    behind: &Behind,
    among: &mut places::Arrived,
) -> Made<Arc<OpenFile>> {
    // Without `..`, as whoever adds a field has to see to it here.
    let parts::File {
        number: _,
        flags,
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
