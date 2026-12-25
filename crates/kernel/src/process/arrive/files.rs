//! The tables of descriptors, the files behind them, and the terminals, pipes
//! and the like behind those.

use alloc::{sync::Arc, vec::Vec};

use ::cred::Cred;
use abi::{OpenFlags, AT_FDCWD};
use handover::{
    parts::{self, Line, To},
    Error, Record,
};
use vfs::{Caller, Dev, FdTable, FileOps, FsContext, OpenFile, Vfs};

use super::{of, wrong, Made, Numbered};
use crate::{
    eventfd::EventFd,
    exec::HOST_PERSONALITY,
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

/// The open files of `record` in the tree `vfs`.
pub fn open(record: &Record, terminals: &Terminals, vfs: &Vfs) -> Result<Files, Error> {
    let behind = Behind::of(record)?;
    // Somebody had them open, whatever that one may open as who it is.
    let caller = Caller {
        fs: &FsContext::new(vfs.root()),
        files: &FdTable::new(0),
        cred: &Arc::new(Cred::root()),
    };
    let all = Numbered::of(
        &record.files,
        |left| left.number,
        |left| opened(left, terminals, &behind, vfs, &caller),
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
        Ok(Self {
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
    vfs: &Vfs,
    caller: &Caller<'_>,
) -> Made<Arc<OpenFile>> {
    // Without `..`, as whoever adds a field has to see to it here.
    let parts::File {
        number: _,
        flags,
        to,
    } = left;
    let flags = OpenFlags::decode(HOST_PERSONALITY, *flags);
    let ops: Arc<dyn FileOps> = match to {
        To::Line(line) => return on_line(line, flags, terminals, vfs, caller),
        To::Pipe(end) => behind.pipes.get(end.pipe)?.end_again(end, flags)?,
        To::EventFd(number) => behind.eventfds.get(*number)?,
        To::TimerFd(number) => behind.timerfds.get(*number)?,
        To::Signals(mask) => SignalFd::new(*mask),
    };
    OpenFile::anonymous(ops, flags).map_err(|_| wrong("one that does not open"))
}

fn on_line(
    left: &Line,
    flags: OpenFlags,
    terminals: &Terminals,
    vfs: &Vfs,
    caller: &Caller<'_>,
) -> Made<Arc<OpenFile>> {
    let Line { name, terminal } = left;
    let flags = flags | OpenFlags::O_NOCTTY;
    let file = vfs.open(caller, AT_FDCWD, &name.0, flags, 0);
    let file = file.map_err(|_| wrong("one that does not open"))?;
    let on_terminal = file.ops_as::<TerminalFile>();
    let own = on_terminal.as_deref().map(TerminalFile::terminal);
    match own {
        Some(own) if Arc::ptr_eq(own, &terminals.get(*terminal)?) => Ok(file),
        _ => Err(wrong("one that is on another terminal")),
    }
}
