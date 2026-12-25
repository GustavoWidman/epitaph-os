//! The tables of descriptors, the files behind them, and the terminals, pipes
//! and the like behind those.

use alloc::{sync::Arc, vec::Vec};

use abi::Errno;
use handover::{
    parts::{self, Descriptor, Interests, Line, To},
    Record,
};
use vfs::{FdTable, OpenFile};

use super::shared::Shared;
use crate::{
    epoll::{
        record::{in_order, Watched},
        Epoll,
    },
    eventfd::EventFd,
    exec::HOST_PERSONALITY,
    inet::tcp::TcpSocket,
    kexec::{
        memory::{list_of, push},
        programs::refused,
    },
    mm::user::leave::Locate,
    namespace::Net,
    pidfd::{self, PidFd, Target},
    pipe::{
        self,
        record::{end_of, Ends},
        Pipe,
    },
    process::{survey, Process},
    sched::reschedule_if_needed,
    signalfd::SignalFd,
    terminal::{job, Terminal, TerminalFile},
    timerfd::TimerFd,
    unix::{
        self,
        record::{Numbers, Reached, Seen},
    },
};

/// What the files lead to.
struct Behind {
    terminals: Shared<Terminal>,
    pipes: Shared<Pipe>,
    eventfds: Shared<EventFd>,
    timerfds: Shared<TimerFd>,
    tcp_sockets: Shared<TcpSocket>,
    epolls: Shared<Epoll>,
    unix: Shared<unix::Socket>,
}

/// Adds all `tables` to `record`, with the files in them and the terminals of
/// those and of the `processes`, which it returns.
pub fn add(
    tables: &Shared<FdTable>,
    processes: &[Arc<Process>],
    locate: Locate<'_>,
    record: &mut Record,
) -> Result<Shared<Terminal>, Errno> {
    let all = tables.all();
    let (mut reached, mut seen) = (Reached::default(), Seen::default());
    for (_, file) in all.flat_map(|(_, table)| survey::open_files(table)) {
        reached.add(file, &mut seen)?;
    }
    drop(seen);
    let files = Shared::of(reached.files.into_iter())?;
    let unix = Shared::of(reached.sockets.into_iter())?;
    let behind = Behind::of(&files, unix, processes)?;
    behind.add(&files, processes, record)?;
    let pidfds = files.all().filter_map(|(_, file)| file.ops_as::<PidFd>());
    let pidfds = pidfds.map(|pidfd| pidfd.target().clone());
    let senders = unix::record::senders(behind.unix.all().map(|(_, socket)| socket))?;
    record.gone = pidfd::record::gone(pidfds.chain(senders.into_iter().map(Target::from)))?;
    for (number, file) in files.all() {
        push(
            &mut record.files,
            recorded(file, number, &mut *locate, &behind)?,
        )?;
    }
    for (number, table) in tables.all() {
        let mut descriptors = Vec::new();
        for (descriptor, file) in survey::open_files(table) {
            let descriptor = Descriptor {
                number: descriptor as u32,
                is_closed_by_exec: table.cloexec(descriptor)?,
                file: files.number_of(&file)?,
            };
            push(&mut descriptors, descriptor)?;
        }
        let table = parts::Descriptors {
            number,
            descriptors,
        };
        push(&mut record.descriptors, table)?;
    }
    Ok(behind.terminals)
}

impl Behind {
    fn of(
        files: &Shared<OpenFile>,
        unix: Shared<unix::Socket>,
        processes: &[Arc<Process>],
    ) -> Result<Self, Errno> {
        let all = || files.all().map(|(_, file)| file);
        let on_terminals = all().filter_map(|file| {
            let on_terminal = file.ops_as::<TerminalFile>()?;
            Some(on_terminal.terminal().clone())
        });
        let of_processes = processes.iter().filter_map(|process| job::of(process));
        Ok(Self {
            terminals: Shared::of(on_terminals.chain(of_processes))?,
            pipes: Shared::of(all().filter_map(|file| pipe::record::behind(file)))?,
            eventfds: Shared::of(all().filter_map(|file| file.ops_as()))?,
            timerfds: Shared::of(all().filter_map(|file| file.ops_as()))?,
            tcp_sockets: Shared::of(all().filter_map(|file| file.ops_as()))?,
            epolls: Shared::of(all().filter_map(|file| file.ops_as()))?,
            unix,
        })
    }

    /// Adds all to `record`, which `files` lead to.
    fn add(
        &self,
        files: &Shared<OpenFile>,
        processes: &[Arc<Process>],
        record: &mut Record,
    ) -> Result<(), Errno> {
        for (number, terminal) in self.terminals.all() {
            let recorded = terminal.recorded(number);
            let recorded =
                recorded.ok_or_else(|| refused(&"a terminal that is no serial line"))??;
            push(&mut record.terminals, recorded)?;
        }
        let mut ends = list_of(self.pipes.len())?;
        ends.resize(self.pipes.len(), Ends::default());
        for (_, file) in files.all() {
            if let Some(pipe) = pipe::record::behind(file) {
                ends[self.pipes.number_of(&pipe)? as usize - 1].add(file);
            }
        }
        for ((number, pipe), ends) in self.pipes.all().zip(ends) {
            let recorded = pipe.recorded(number, ends, &mut record.waiting)?;
            push(&mut record.pipes, recorded)?;
        }
        for (number, eventfd) in self.eventfds.all() {
            push(&mut record.eventfds, eventfd.recorded(number))?;
        }
        for (number, timerfd) in self.timerfds.all() {
            push(&mut record.timerfds, timerfd.recorded(number))?;
        }
        if self.tcp_sockets.len() != 0 {
            let places = Net::INITIAL.inet.tcp.places()?;
            for (number, socket) in self.tcp_sockets.all() {
                push(&mut record.tcp_sockets, socket.recorded(number, &places)?)?;
                reschedule_if_needed();
            }
        }
        for (number, epoll) in self.epolls.all() {
            push(&mut record.epolls, epoll.recorded(number))?;
            add_interests(number, epoll, files, processes, &mut record.interests)?;
        }
        unix::record::add(&Numbers::of(files, &self.unix)?, record)
    }
}

/// Adds what the epoll with this `number` watches, which is in `files`.
fn add_interests(
    number: u32,
    epoll: &Epoll,
    files: &Shared<OpenFile>,
    processes: &[Arc<Process>],
    sections: &mut Vec<Interests>,
) -> Result<(), Errno> {
    let known = |file: &Arc<OpenFile>| {
        let number = files.number_of(file);
        number.map_err(|_| refused(&"an epoll watches a file that no descriptor leads to"))
    };
    // A signalfd calls for the signals of whoever added it.
    let signals_of = |watched: &Watched| {
        let mut processes = processes
            .iter()
            .filter(|_| watched.file.is_ops::<SignalFd>());
        let whose = processes.find(|process| watched.hears(process.signal_head()));
        whose.map_or(0, |process| process.pid())
    };
    let all = in_order(epoll.watched()?, known, signals_of)?;
    for some in all.chunks(Interests::MOST) {
        let mut interests = list_of(some.len())?;
        interests.extend_from_slice(some);
        let section = Interests {
            epoll: number,
            interests,
        };
        push(sections, section)?;
    }
    Ok(())
}

fn recorded(
    file: &OpenFile,
    number: u32,
    locate: Locate<'_>,
    behind: &Behind,
) -> Result<parts::File, Errno> {
    let to = if let Some(on_terminal) = file.ops_as::<TerminalFile>() {
        let path = file.path();
        let path = path.ok_or_else(|| refused(&"a terminal without a name"))?;
        To::Line(Line {
            place: locate(path)?,
            terminal: behind.terminals.number_of(on_terminal.terminal())?,
            outlives_hangup: on_terminal.outlives_hangup(),
        })
    } else if file.path().is_some() {
        return Err(refused(&"a file with a name that is no terminal"));
    } else if let Some(pipe) = pipe::record::behind(file) {
        let end = end_of(file, behind.pipes.number_of(&pipe)?);
        To::Pipe(end.ok_or(Errno::EAGAIN)?)
    } else if let Some(eventfd) = file.ops_as::<EventFd>() {
        To::EventFd(behind.eventfds.number_of(&eventfd)?)
    } else if let Some(timerfd) = file.ops_as::<TimerFd>() {
        To::TimerFd(behind.timerfds.number_of(&timerfd)?)
    } else if let Some(signals) = file.ops_as::<SignalFd>() {
        To::Signals(signals.mask())
    } else if let Some(socket) = file.ops_as::<TcpSocket>() {
        To::TcpSocket(behind.tcp_sockets.number_of(&socket)?)
    } else if let Some(epoll) = file.ops_as::<Epoll>() {
        To::Epoll(behind.epolls.number_of(&epoll)?)
    } else if let Some(pidfd) = file.ops_as::<PidFd>() {
        To::PidFd(pidfd.serial())
    } else if let Some(socket) = file.ops_as::<unix::Socket>() {
        To::Unix(behind.unix.number_of(&socket)?)
    } else {
        return Err(refused(&"a file of a kind that has no place in a record"));
    };
    Ok(parts::File {
        number,
        flags: file.flags().encode(HOST_PERSONALITY),
        notice: None,
        to,
    })
}
