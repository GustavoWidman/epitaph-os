//! What all threads of a process share, but for its memory and its files.

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use abi::{Errno, KernelSigaction, Rlimit, Signal};
use handover::parts;

use super::{thread::used, Families, Numbers, UserNamespaces};
use crate::{
    kexec::{memory::list_of, programs::refused},
    mm::PAGE_SIZE,
    process::{
        cred::Login,
        signal,
        trace::access::Exception,
        usage::{Events, Faults, Io, Usage},
        Controls, Family, Group, Life, Notice, Process, SignalHandlers, State, NSIG,
    },
    sched::{Split, Switches},
};

/// `process`, whose place among its relatives `families` has.
pub fn recorded(
    process: &Process,
    numbers: &Numbers,
    families: &Families,
    namespaces: &mut UserNamespaces,
) -> Result<parts::Process, Errno> {
    // Without `..`, as whoever adds a field has to see to it here.
    let Process {
        pid,
        started,
        group,
        family,
        personality: _,
        rlimits,
        signal_handlers: _,
        pending,
        controls,
        execs: _,
        oom,
        // They have functions of their own.
        timers: _,
        alarm: _,
        account: _,
        controlling,
        state,
        autoreap,
        serial,
        // The caller has them.
        threads: _,
        is_native,
        // The survey found none.
        membership,
        helpers: _,
        workers,
        pollers: _,
        // `Families` has looked.
        mother: _,
        // It is the first process that is.
        spared: _,
        own_ppid: _,
        // What follows from the rest, and from those of the thread.
        identity: _,
        holds_numbers: _,
        // The next kernel finds out anew.
        comes_to_gate: _,
        cred: _,
        counted: _,
        // `first_of` has these.
        last_comm: _,
        last_guard: _,
        last_login: _,
        // For those that wait for something.
        continues: _,
        child_events: _,
        child_head: _,
        resumed: _,
        thread_exited: _,
        signal_head: _,
        tellers: _,
        reaped: _,
        ended: _,
    } = process;
    let Controls {
        death_signal,
        subreaper,
        exception,
        dumped,
    } = controls;
    // At one for a ring that all have closed, which no line is about.
    if workers.get().is_some_and(|workers| workers.are_at_work()) {
        return Err(refused(&"an io_uring with a request that is not over"));
    }
    let Group { pgid, sid } = *group.lock();
    let [virtual_timer, prof_timer] = process.recorded_cpu_timers();
    let timers = [process.recorded_alarm(), virtual_timer, prof_timer];
    let usage = process.usage();
    let children = process.children_usage();
    let ended = process.with_threads(|threads| {
        let threads = threads.iter().filter_map(|task| Some((task, task.user()?)));
        threads.fold(usage, |left, (task, thread)| {
            without(&left, &used(task, thread))
        })
    });
    let Born {
        parent,
        exit_signal,
        parent_programs,
    } = born(&family.lock());
    let Now {
        life,
        news,
        stops,
        last_stop,
        is_randomized,
    } = now(&state.lock())?;
    let (terminal, left) = controlling.lock().recorded();
    let mm = process.memory();
    Ok(parts::Process {
        pid: *pid,
        namespace: numbers.views.number_of_pids(process.pid_ns())?,
        parent,
        place: families.place_of(*pid),
        mother: families.mother_of(process),
        exit_signal,
        parent_programs,
        leaves_no_zombie: *autoreap,
        group: pgid,
        session: sid,
        life,
        news,
        stops,
        last_stop,
        space: mm.map_or(Ok(0), |mm| numbers.spaces.number_of(&mm))?,
        credentials: numbers.credentials.number_of(&process.cred())?,
        handlers: numbers.handlers.number_of(&process.signal_handlers())?,
        machine: process.personality().elf_machine(),
        is_native: is_native.load(Ordering::Relaxed),
        started: started.as_nanos(),
        terminal: terminal.map_or(Ok(0), |at| numbers.terminals.number_of(&at))?,
        hung_up: left.map(|Group { pgid, sid }| [pgid, sid]),
        limits: rlimits
            .all()
            .map(|Rlimit { rlim_cur, rlim_max }| [rlim_cur, rlim_max]),
        // After the timers.
        pending: signal::recorded(pending, |pending| pending, &numbers.sent)?,
        timers,
        next_timer: process.next_timer(),
        death_signal: death_signal.load(Ordering::Relaxed),
        tracer: tracer(exception.lock().as_ref()),
        is_subreaper: subreaper.load(Ordering::Relaxed),
        oom_score_adj: oom.recorded(),
        is_randomized,
        programs_run: process.execs(),
        ended: recorded_usage(&ended),
        children: recorded_usage(&children),
        most_resident: [usage, children].map(|usage| usage.most_resident * PAGE_SIZE as u64),
        first: first_of(process, namespaces)?,
        serial: serial.load(Ordering::Relaxed),
        dump: dumped.recorded(),
        control_group: membership.group(),
    })
}

/// Whom it is of.
struct Born {
    parent: i32,
    exit_signal: u32,
    parent_programs: u64,
}

fn born(family: &Family) -> Born {
    // Without `..`, as whoever adds a field has to see to it here.
    let Family {
        parent,
        exit_signal,
        parent_execs,
        // Each of them says so.
        children: _,
        // The survey found none, neither those that run nor those that ended.
        tracees: _,
        // It has ended.
        closed: _,
    } = family;
    Born {
        parent: parent.upgrade().map_or(0, |parent| parent.pid()),
        exit_signal: exit_signal.map_or(0, |signal| signal.0),
        parent_programs: *parent_execs,
    }
}

/// What is left of the first thread, once it has ended.
fn first_of(
    process: &Process,
    namespaces: &mut UserNamespaces,
) -> Result<Option<parts::First>, Errno> {
    if process.thread(process.pid()).is_some() {
        return Ok(None);
    }
    let guard = process.last_guard.lock().clone();
    let Login { uid, session } = *process.last_login.lock();
    Ok(Some(parts::First {
        name: *process.last_comm.lock(),
        login: [uid, session],
        guard: guard.map(|ns| namespaces.number_of(&ns)).transpose()?,
    }))
}

struct Now {
    life: parts::Life,
    news: parts::News,
    stops: u64,
    last_stop: u32,
    is_randomized: bool,
}

fn now(state: &State) -> Result<Now, Errno> {
    // Without `..`, as whoever adds a field has to see to it here.
    let State {
        life,
        notice,
        stops,
        last_stop,
        randomized,
        // Whoever ends like that is gone, and the freeze waited for it.
        alone: _,
        // Everybody stands still, as `signal::finish_stop` said.
        to_stop: _,
        // The survey found none.
        tracer: _,
        lingering: _,
        over: _,
        hurried: _,
        dump_writer: _,
        dump: _,
    } = state;
    Ok(Now {
        life: match life {
            Life::Running => parts::Life::Runs,
            // Somebody killed it since it came to rest.
            Life::Exiting(_) => return Err(Errno::EBUSY),
            Life::Stopped(signal) => parts::Life::Stopped(signal.0),
            Life::Zombie(status) => parts::Life::Ended(status.wait_status()),
        },
        news: match notice {
            None => parts::News::Nothing,
            Some(Notice::Stopped(signal)) => parts::News::Stopped(signal.0),
            Some(Notice::Continued) => parts::News::Continued,
        },
        stops: *stops,
        last_stop: last_stop.0,
        is_randomized: *randomized,
    })
}

fn tracer(exception: Option<&Exception>) -> i32 {
    match exception {
        None => 0,
        Some(Exception::Anyone) => -1,
        Some(Exception::Process(process)) => process.upgrade().map_or(0, |process| process.pid()),
    }
}

/// Those that are not as a program finds them that changed none.
pub fn handlers(actions: &SignalHandlers) -> Result<Vec<parts::Handler>, Errno> {
    let mut handlers = list_of(NSIG)?;
    handlers.extend((1..=NSIG as u32).filter_map(|signal| {
        let KernelSigaction {
            sa_handler: function,
            sa_flags: flags,
            sa_restorer: restorer,
            sa_mask: mask,
        } = actions.action(Signal(signal));
        let is_changed = [function, flags, restorer, mask] != [0; 4];
        is_changed.then_some(parts::Handler {
            signal,
            function,
            flags,
            restorer,
            mask,
        })
    }));
    Ok(handlers)
}

/// What is left of `all` without what one thread used, its `own`. That of all
/// of them and of those that ended add up to what the process was shown.
fn without(all: &Usage, own: &Usage) -> Usage {
    let mut ended = *all;
    let less = |all: &mut u64, own: u64| *all = all.saturating_sub(own);
    less(&mut ended.time.user, own.time.user);
    less(&mut ended.time.system, own.time.system);
    let (events, own) = (&mut ended.events, &own.events);
    less(&mut events.faults.minor, own.faults.minor);
    less(&mut events.faults.major, own.faults.major);
    less(&mut events.switches.voluntary, own.switches.voluntary);
    less(&mut events.switches.involuntary, own.switches.involuntary);
    let (io, own) = (&mut events.io, &own.io);
    less(&mut io.disk_read, own.disk_read);
    less(&mut io.disk_written, own.disk_written);
    less(&mut io.cancelled, own.cancelled);
    less(&mut io.read, own.read);
    less(&mut io.written, own.written);
    less(&mut io.reads, own.reads);
    less(&mut io.writes, own.writes);
    ended
}

pub fn recorded_usage(usage: &Usage) -> parts::Usage {
    // Without `..`, as whoever adds a field has to see to it here.
    let Usage {
        time: Split { user, system },
        events:
            Events {
                faults: Faults { minor, major },
                switches:
                    Switches {
                        voluntary,
                        involuntary,
                    },
                io:
                    Io {
                        disk_read,
                        disk_written,
                        cancelled,
                        read,
                        written,
                        reads,
                        writes,
                    },
            },
        // The process has it.
        most_resident: _,
    } = *usage;
    parts::Usage {
        time: [user, system],
        faults: [minor, major],
        switches: [voluntary, involuntary],
        io: [
            read,
            written,
            reads,
            writes,
            disk_read,
            disk_written,
            cancelled,
        ],
    }
}
