//! What all threads of a process share, but for its memory and its files.

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use abi::{Errno, KernelSigaction, Rlimit, Signal};
use handover::parts;

use super::files::Descriptors;
use crate::{
    kexec::memory::list_of,
    mm::PAGE_SIZE,
    process::{
        signal,
        trace::access::Exception,
        usage::{Events, Faults, Io, Usage},
        Controls, Family, Group, Process, SignalHandlers, State, Thread, NSIG,
    },
    sched::{Split, Switches, Task},
};

/// The process of `task`, which is `thread`. `has` are its descriptors.
pub fn recorded(task: &Task, thread: &Thread, has: Descriptors) -> Result<parts::Process, Errno> {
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
        alarm: _,
        account: _,
        // `Descriptors` has it.
        controlling: _,
        state,
        // The caller has them.
        threads: _,
        // The survey found none.
        is_native: _,
        timers: _,
        membership: _,
        helpers: _,
        workers: _,
        pollers: _,
        // Of the first process they are always the same.
        autoreap: _,
        spared: _,
        own_ppid: _,
        mother: _,
        // What follows from the rest, and from those of the thread.
        identity: _,
        holds_numbers: _,
        cred: _,
        counted: _,
        serial: _,
        // For the time after the end, and for those that wait for something.
        last_comm: _,
        last_guard: _,
        last_login: _,
        continues: _,
        child_events: _,
        child_head: _,
        resumed: _,
        thread_exited: _,
        signal_head: _,
        tellers: _,
        reaped: _,
        ended: _,
    } = &**thread.process();
    let process = thread.process();
    let Controls {
        death_signal,
        subreaper,
        exception,
        // For the time after the end.
        dumped: _,
    } = controls;
    let Group { pgid, sid } = *group.lock();
    let [virtual_timer, prof_timer] = process.recorded_cpu_timers();
    let timers = [process.recorded_alarm(), virtual_timer, prof_timer];
    let own = thread.usage(task);
    let usage = process.usage();
    let children = process.children_usage();
    Ok(parts::Process {
        pid: *pid,
        parent: parent_of(&family.lock()),
        group: pgid,
        session: sid,
        space: super::SPACE,
        machine: process.personality().elf_machine(),
        started: started.as_nanos(),
        terminal: has.terminal,
        limits: rlimits
            .all()
            .map(|Rlimit { rlim_cur, rlim_max }| [rlim_cur, rlim_max]),
        handlers: handlers(&process.signal_handlers())?,
        // After the timers.
        pending: signal::recorded(pending, |pending| pending)?,
        timers,
        death_signal: death_signal.load(Ordering::Relaxed),
        tracer: tracer(exception.lock().as_ref()),
        is_subreaper: subreaper.load(Ordering::Relaxed),
        oom_score_adj: oom.recorded(),
        is_randomized: is_randomized(&state.lock()),
        programs_run: process.execs(),
        ended: recorded_usage(&ended(&usage, &own)),
        children: recorded_usage(&children),
        most_resident: [usage, children].map(|usage| usage.most_resident * PAGE_SIZE as u64),
        descriptors: has.all,
    })
}

fn parent_of(family: &Family) -> i32 {
    // Without `..`, as whoever adds a field has to see to it here.
    let Family {
        parent,
        // What the parent hears. The first process has none.
        exit_signal: _,
        parent_execs: _,
        // The survey found no other process.
        children: _,
        tracees: _,
        closed: _,
    } = family;
    parent.upgrade().map_or(0, |parent| parent.pid())
}

fn is_randomized(state: &State) -> bool {
    // Without `..`, as whoever adds a field has to see to it here.
    let State {
        randomized,
        // It runs, says the survey, and nobody has to hear of the time before.
        life: _,
        notice: _,
        alone: _,
        stops: _,
        last_stop: _,
        tracer: _,
        lingering: _,
        over: _,
        hurried: _,
        dump_writer: _,
        dump: _,
    } = state;
    *randomized
}

fn tracer(exception: Option<&Exception>) -> i32 {
    match exception {
        None => 0,
        Some(Exception::Anyone) => -1,
        Some(Exception::Process(process)) => process.upgrade().map_or(0, |process| process.pid()),
    }
}

/// Those that are not as a program finds them that changed none.
fn handlers(actions: &SignalHandlers) -> Result<Vec<parts::Handler>, Errno> {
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

/// What the threads that ended used: what the whole process did, without
/// that of the `own` one, the last there is. The two add up to what the
/// process was shown.
fn ended(all: &Usage, own: &Usage) -> Usage {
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
