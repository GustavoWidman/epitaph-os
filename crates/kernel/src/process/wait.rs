//! `wait4` and `waitid`: a parent collects the end, stop or continue of a
//! child, and a tracer those of the threads it traces.

use alloc::sync::Arc;
use core::hint::spin_loop;

use abi::{Errno, Signal};

use super::{
    current, exit, parent_thread, release, signal,
    trace::{self, Report},
    usage::Usage,
    ExitStatus, Family, Life, Notice, Pid, Process, Thread,
};
use crate::sched::Task;

/// Which children a wait looks at.
#[derive(Clone)]
pub enum Selector {
    Any,
    Pid(Pid),
    Group(Pid),
    /// This one, whoever else its pid comes to name.
    Process(Arc<Process>),
}

impl Selector {
    fn matches(&self, child: &Arc<Process>) -> bool {
        match *self {
            Selector::Any => true,
            Selector::Pid(pid) => child.pid == pid,
            Selector::Group(pgid) => child.group().pgid == pgid,
            Selector::Process(ref process) => Arc::ptr_eq(process, child),
        }
    }

    /// Whether a wait for `thread`, which the caller traces, is meant.
    fn matches_thread(&self, thread: &Thread) -> bool {
        match *self {
            Selector::Pid(pid) => thread.tid() == pid,
            Selector::Process(_) if thread.tid() != thread.process().pid() => false,
            _ => self.matches(thread.process()),
        }
    }
}

/// What a wait reports, and whether it may block.
#[derive(Clone, Copy, Debug, Default)]
pub struct WaitOptions {
    pub exited: bool,
    pub stopped: bool,
    pub continued: bool,
    pub nohang: bool,
    /// Leave the child as it is, so another wait reports it again.
    pub nowait: bool,
    /// Only children and tracees of the calling thread, not of the others
    /// of its process.
    pub own: bool,
    /// Children with any exit signal. Without it those with `SIGCHLD`, or
    /// with `clones` all others.
    pub all: bool,
    pub clones: bool,
}

/// What happened to a child.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Exited(ExitStatus),
    Stopped(Signal),
    Continued,
    /// A tracee stands still, and [`ptrace::Stop::code`] says why.
    Trapped(u32),
}

#[derive(Clone, Copy, Debug)]
pub struct Waited {
    /// The child, as the caller knows it.
    pub pid: Pid,
    pub uid: u32,
    pub event: Event,
    /// What the child used, and the children it waited for.
    pub usage: Usage,
}

/// Waits for a child `selector` names to do something `options` asks
/// about, and reaps it if it ended. `Ok(None)` with `nohang` when none has
/// yet; `ECHILD` when no child matches.
pub fn wait(selector: Selector, options: WaitOptions) -> Result<Option<Waited>, Errno> {
    let current = current();
    let process = current.process();
    let outcome = signal::wait(
        &process.child_events,
        None,
        signal::Restart::Sys,
        || match scan(current.task(), &selector, options) {
            Err(err) => Some(Err(err)),
            Ok(Some(waited)) => Some(Ok(Some(waited))),
            Ok(None) if options.nohang => Some(Ok(None)),
            Ok(None) => None,
        },
    )?;
    outcome.expect("a wait without a deadline ends with a result")
}

/// What a wait found.
enum Found {
    Child(Arc<Process>),
    Tracee(Arc<Task>),
    /// A tracee whose end the wait takes.
    Ended(Arc<Task>, Remains),
}

/// What is left of a tracee whose end its tracer took.
enum Remains {
    Thread,
    /// A process that is the tracer's child as well.
    Child,
    /// A process whose parent hears of the end only now.
    Orphan,
}

/// Looks through the tracees and the children until all it sees of an end is
/// there: whoever hears of one from a wait has its signal pending.
fn scan(
    caller: &Arc<Task>,
    selector: &Selector,
    options: WaitOptions,
) -> Result<Option<Waited>, Errno> {
    let thread = caller.user().expect("a user task waits");
    let process = thread.process();
    let (found, event) = loop {
        match scan_once(process, caller, selector, options) {
            Scanned::Event(found, event) => break (found, event),
            Scanned::Nothing => return Err(Errno::ECHILD),
            Scanned::Quiet => return Ok(None),
            // The teller runs on another CPU and does not sleep. It may need
            // the locks of this process.
            Scanned::Untold(ended) => {
                while ended.is_untold() {
                    spin_loop();
                }
            }
        }
    };
    let reaps = matches!(event, Event::Exited(_)) && !options.nowait;
    let ns = process.pid_ns();
    Ok(Some(match found {
        Found::Child(child) => {
            if reaps {
                process.inherit_usage(&child);
                release(&child);
            }
            waited(child.identity.shown(ns), child.cred().uid, event, &child)
        }
        Found::Tracee(task) => {
            let tracee = task.user().expect("a tracee is a user task");
            waited(
                ns.shown(tracee.tid()),
                tracee.own_cred().uid,
                event,
                tracee.process(),
            )
        }
        Found::Ended(task, remains) => {
            let tracee = task.user().expect("a tracee is a user task");
            let ended = tracee.process();
            let number = ns.shown(tracee.tid());
            match remains {
                Remains::Thread => exit::forget_thread(ended, tracee.tid()),
                Remains::Child => {
                    process.inherit_usage(ended);
                    release(ended);
                }
                Remains::Orphan => exit::tell_parent(ended),
            }
            waited(number, tracee.own_cred().uid, event, ended)
        }
    }))
}

/// Looks through the tracees and then the children of `process`, the caller's.
fn scan_once(
    process: &Arc<Process>,
    caller: &Arc<Task>,
    selector: &Selector,
    options: WaitOptions,
) -> Scanned {
    let mut family = process.family.lock();
    match scan_tracees(&mut family, caller, selector, options) {
        Scanned::Nothing => scan_children(&mut family, caller, selector, options),
        Scanned::Quiet => match scan_children(&mut family, caller, selector, options) {
            Scanned::Nothing => Scanned::Quiet,
            scanned => scanned,
        },
        scanned => scanned,
    }
}

fn waited(pid: Pid, uid: u32, event: Event, process: &Process) -> Waited {
    Waited {
        pid,
        uid,
        event,
        usage: process.usage_with_children(),
    }
}

/// What a look through one kind of children came to.
enum Scanned {
    /// None is meant.
    Nothing,
    /// One is meant, and nothing has happened to it.
    Quiet,
    Event(Found, Event),
    /// This process or a thread of it has ended, and the signal that says so
    /// is on its way.
    Untold(Arc<Process>),
}

/// Looks through the tracees. One whose end is reported leaves them, unless
/// the wait is to leave it.
fn scan_tracees(
    family: &mut Family,
    caller: &Arc<Task>,
    selector: &Selector,
    options: WaitOptions,
) -> Scanned {
    let mut scanned = Scanned::Nothing;
    for (index, task) in family.tracees.iter().enumerate() {
        let thread = task.user().expect("a tracee is a user task");
        if !selector.matches_thread(thread) || options.own && !trace::is_traced_by(thread, caller) {
            continue;
        }
        let event = match trace::report(task, !options.nowait) {
            Some(Report::Stopped(code)) => Some(Event::Trapped(code)),
            // Its end is all there is left to hear of it.
            Some(Report::Ended(_)) if !options.exited => continue,
            Some(Report::Ended(status)) => Some(Event::Exited(status)),
            None => take_continue(thread.process(), options).then_some(Event::Continued),
        };
        scanned = Scanned::Quiet;
        let Some(event) = event else {
            continue;
        };
        let found = match event {
            Event::Exited(_) if thread.process().is_untold() => {
                return Scanned::Untold(thread.process().clone());
            }
            Event::Exited(_) if !options.nowait => {
                let task = family.tracees.remove(index);
                let task = task.expect("the tracee just looked at");
                let remains = take_end(family, &task);
                Found::Ended(task, remains)
            }
            _ => Found::Tracee(task.clone()),
        };
        return Scanned::Event(found, event);
    }
    scanned
}

/// Looks through the children. A zombie that is reported leaves them, unless
/// the wait is to leave it.
fn scan_children(
    family: &mut Family,
    caller: &Arc<Task>,
    selector: &Selector,
    options: WaitOptions,
) -> Scanned {
    let thread = caller.user().expect("a user task waits");
    let mut scanned = Scanned::Nothing;
    for (index, child) in family.children.iter().enumerate() {
        if !selector.matches(child)
            || !options.all && child.has_usual_signal() == options.clones
            || options.own
                && !parent_thread(child).is_some_and(|parent| Arc::ptr_eq(&parent, caller))
        {
            continue;
        }
        if !options.exited && has_only_ended(child, thread.process()) {
            continue;
        }
        scanned = Scanned::Quiet;
        let Some(event) = news_of(child, thread.process(), options) else {
            continue;
        };
        let child = match event {
            Event::Exited(_) if child.is_untold() => return Scanned::Untold(child.clone()),
            Event::Exited(_) if !options.nowait => {
                let child = family.children.remove(index);
                child.expect("the child just looked at")
            }
            _ => child.clone(),
        };
        return Scanned::Event(Found::Child(child), event);
    }
    scanned
}

/// Whether its end is all that `child` has left to tell its parent,
/// `process`. One with a tracer elsewhere tells that first.
fn has_only_ended(child: &Process, process: &Arc<Process>) -> bool {
    let state = child.state.lock();
    let tracer = state.tracer.as_ref().and_then(|tracer| tracer.upgrade());
    matches!(state.life, Life::Zombie(_))
        && tracer.is_none_or(|tracer| Arc::ptr_eq(&tracer, process))
}

/// What `child` has to tell its parent, `process`, of what a wait asks for.
fn news_of(child: &Process, process: &Arc<Process>, options: WaitOptions) -> Option<Event> {
    let mut state = child.state.lock();
    let tracer = state.tracer.as_ref().and_then(|tracer| tracer.upgrade());
    // What a tracer in this process hears is all there is to hear, and what
    // another hears of the end comes first.
    let ours = (tracer.as_ref()).is_some_and(|tracer| Arc::ptr_eq(tracer, process));
    if state.alone || ours {
        return None;
    }
    match (state.life, state.notice) {
        (Life::Zombie(status), _) if options.exited && tracer.is_none() => {
            Some(Event::Exited(status))
        }
        (Life::Stopped(_), Some(Notice::Stopped(signal))) if options.stopped => {
            if !options.nowait {
                state.notice = None;
            }
            Some(Event::Stopped(signal))
        }
        _ => {
            drop(state);
            take_continue(child, options).then_some(Event::Continued)
        }
    }
}

/// Whether `process` continued since the last wait that asked.
fn take_continue(process: &Process, options: WaitOptions) -> bool {
    let mut state = process.state.lock();
    let continued =
        options.continued && state.life == Life::Running && state.notice == Some(Notice::Continued);
    if continued && !options.nowait {
        state.notice = None;
    }
    continued
}

/// Takes the link off `task`, a tracee that has ended. All of it happens
/// under the lock of the tracer's `family`, so that no other wait finds the
/// process meanwhile.
fn take_end(family: &mut Family, task: &Arc<Task>) -> Remains {
    let thread = task.user().expect("a tracee is a user task");
    let process = thread.process();
    trace::unlink(task);
    if thread.tid() != process.pid {
        Remains::Thread
    } else if family.remove(process) {
        // Its tracer heard of the end as its parent.
        process.has_told();
        Remains::Child
    } else {
        Remains::Orphan
    }
}
