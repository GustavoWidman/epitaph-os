//! Job control: which terminal controls which session, which of its
//! process groups is in the foreground, and who hears when either ends.
//!
//! A terminal names the session it controls, and every process of the
//! session names the terminal, or has given it up. [`RELATIONS`] guards
//! both directions; it is taken after the hierarchy of control groups, before
//! the process table and before any terminal's own lock, and no signal is sent
//! under it.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::Ordering;

use ::paged::Row;
use abi::{Errno, OpenFlags, Signal};
use cred::Capability;
use vfs::OpenFile;

use super::{signal_group, Line, Terminal, HUNG_UP};
use crate::{
    console::port,
    process::{
        self,
        signal::{self, Restart, SIG_IGN, SI_KERNEL},
        Group, Life, Pid, Process,
    },
    sync::IrqSpinLock,
    uaccess,
};

static RELATIONS: IrqSpinLock<()> = IrqSpinLock::new(());

/// A process's side of it.
#[derive(Default)]
pub struct Controlling {
    terminal: Option<Arc<Terminal>>,
    /// The foreground group of a terminal that hung up under a session
    /// leader. It hears when the leader ends too.
    left: Option<Group>,
}

impl Controlling {
    /// The terminal, and the groups that hear of the end of a leader whose
    /// terminal hung up.
    pub fn recorded(&self) -> (Option<Arc<Terminal>>, Option<Group>) {
        // Without `..`, as whoever adds a field has to see to it here.
        let Self { terminal, left } = self;
        (terminal.clone(), *left)
    }
}

/// The calling process's controlling terminal.
pub fn controlling() -> Option<Arc<Terminal>> {
    of(process::current().process())
}

/// The controlling terminal of `process`.
pub fn of(process: &Process) -> Option<Arc<Terminal>> {
    process.controlling.lock().terminal.clone()
}

/// Whether `terminal` controls the calling process.
pub fn is_controlling(terminal: &Arc<Terminal>) -> bool {
    controlling().is_some_and(|own| Arc::ptr_eq(&own, terminal))
}

/// Has `publish` put `child` in the process table, with the controlling
/// terminal of `parent`. Whoever takes that from the session either has taken
/// it from `parent` or finds `child`.
pub fn inherit(parent: &Process, child: &Process, publish: impl FnOnce()) {
    let _relations = RELATIONS.lock();
    let terminal = parent.controlling.lock().terminal.clone();
    child.controlling.lock().terminal = terminal;
    publish();
}

/// `setsid`: makes `process` the leader of a session of its own, which has
/// no controlling terminal. `EPERM` if it leads a group.
pub fn start_session(process: &Arc<Process>) -> Result<(), Errno> {
    let old = {
        let _relations = RELATIONS.lock();
        process::group::lead(process)?;
        // Let go of before the relations, whose guard lets interrupts in.
        let mut controlling = process.controlling.lock();
        core::mem::take(&mut *controlling)
    };
    drop(old);
    Ok(())
}

/// Takes the terminal from every process of session `sid` that has it.
/// The caller holds [`RELATIONS`], and drops what it gets once it does not.
#[must_use]
fn clear_session(sid: Pid, terminal: &Terminal) -> Vec<Arc<Terminal>> {
    let mut taken = Vec::new();
    process::for_each(|process| {
        if process.group().sid != sid {
            return;
        }
        let mut controlling = process.controlling.lock();
        let has_it = controlling
            .terminal
            .as_ref()
            .is_some_and(|own| core::ptr::eq(&**own, terminal));
        if has_it {
            taken.extend(controlling.terminal.take());
        }
    });
    taken
}

/// Makes `terminal` control the calling session leader's session, with its
/// group in the foreground. The caller holds [`RELATIONS`].
fn give(terminal: &Arc<Terminal>, process: &Process) {
    let group = process.group();
    {
        let mut state = terminal.state.lock();
        state.session = Some(group.sid);
        state.tty.set_foreground_group(Some(group.pgid));
    }
    *process.controlling.lock() = Controlling {
        terminal: Some(terminal.clone()),
        left: None,
    };
}

/// `terminal`, which knows its session, controls `process`, as it did under
/// the last kernel, or `left` is what [`Controlling::recorded`] had there.
pub fn go_on(process: &Process, terminal: Option<Arc<Terminal>>, left: Option<Group>) {
    let _relations = RELATIONS.lock();
    *process.controlling.lock() = Controlling { terminal, left };
}

/// What opening a terminal does for a session leader without one.
pub fn take_if_free(terminal: &Arc<Terminal>) {
    let current = process::current();
    let process = current.process();
    if process.group().sid != process.pid() {
        return;
    }
    let _relations = RELATIONS.lock();
    if of(process).is_none() && terminal.state.lock().session.is_none() {
        give(terminal, process);
    }
}

/// `TIOCSCTTY`: a session leader without a controlling terminal gets this
/// one. Taking it from another session needs `steal` and `CAP_SYS_ADMIN`,
/// and so does taking one the caller may not read.
pub fn take(terminal: &Arc<Terminal>, file: &OpenFile, steal: bool) -> Result<(), Errno> {
    let admin = process::capable(Capability::SysAdmin);
    let current = process::current();
    let process = current.process();
    let group = process.group();
    let leader = group.sid == process.pid();
    let lost = {
        let _relations = RELATIONS.lock();
        let session = terminal.state.lock().session;
        if leader && session == Some(group.sid) {
            return Ok(());
        }
        if !leader || of(process).is_some() {
            return Err(Errno::EPERM);
        }
        if session.is_some() && !(steal && admin) {
            return Err(Errno::EPERM);
        }
        if file.flags() & OpenFlags::O_ACCMODE == OpenFlags::O_WRONLY && !admin {
            return Err(Errno::EPERM);
        }
        let lost = session.map(|sid| clear_session(sid, terminal));
        give(terminal, process);
        lost
    };
    drop(lost);
    Ok(())
}

/// Makes the terminal control no session, and returns the foreground group
/// it had.
pub fn release(terminal: &Terminal) -> Option<Group> {
    let (foreground, lost) = {
        let _relations = RELATIONS.lock();
        let (session, foreground) = {
            let mut state = terminal.state.lock();
            let foreground = state.foreground();
            state.tty.set_foreground_group(None);
            (state.session.take(), foreground)
        };
        let lost = session.map(|sid| clear_session(sid, terminal));
        (foreground, lost)
    };
    drop(lost);
    foreground
}

/// `TIOCNOTTY`: the calling process gives its controlling terminal up. For
/// a session leader the whole session does, and the foreground group hears
/// of it.
pub fn give_up(terminal: &Arc<Terminal>) -> Result<(), Errno> {
    if !is_controlling(terminal) {
        return Err(Errno::ENOTTY);
    }
    let current = process::current();
    let process = current.process();
    if process.group().sid == process.pid() {
        let foreground = release(terminal);
        signal_group(foreground, Signal::SIGHUP);
        signal_group(foreground, Signal::SIGCONT);
    } else {
        let own = {
            let _relations = RELATIONS.lock();
            // Let go of before the relations, whose guard lets interrupts in.
            let mut controlling = process.controlling.lock();
            controlling.terminal.take()
        };
        drop(own);
    }
    Ok(())
}

/// Hangs the terminal up: the files open on it read and write nothing any
/// more, the leader of its session gets `SIGHUP` and `SIGCONT`, the
/// session loses it, and it starts over for whoever opens it next. When
/// the session ends with it, its foreground group gets `SIGHUP` too.
pub fn hang_up(terminal: &Arc<Terminal>, session_ends: bool) {
    let (leader, foreground, lost) = {
        let _relations = RELATIONS.lock();
        let (session, foreground) = {
            let mut state = terminal.state.lock();
            let foreground = state.foreground();
            state.tty.hang_up();
            if matches!(terminal.line, Line::Serial) {
                port::transmit(&mut state.tty);
            }
            (state.session.take(), foreground)
        };
        terminal.hangups.fetch_add(1, Ordering::AcqRel);
        let leader = session.and_then(process::find);
        if let Some(leader) = &leader {
            leader.controlling.lock().left = foreground;
        }
        let lost = session.map(|sid| clear_session(sid, terminal));
        (leader, foreground, lost)
    };
    drop(lost);
    if let Some(leader) = leader {
        for signal in [Signal::SIGHUP, Signal::SIGCONT] {
            let _ = signal::send_process(&leader, signal::info(signal, SI_KERNEL));
        }
    }
    if session_ends {
        signal_group(foreground, Signal::SIGHUP);
    }
    if matches!(terminal.line, Line::Virtual) {
        super::vt::switch::hung_up(terminal);
    }
    // The terminal has room again for what the host sent.
    terminal.take_from_host();
    terminal.side.announce(HUNG_UP);
    if let Some(master) = terminal.master() {
        master.side.announce(HUNG_UP);
    }
}

/// A process ends. With a session leader its controlling terminal goes,
/// and the foreground group gets `SIGHUP`. A group with stopped processes
/// that no shell is left to continue, since this process was or had the
/// last one, gets `SIGHUP` and `SIGCONT`.
/// `children` are the process's, still its own.
pub fn process_ends(process: &Arc<Process>, children: &Row<Arc<Process>>) {
    super::vt::switch::departed(process);
    let group = process.group();
    if group.sid == process.pid() {
        let left = process.controlling.lock().left.take();
        match of(process) {
            Some(terminal) if terminal.master().is_none() => hang_up(&terminal, true),
            Some(terminal) => {
                let foreground = release(&terminal);
                signal_group(foreground, Signal::SIGHUP);
            }
            None => {
                signal_group(left, Signal::SIGHUP);
                signal_group(left, Signal::SIGCONT);
            }
        }
    }
    let mut groups = Vec::new();
    if process.parent().is_some_and(|parent| {
        let of_parent = parent.group();
        of_parent.sid == group.sid && of_parent.pgid != group.pgid
    }) {
        groups.push(group.pgid);
    }
    for child in children.iter() {
        let of_child = child.group();
        let looked_after = of_child.sid == group.sid && of_child.pgid != group.pgid;
        if looked_after && !groups.contains(&of_child.pgid) {
            groups.push(of_child.pgid);
        }
    }
    for pgid in groups {
        let mut stopped = false;
        process::group::for_each_in(pgid, |member| {
            stopped |= matches!(member.life(), Life::Stopped(_));
        });
        if stopped && signal::orphaned_without(pgid, process) {
            let orphans = Some(Group { pgid, ..group });
            signal_group(orphans, Signal::SIGHUP);
            signal_group(orphans, Signal::SIGCONT);
        }
    }
}

/// Job control for a caller about to read (`SIGTTIN`), or to write or
/// change the terminal (`SIGTTOU`): a process in a background group of the
/// terminal's session signals its group and restarts the call once it is
/// in the foreground. One that ignores or blocks the signal fails with
/// `EIO` reading and goes ahead otherwise; one whose group no shell will
/// continue fails with `EIO`.
pub fn check_foreground(terminal: &Arc<Terminal>, job_signal: Signal) -> Result<(), Errno> {
    if !is_controlling(terminal) {
        return Ok(());
    }
    let current = process::current();
    let process = current.process();
    let group = process.group();
    let foreground = terminal.state.lock().foreground();
    if foreground.is_none_or(|foreground| foreground == group) {
        return Ok(());
    }
    let blocked = current
        .thread()
        .with_signals(|signals| signals.mask & signal::bit(job_signal) != 0);
    let ignored = process.signal_handlers().action(job_signal).sa_handler == SIG_IGN;
    if blocked || ignored {
        return match job_signal {
            Signal::SIGTTIN => Err(Errno::EIO),
            _ => Ok(()),
        };
    }
    if signal::orphaned(group.pgid) {
        return Err(Errno::EIO);
    }
    signal_group(Some(group), job_signal);
    Err(signal::interrupted(Restart::Sys))
}

/// `TIOCSPGRP`: puts a process group of the caller's session in the
/// foreground. A background caller gets `SIGTTOU` first, as for a write.
pub fn set_foreground(terminal: &Arc<Terminal>, arg: u64) -> Result<(), Errno> {
    check_foreground(terminal, Signal::SIGTTOU).map_err(|err| match err {
        Errno::EIO => Errno::ENOTTY,
        err => err,
    })?;
    let pgid: i32 = uaccess::read(arg)?;
    if pgid < 0 {
        return Err(Errno::EINVAL);
    }
    let _relations = RELATIONS.lock();
    let sid = process::current().process().group().sid;
    if !is_controlling(terminal) || terminal.state.lock().session != Some(sid) {
        return Err(Errno::ENOTTY);
    }
    let pgid = process::named(pgid).ok_or(Errno::ESRCH)?;
    if session_of(pgid).ok_or(Errno::ESRCH)? != sid {
        return Err(Errno::EPERM);
    }
    terminal.state.lock().tty.set_foreground_group(Some(pgid));
    Ok(())
}

/// The session of process group `pgid`, or else of the process `pgid`.
fn session_of(pgid: Pid) -> Option<Pid> {
    let mut session = None;
    process::group::for_each_in(pgid, |process| session = Some(process.group().sid));
    session.or_else(|| Some(process::find(pgid)?.group().sid))
}

/// `vhangup`, with `CAP_SYS_TTY_CONFIG`: hangs up the caller's controlling
/// terminal, if it has one.
pub fn vhangup() -> Result<(), Errno> {
    process::require(Capability::SysTtyConfig)?;
    if let Some(terminal) = controlling() {
        hang_up(&terminal, false);
    }
    Ok(())
}
