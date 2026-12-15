//! `wait4` and `waitid`: a parent collects the end, stop or continue of a
//! child.

use alloc::sync::Arc;

use abi::{Errno, Signal};

use super::{current, release, signal, usage::Usage, ExitStatus, Life, Notice, Pid, Process};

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
}

/// What happened to a child.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Exited(ExitStatus),
    Stopped(Signal),
    Continued,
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
    let process = current().process().clone();
    let outcome = signal::wait(
        &process.child_events,
        None,
        signal::Restart::Sys,
        || match scan(&process, &selector, options) {
            Err(err) => Some(Err(err)),
            Ok(Some(waited)) => Some(Ok(Some(waited))),
            Ok(None) if options.nohang => Some(Ok(None)),
            Ok(None) => None,
        },
    )?;
    outcome.expect("a wait without a deadline ends with a result")
}

/// Looks through the children once.
fn scan(
    process: &Process,
    selector: &Selector,
    options: WaitOptions,
) -> Result<Option<Waited>, Errno> {
    let reaps = options.exited && !options.nowait;
    let mut any = false;
    let mut found = None;
    {
        let mut family = process.family.lock();
        for child in family.children.iter() {
            if !selector.matches(child) {
                continue;
            }
            any = true;
            let mut state = child.state.lock();
            if state.alone {
                continue;
            }
            let event = match (state.life, state.notice) {
                (Life::Zombie(status), _) if options.exited => Event::Exited(status),
                (Life::Stopped(_), Some(Notice::Stopped(signal))) if options.stopped => {
                    if !options.nowait {
                        state.notice = None;
                    }
                    Event::Stopped(signal)
                }
                (Life::Running, Some(Notice::Continued)) if options.continued => {
                    if !options.nowait {
                        state.notice = None;
                    }
                    Event::Continued
                }
                _ => continue,
            };
            found = Some((child.clone(), event));
            break;
        }
        if let Some((child, Event::Exited(_))) = found.as_ref().filter(|_| reaps) {
            family.remove(child);
        }
    }
    if !any {
        return Err(Errno::ECHILD);
    }
    let Some((child, event)) = found else {
        return Ok(None);
    };
    if matches!(event, Event::Exited(_)) && reaps {
        process.inherit_usage(&child);
        release(&child);
    }
    Ok(Some(Waited {
        pid: child.identity.shown(process.pid_ns()),
        uid: child.cred().uid,
        event,
        usage: child.usage_with_children(),
    }))
}
