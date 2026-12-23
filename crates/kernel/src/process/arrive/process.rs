//! What all threads of a process share, but for its memory and its files.

use alloc::sync::{Arc, Weak};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64};

use ::cred::Cred;
use abi::{KernelSigaction, Rlimit, Signal};
use handover::parts;

use super::{
    thread::{pending, usage},
    wrong, Made,
};
use crate::{
    cgroup::memory::Preference,
    exec::HOST_PERSONALITY,
    mm::PAGE_SIZE,
    namespace::Identity,
    process::{
        coredump::Told, cputime::Account, limits::RLIMIT_CPU, trace::access::Exception,
        usage::Usage, Birth, Controls, Group, Process, SignalHandlers,
    },
    sync::{IrqSpinLock, SignedLock},
    time::Instant,
};

/// The process `left`, whose only thread is `thread` and has `cred`. Its
/// timers and its terminal have functions of their own.
pub fn made(left: &parts::Process, thread: &parts::Thread, cred: &Arc<Cred>) -> Made<Arc<Process>> {
    // Without `..`, as whoever adds a field has to see to it here.
    let parts::Process {
        pid,
        parent,
        group,
        session,
        machine,
        started,
        limits,
        handlers,
        pending: waiting,
        death_signal,
        tracer,
        is_subreaper,
        oom_score_adj,
        is_randomized,
        programs_run,
        ended,
        children,
        most_resident,
        // The caller sees to them.
        space: _,
        terminal: _,
        timers: _,
        descriptors: _,
    } = left;
    if *parent != 0 {
        return Err(wrong("a parent of the first one"));
    }
    if *machine != HOST_PERSONALITY.elf_machine() {
        return Err(wrong("a program of another architecture"));
    }
    let birth = Birth {
        autoreap: false,
        parent: Weak::new(),
        mother: Weak::new(),
        exit_signal: None,
        parent_execs: 0,
        group: Group {
            pgid: *group,
            sid: *session,
        },
        cred: cred.clone(),
        personality: HOST_PERSONALITY,
        is_native: false,
        rlimits: limits.map(|[rlim_cur, rlim_max]| Rlimit { rlim_cur, rlim_max }),
        signal_handlers: actions(handlers),
    };
    let limit = birth.rlimits[RLIMIT_CPU];
    let [ended, children] =
        [(ended, most_resident[0]), (children, most_resident[1])].map(|(used, most_resident)| {
            Usage {
                most_resident: most_resident / PAGE_SIZE as u64,
                ..usage(used)
            }
        });
    let mut process = Process::new(Identity::of_host(*pid), birth);
    let made = Arc::get_mut(&mut process).expect("nobody else knows of it");
    made.started = Instant::from_nanos(*started);
    made.execs = AtomicU64::new(*programs_run);
    made.pending = SignedLock::new(pending(waiting, cred)?);
    made.controls = Controls {
        death_signal: AtomicU32::new(*death_signal),
        subreaper: AtomicBool::new(*is_subreaper),
        // For the time after the end.
        dumped: Told::default(),
        exception: IrqSpinLock::new((*tracer == -1).then_some(Exception::Anyone)),
    };
    let preference = Preference::arrived(*oom_score_adj);
    made.oom = preference.ok_or(wrong("no such oom_score_adj"))?;
    made.account = Account::arrived(limit, &ended, &usage(&thread.used), children);
    made.state.lock().randomized = *is_randomized;
    if *tracer > 0 {
        // The only process that there is.
        let itself = Exception::Process(Arc::downgrade(&process));
        *process.controls.exception.lock() = Some(itself);
    }
    Ok(process)
}

/// All others are as a program finds them that changed none.
fn actions(handlers: &[parts::Handler]) -> Arc<SignalHandlers> {
    let actions = SignalHandlers::new();
    for handler in handlers {
        // Without `..`, as whoever adds a field has to see to it here.
        let parts::Handler {
            signal,
            function,
            flags,
            restorer,
            mask,
        } = *handler;
        let action = KernelSigaction {
            sa_handler: function,
            sa_flags: flags,
            sa_restorer: restorer,
            sa_mask: mask,
        };
        actions.set_action(Signal(signal), action);
    }
    actions
}
