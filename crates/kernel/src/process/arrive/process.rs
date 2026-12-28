//! What all threads of a process share, but for its memory and its files.

use alloc::sync::{Arc, Weak};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64};

use ::cred::Cred;
use abi::{KernelSigaction, Rlimit, Signal};
use handover::parts;

use super::{
    thread::{are_there, pending, usage},
    wrong, Made, UserNamespaces,
};
use crate::{
    cgroup::memory::Preference,
    exec::HOST_PERSONALITY,
    mm::PAGE_SIZE,
    namespace::PidNs,
    process::{
        coredump::Told, cputime::Account, cred::Login, limits::RLIMIT_CPU, timers::Timers,
        trace::access::Exception, usage::Usage, Birth, Controls, Counted, ExitStatus, Group, Life,
        Notice, Process, SignalHandlers,
    },
    sync::{IrqSpinLock, SignedLock, SpinLock},
    time::Instant,
};

/// What of a process a record has as a number or a word that not every value
/// stands for something in.
struct Known {
    dump: Told,
    oom: Preference,
    life: Life,
}

impl Known {
    fn of(left: &parts::Process) -> Made<Self> {
        let life = match left.life {
            parts::Life::Runs => Life::Running,
            parts::Life::Stopped(signal) => Life::Stopped(Signal(signal)),
            parts::Life::Ended(status) => {
                let status = ExitStatus::arrived(status);
                Life::Zombie(status.ok_or(wrong("no such end"))?)
            }
        };
        let runs = !matches!(life, Life::Zombie(_));
        if runs && left.machine != HOST_PERSONALITY.elf_machine() {
            return Err(wrong("a program of another architecture"));
        }
        let oom = Preference::arrived(left.oom_score_adj);
        Ok(Self {
            dump: Told::arrived(left.dump.as_ref()).ok_or(wrong("no such core dump"))?,
            oom: oom.ok_or(wrong("no such oom_score_adj"))?,
            life,
        })
    }
}

/// Whether [`made`] makes the process `left`, as far as it is up to that alone.
/// This takes no memory.
pub fn check(left: &parts::Process) -> Made<()> {
    are_there(&left.pending)?;
    Known::of(left).map(drop)
}

/// The process `left` in `pids` with `cred`, whose threads used what is in
/// `used`. Its relatives, its timers and its terminal have functions of their
/// own.
pub fn made(
    left: &parts::Process,
    pids: &PidNs,
    used: &Usage,
    cred: &Arc<Cred>,
    signal_handlers: Arc<SignalHandlers>,
    namespaces: &UserNamespaces,
) -> Made<Arc<Process>> {
    // Without `..`, as whoever adds a field has to see to it here.
    let parts::Process {
        pid,
        exit_signal,
        parent_programs,
        leaves_no_zombie,
        group,
        session,
        news,
        stops,
        last_stop,
        is_native,
        started,
        limits,
        next_timer,
        pending: waiting,
        death_signal,
        tracer,
        is_subreaper,
        is_randomized,
        programs_run,
        ended,
        children,
        most_resident,
        first,
        serial,
        // They are among what is `known`.
        life: _,
        machine: _,
        oom_score_adj: _,
        dump: _,
        // The caller sees to them.
        namespace: _,
        parent: _,
        place: _,
        mother: _,
        space: _,
        credentials: _,
        handlers: _,
        terminal: _,
        hung_up: _,
        timers: _,
        control_group: _,
    } = left;
    let known = Known::of(left)?;
    let has_ended = matches!(known.life, Life::Zombie(_));
    let birth = Birth {
        autoreap: *leaves_no_zombie,
        parent: Weak::new(),
        mother: Weak::new(),
        exit_signal: (*exit_signal != 0).then_some(Signal(*exit_signal)),
        parent_execs: *parent_programs,
        group: Group {
            pgid: *group,
            sid: *session,
        },
        cred: cred.clone(),
        personality: HOST_PERSONALITY,
        is_native: *is_native,
        rlimits: limits.map(|[rlim_cur, rlim_max]| Rlimit { rlim_cur, rlim_max }),
        signal_handlers,
    };
    let limit = birth.rlimits[RLIMIT_CPU];
    let [ended, children] =
        [(ended, most_resident[0]), (children, most_resident[1])].map(|(used, most_resident)| {
            Usage {
                most_resident: most_resident / PAGE_SIZE as u64,
                ..usage(used)
            }
        });
    let mut process = Process::new(pids.identity(*pid), birth);
    let made = Arc::get_mut(&mut process).expect("nobody else knows of it");
    made.started = Instant::from_nanos(*started);
    made.execs = AtomicU64::new(*programs_run);
    made.pending = SignedLock::new(pending(waiting, cred)?);
    made.timers = Timers::arrived(*next_timer);
    made.serial = AtomicU64::new(*serial);
    made.controls = Controls {
        death_signal: AtomicU32::new(*death_signal),
        subreaper: AtomicBool::new(*is_subreaper),
        dumped: known.dump,
        exception: IrqSpinLock::new((*tracer == -1).then_some(Exception::Anyone)),
    };
    made.oom = known.oom;
    made.account = Account::arrived(limit, &ended, used, children);
    if let Some(first) = first {
        // Without `..`, as whoever adds a field has to see to it here.
        let parts::First {
            name,
            login: [uid, session],
            guard,
        } = *first;
        let guard = guard.map(|number| namespaces.get(number)).transpose()?;
        made.last_comm = IrqSpinLock::new(name);
        made.last_login = SpinLock::new(Login { uid, session });
        made.last_guard = IrqSpinLock::new(guard).into();
    }
    if has_ended {
        made.counted = IrqSpinLock::new(Some(Counted::thread(cred.uid)));
        made.family.lock().closed = true;
    }
    {
        let mut state = made.state.lock();
        state.randomized = *is_randomized;
        state.stops = *stops;
        state.last_stop = Signal(*last_stop);
        state.notice = match *news {
            parts::News::Nothing => None,
            parts::News::Stopped(signal) => Some(Notice::Stopped(Signal(signal))),
            parts::News::Continued => Some(Notice::Continued),
        };
        state.life = known.life;
        state.over = has_ended;
    }
    Ok(process)
}

/// `process` lets `tracer` trace it.
pub fn trust(process: &Process, tracer: &Arc<Process>) {
    let tracer = Exception::Process(Arc::downgrade(tracer));
    *process.controls.exception.lock() = Some(tracer);
}

/// Makes `child` the last of the children of `parent`.
pub fn join(child: &Arc<Process>, parent: &Arc<Process>) {
    child.set_parent(&mut child.family.lock(), parent);
    parent.family.lock().children.push_back(child.clone());
}

/// All others are as a program finds them that changed none.
pub fn actions(handlers: &[parts::Handler]) -> Arc<SignalHandlers> {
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
