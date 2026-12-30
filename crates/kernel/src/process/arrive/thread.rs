//! What a thread has to itself, but for its registers.

use alloc::{boxed::Box, sync::Arc};
use core::sync::atomic::{AtomicU32, AtomicU64};

use ::cred::{CapSet, Cred, Securebits};
use ::sched::{Policy, Scheduling};
use abi::SigaltStack;
use handover::parts;

use super::{call, confine::Domains, wrong, Made, Registration, Resources, UserNamespaces};
use crate::{
    arch::UserContext,
    process::{
        cred::Login,
        signal::{self, Pending, UNBLOCKABLE},
        slack::TimerSlack,
        usage::{Events, FaultCounter, Faults, Io, IoCounter, Usage},
        Counted, Process, Thread, ThreadSignals,
    },
    sched::{Split, Switches},
    sync::{IrqSpinLock, SpinLock},
    time::Instant,
};

/// Whether the thread `left` can be made, as far as it is up to that alone.
/// This takes no memory.
pub fn check(left: &parts::Thread) -> Made<()> {
    are_there(&left.pending)?;
    registration(left)?;
    io_priority(left)?;
    scheduling(left)?;
    match &left.goes_on {
        parts::GoesOn::InCall(call) => call::restart(call).map(drop),
        parts::GoesOn::InUserMode | parts::GoesOn::BehindChild(_) => Ok(()),
    }
}

/// The thread `left` of `process`, but for how it is scheduled.
pub fn made(
    left: &parts::Thread,
    process: &Arc<Process>,
    cred: Arc<Cred>,
    resources: Resources,
    context: UserContext,
) -> Made<Box<Thread>> {
    // Without `..`, as whoever adds a field has to see to it here.
    let parts::Thread {
        tid,
        started,
        name,
        clear_child_tid,
        robust_list,
        blocked,
        blocked_before,
        resumes,
        alternate_stack: [ss_sp, ss_flags, ss_size],
        pending: waiting,
        memory_policy,
        memory_nodes,
        timer_slack,
        has_no_new_privs,
        is_over_limit,
        persona,
        login: [uid, session],
        used,
        // It is read below.
        rseq: _,
        // The caller sees to them.
        serial: _,
        process: _,
        goes_on: _,
        credentials: _,
        view: _,
        places: _,
        descriptors: _,
        io_priority: _,
        io_context: _,
        semaphores: _,
        limits: _,
        // The task has them.
        policy: _,
        priority: _,
        nice: _,
        is_reset_on_fork: _,
        wish: _,
    } = left;
    let altstack = SigaltStack {
        ss_sp: *ss_sp,
        ss_flags: *ss_flags as u32 as i32,
        ss_size: *ss_size,
        ..crate::process::NO_ALTSTACK
    };
    let mut signals = ThreadSignals::new(blocked & !UNBLOCKABLE, altstack);
    signals.saved_mask = blocked_before.map(|blocked| blocked & !UNBLOCKABLE);
    signals.pending = pending(waiting, &cred)?;
    let counted = Counted::thread(cred.uid);
    let mut thread = Box::new(Thread::new(
        *tid,
        process.clone(),
        cred,
        Some(counted),
        resources,
        signals,
        context,
    ));
    let events = usage(used).events;
    thread.started = Instant::from_nanos(*started);
    thread.login = SpinLock::new(Login {
        uid: *uid,
        session: *session,
    });
    thread.no_new_privs = (*has_no_new_privs).into();
    thread.over_nproc = (*is_over_limit).into();
    thread.clear_child_tid = AtomicU64::new(*clear_child_tid);
    thread.robust_list = AtomicU64::new(*robust_list);
    thread.rseq = registration(left)?;
    thread.persona = AtomicU32::new(*persona);
    thread.policy = AtomicU64::new(memory_nodes << 32 | u64::from(*memory_policy));
    thread.timer_slack = TimerSlack::arrived(*timer_slack);
    thread.shown_time = IrqSpinLock::new(usage(used).time);
    thread.faults = FaultCounter::of(events.faults);
    thread.io = IoCounter::of(events.io);
    thread.set_resume(resumes.as_ref().map(call::resume));
    thread.set_comm(name);
    // It may have a signal to take, or have to learn its CPU.
    thread.notify();
    Ok(thread)
}

fn registration(left: &parts::Thread) -> Made<Registration> {
    Registration::arrived(left.rseq).map_err(|_| wrong("no place for rseq"))
}

/// The priority of its I/O, which is that of its context.
pub fn io_priority(left: &parts::Thread) -> Made<u16> {
    match (left.io_context, u16::try_from(left.io_priority)) {
        (_, Err(_)) => Err(wrong("no such I/O priority")),
        (0, Ok(1..)) => Err(wrong("an I/O priority that no context has")),
        (_, Ok(priority)) => Ok(priority),
    }
}

pub fn scheduling(left: &parts::Thread) -> Made<Scheduling> {
    let policy = Policy::from_number(left.policy).ok_or(wrong("no such policy"))?;
    let priorities = Policy::priorities(left.policy).map_err(|_| wrong("no such policy"))?;
    let nice = i8::try_from(left.nice).ok();
    let nice = nice.filter(|nice| (-20..=19).contains(nice));
    if !(priorities.0..=priorities.1).contains(&left.priority) {
        return Err(wrong("a priority that its policy does not have"));
    }
    Ok(Scheduling {
        policy,
        priority: left.priority as u8,
        nice: nice.ok_or(wrong("no such nice value"))?,
        reset_on_fork: left.is_reset_on_fork,
    })
}

/// Whether there are the signals `waiting` for a thread or a process.
pub fn are_there(waiting: &[parts::Signal]) -> Made<()> {
    match signal::are_there(waiting) {
        true => Ok(()),
        false => Err(wrong(NO_SIGNAL)),
    }
}

/// The signals `waiting` for a thread or a process with `cred`.
pub fn pending(waiting: &[parts::Signal], cred: &Cred) -> Made<Pending> {
    signal::arrived(waiting, cred.uid).ok_or(wrong(NO_SIGNAL))
}

const NO_SIGNAL: &str = "no such signal";

/// The securebits of `left`, whose other groups are in the order that whoever
/// looks for one needs. This takes no memory.
pub fn securebits(left: &parts::Credentials) -> Made<Securebits> {
    if !left.others.is_sorted() {
        return Err(wrong("groups out of order"));
    }
    Securebits::from_bits(left.securebits).ok_or(wrong("no such securebits"))
}

pub fn credentials(
    left: &parts::Credentials,
    namespaces: &UserNamespaces,
    domains: &Domains,
) -> Made<Cred> {
    // Without `..`, as whoever adds a field has to see to it here.
    let parts::Credentials {
        number: _,
        users: [uid, euid, suid, fsuid],
        groups: [gid, egid, sgid, fsgid],
        others,
        inheritable,
        permitted,
        effective,
        bounding,
        ambient,
        // It is read below.
        securebits: _,
        user_namespace,
        domain,
    } = left;
    Ok(Cred {
        uid: *uid,
        gid: *gid,
        euid: *euid,
        egid: *egid,
        suid: *suid,
        sgid: *sgid,
        fsuid: *fsuid,
        fsgid: *fsgid,
        groups: others[..].into(),
        inheritable: CapSet::from_bits(*inheritable),
        permitted: CapSet::from_bits(*permitted),
        effective: CapSet::from_bits(*effective),
        bounding: CapSet::from_bits(*bounding),
        ambient: CapSet::from_bits(*ambient),
        securebits: securebits(left)?,
        user_ns: namespaces.get(*user_namespace)?,
        domain: domains.get(*domain)?,
    })
}

/// All but the most in memory, which the process has.
pub fn usage(left: &parts::Usage) -> Usage {
    // Without `..`, as whoever adds a field has to see to it here.
    let parts::Usage {
        time: [user, system],
        faults: [minor, major],
        switches: [voluntary, involuntary],
        io: [read, written, reads, writes, disk_read, disk_written, cancelled],
    } = *left;
    Usage {
        time: Split { user, system },
        events: Events {
            faults: Faults { minor, major },
            switches: Switches {
                voluntary,
                involuntary,
            },
            io: Io {
                disk_read,
                disk_written,
                cancelled,
                read,
                written,
                reads,
                writes,
            },
        },
        most_resident: 0,
    }
}
