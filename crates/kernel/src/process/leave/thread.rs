//! What a thread has to itself, but for its registers.

use core::sync::atomic::Ordering;

use ::sched::Scheduling;
use abi::{ptrace::RseqConfiguration, Errno, SigaltStack};
use cred::Cred;
use handover::parts;

use super::{call, confine::Domains, process::recorded_usage, Leaving, Numbers, UserNamespaces};
use crate::{
    kexec::{memory::list_of, programs::refused},
    process::{
        cred::Login,
        signal::{self, Kept},
        usage::{events_of, Usage},
        Thread, ThreadSignals,
    },
    sched::Task,
    uring,
};

/// The thread that is `leaving`. `is_behind` says of a child whether its parent
/// still waits for it.
pub fn recorded(
    leaving: &Leaving,
    numbers: &Numbers,
    is_behind: impl FnOnce(i32) -> bool,
) -> Result<parts::Thread, Errno> {
    let task = &*leaving.task;
    let thread = task.user().ok_or(Errno::ESRCH)?;
    // Without `..`, as whoever adds a field has to see to it here.
    let Thread {
        started,
        tid: _,
        process,
        cred: _,
        login,
        no_new_privs: _,
        over_nproc,
        signals,
        clear_child_tid,
        robust_list,
        rseq,
        persona,
        io_context,
        policy,
        timer_slack,
        end,
        comm: _,
        // `Thread::usage` has them.
        faults: _,
        io: _,
        shown_time: _,
        // `Debug::record` has them.
        context: _,
        // The survey found nothing in them.
        trace: _,
        rings: _,
        translation: _,
        store_bypass: _,
        branches: _,
        // The caller has what is in them.
        resources: _,
        semaphore_wait: _,
        keyrings: _,
        seccomp: _,
        // What follows from the rest.
        call_work: _,
        counted: _,
        cpu_next: _,
        places: _,
        parked: _,
        perf: _,
        // What the thread is about to do or waits for. One that rests has done
        // all that it had to, and is told to look for more when it goes on.
        notify: _,
        owes_memory: _,
        lacks_room: _,
        exit_requested: _,
        is_helper: _,
        resting: _,
        work: _,
        is_leaving: _,
        owes_stop: _,
        // It rests with that, and `Leaving` says so.
        restart: _,
        may_restart: _,
        makes_again: _,
        at: _,
        resume,
        stake: _,
        vfork: _,
    } = thread;
    let pending = signal::recorded(signals, |signals| &signals.pending, &numbers.sent)?;
    let Blocked {
        blocked,
        blocked_before,
        alternate_stack,
    } = blocked(&signals.lock());
    let RseqConfiguration {
        rseq_abi_pointer,
        rseq_abi_size,
        signature,
        flags: _,
        pad: _,
    } = rseq.configuration();
    let Scheduling {
        policy: way,
        priority,
        nice,
        reset_on_fork,
    } = task.scheduling();
    let Login { uid, session } = *login.lock();
    let memory_policy = policy.load(Ordering::Relaxed);
    let resumes = match *resume.lock() {
        Some(Kept::Resume(call)) => Some(call),
        // Only while the kernel makes the call, and then nothing rests.
        Some(Kept::Left(_)) => return Err(refused(&"a call that is being made again")),
        None => None,
    };
    let gone = Errno::ESRCH;
    let undo = thread.live_undo();
    Ok(parts::Thread {
        tid: thread.tid(),
        process: process.pid(),
        goes_on: call::goes_on(leaving.goes_on, is_behind, |known| {
            uring::record::has_ended(&numbers.io_rings, known)
        })?,
        resumes: resumes.map(call::resume).transpose()?,
        credentials: numbers.credentials.number_of(&thread.own_cred())?,
        view: numbers.views.number_of(thread)?,
        places: numbers.places.number_of(&thread.live_fs().ok_or(gone)?)?,
        descriptors: numbers
            .tables
            .number_of(&thread.live_files().ok_or(gone)?)?,
        started: started.as_nanos(),
        name: thread.padded_comm(),
        clear_child_tid: clear_child_tid.load(Ordering::Relaxed),
        robust_list: robust_list.load(Ordering::Relaxed),
        rseq: [rseq_abi_pointer, rseq_abi_size.into(), signature.into()],
        blocked,
        blocked_before,
        alternate_stack,
        pending,
        policy: way.number(),
        priority: priority.into(),
        nice: nice.into(),
        is_reset_on_fork: reset_on_fork,
        wish: task.wish().0,
        // As `syscall::numa` packs it: the mode, and whether it names node 0,
        // the only one.
        memory_policy: memory_policy as u32,
        memory_nodes: memory_policy >> 32,
        timer_slack: timer_slack.recorded(),
        io_priority: io_context
            .get()
            .map_or(0, |priority| priority.load(Ordering::Relaxed).into()),
        io_context: io_context
            .get()
            .map_or(Ok(0), |priority| numbers.priorities.number_of(priority))?,
        semaphores: undo.map_or(Ok(0), |undo| numbers.undos.number_of(&undo))?,
        has_no_new_privs: thread.no_new_privs(),
        limits: numbers.limits.number_of(thread)?,
        is_over_limit: over_nproc.load(Ordering::Relaxed),
        persona: persona.load(Ordering::Relaxed),
        login: [uid, session],
        used: recorded_usage(&used(task, thread)),
        serial: end.lock().as_ref().map_or(0, |end| end.serial),
    })
}

/// What `thread`, which is that of `task`, used itself.
pub fn used(task: &Task, thread: &Thread) -> Usage {
    Usage {
        time: thread.cpu_time(task),
        events: events_of(task),
        // The process has it.
        most_resident: 0,
    }
}

/// The signals that it blocks, and its `sigaltstack`.
struct Blocked {
    blocked: u64,
    blocked_before: Option<u64>,
    alternate_stack: [u64; 3],
}

fn blocked(signals: &ThreadSignals) -> Blocked {
    // Without `..`, as whoever adds a field has to see to it here.
    let ThreadSignals {
        mask,
        altstack,
        saved_mask,
        pending: _,
        // For a call that waits, and nobody rests in one.
        awaited: _,
    } = signals;
    let SigaltStack {
        ss_sp,
        ss_flags,
        ss_size,
        _pad: _,
    } = *altstack;
    Blocked {
        blocked: *mask,
        blocked_before: *saved_mask,
        alternate_stack: [ss_sp, ss_flags as u32 as u64, ss_size],
    }
}

pub fn credentials(
    number: u32,
    cred: &Cred,
    domains: &Domains,
    namespaces: &mut UserNamespaces,
) -> Result<parts::Credentials, Errno> {
    // Without `..`, as whoever adds a field has to see to it here.
    let Cred {
        uid,
        gid,
        euid,
        egid,
        suid,
        sgid,
        fsuid,
        fsgid,
        groups,
        inheritable,
        permitted,
        effective,
        bounding,
        ambient,
        securebits,
        user_ns,
        domain,
    } = cred;
    let mut others = list_of(groups.len())?;
    others.extend_from_slice(groups);
    Ok(parts::Credentials {
        number,
        users: [*uid, *euid, *suid, *fsuid],
        groups: [*gid, *egid, *sgid, *fsgid],
        others,
        inheritable: inheritable.bits(),
        permitted: permitted.bits(),
        effective: effective.bits(),
        bounding: bounding.bits(),
        ambient: ambient.bits(),
        securebits: securebits.bits(),
        user_namespace: namespaces.number_of(user_ns)?,
        domain: domains.number_of(domain.as_ref())?,
    })
}
