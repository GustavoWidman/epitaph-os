//! What a thread has to itself, but for its registers.

use core::sync::atomic::Ordering;

use ::sched::Scheduling;
use abi::{ptrace::RseqConfiguration, Errno, SigaltStack};
use cred::Cred;
use handover::parts;

use super::process::recorded_usage;
use crate::{
    kexec::memory::list_of,
    process::{cred::Login, signal, Thread, ThreadSignals},
    sched::Task,
};

/// The number of the only credentials.
const CREDENTIALS: u32 = 1;

/// `thread`, which is the one of `task`.
pub fn recorded(task: &Task, thread: &Thread, umask: u32) -> Result<parts::Thread, Errno> {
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
        comm: _,
        // `Thread::usage` has them.
        faults: _,
        io: _,
        shown_time: _,
        // `Debug::record` has them.
        context: _,
        // The survey found nothing in them.
        keyrings: _,
        seccomp: _,
        trace: _,
        rings: _,
        translation: _,
        store_bypass: _,
        branches: _,
        // The caller has what is in them.
        resources: _,
        // What follows from the rest.
        call_work: _,
        counted: _,
        cpu_next: _,
        places: _,
        parked: _,
        // What the thread is about to do or waits for. The one that asks for
        // the next kernel is in that call and has nothing of these.
        notify: _,
        owes_memory: _,
        lacks_room: _,
        exit_requested: _,
        resting: _,
        work: _,
        is_leaving: _,
        restart: _,
        may_restart: _,
        makes_again: _,
        resume: _,
        stake: _,
        vfork: _,
        end: _,
    } = thread;
    let pending = signal::recorded(signals, |signals| &signals.pending)?;
    let (blocked, alternate_stack) = blocked(&signals.lock());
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
    Ok(parts::Thread {
        tid: thread.tid(),
        process: process.pid(),
        credentials: CREDENTIALS,
        umask,
        started: started.as_nanos(),
        name: thread.padded_comm(),
        clear_child_tid: clear_child_tid.load(Ordering::Relaxed),
        robust_list: robust_list.load(Ordering::Relaxed),
        rseq: [rseq_abi_pointer, rseq_abi_size.into(), signature.into()],
        blocked,
        alternate_stack,
        pending,
        policy: way.number(),
        priority: priority.into(),
        nice: nice.into(),
        is_reset_on_fork: reset_on_fork,
        affinity: task.affinity().0,
        // As `syscall::numa` packs it: the mode, and whether it names node 0,
        // the only one.
        memory_policy: memory_policy as u32,
        memory_nodes: memory_policy >> 32,
        timer_slack: timer_slack.recorded(),
        io_priority: io_context
            .get()
            .map_or(0, |priority| priority.load(Ordering::Relaxed).into()),
        has_no_new_privs: thread.no_new_privs(),
        is_over_limit: over_nproc.load(Ordering::Relaxed),
        persona: persona.load(Ordering::Relaxed),
        login: [uid, session],
        used: recorded_usage(&thread.usage(task)),
    })
}

/// The signals that it blocks, and its `sigaltstack`.
fn blocked(signals: &ThreadSignals) -> (u64, [u64; 3]) {
    // Without `..`, as whoever adds a field has to see to it here.
    let ThreadSignals {
        mask,
        altstack,
        pending: _,
        // For calls that wait with another mask.
        saved_mask: _,
        awaited: _,
    } = signals;
    let SigaltStack {
        ss_sp,
        ss_flags,
        ss_size,
        _pad: _,
    } = *altstack;
    (*mask, [ss_sp, ss_flags as u32 as u64, ss_size])
}

pub fn credentials(cred: &Cred) -> Result<parts::Credentials, Errno> {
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
        // The survey found that it is the first one, and no domain.
        user_ns: _,
        domain: _,
    } = cred;
    let mut others = list_of(groups.len())?;
    others.extend_from_slice(groups);
    Ok(parts::Credentials {
        number: CREDENTIALS,
        users: [*uid, *euid, *suid, *fsuid],
        groups: [*gid, *egid, *sgid, *fsgid],
        others,
        inheritable: inheritable.bits(),
        permitted: permitted.bits(),
        effective: effective.bits(),
        bounding: bounding.bits(),
        ambient: ambient.bits(),
        securebits: securebits.bits(),
    })
}
