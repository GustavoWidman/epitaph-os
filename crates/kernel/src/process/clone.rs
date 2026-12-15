//! `clone`: new threads and processes. `fork`, `vfork`, `posix_spawn` and
//! `pthread_create` all arrive here.

use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use abi::{CloneFlags, Errno, Signal};

use super::{
    allocate_pid, current, limits::count_new_thread, Completion, Life, Mm, Pid, Process, Resources,
    Thread, ThreadSignals, NO_ALTSTACK,
};
use crate::{
    arch::{CurrentArch, TrapFrame, User, UserFrame},
    mm::VirtAddr,
    sched,
    terminal::job,
};

/// The flags `clone` acts on or accepts without effect.
const SUPPORTED: u64 = CloneFlags::CLONE_VM.0
    | CloneFlags::CLONE_FS.0
    | CloneFlags::CLONE_FILES.0
    | CloneFlags::CLONE_SIGHAND.0
    | CloneFlags::CLONE_VFORK.0
    | CloneFlags::CLONE_PARENT.0
    | CloneFlags::CLONE_THREAD.0
    | CloneFlags::CLONE_SYSVSEM.0
    | CloneFlags::CLONE_SETTLS.0
    | CloneFlags::CLONE_PARENT_SETTID.0
    | CloneFlags::CLONE_CHILD_CLEARTID.0
    | CloneFlags::CLONE_DETACHED.0
    | CloneFlags::CLONE_UNTRACED.0
    | CloneFlags::CLONE_CHILD_SETTID.0
    | CloneFlags::CLONE_IO.0;
/// Namespaces, which the kernel does not have.
const NAMESPACES: u64 = CloneFlags::CLONE_NEWNS.0
    | CloneFlags::CLONE_NEWCGROUP.0
    | CloneFlags::CLONE_NEWUTS.0
    | CloneFlags::CLONE_NEWIPC.0
    | CloneFlags::CLONE_NEWUSER.0
    | CloneFlags::CLONE_NEWPID.0
    | CloneFlags::CLONE_NEWNET.0
    | CloneFlags::CLONE_NEWTIME.0;

/// A `clone` or `clone3` request in one form.
#[derive(Clone, Copy, Debug, Default)]
pub struct CloneArgs {
    /// Flags without the exit signal.
    pub flags: u64,
    /// The signal the parent gets when the child ends; 0 for none.
    pub exit_signal: u64,
    /// The child's stack pointer; 0 keeps the caller's.
    pub stack: u64,
    pub parent_tid: u64,
    pub child_tid: u64,
    pub tls: u64,
}

impl CloneArgs {
    fn has(&self, flag: CloneFlags) -> bool {
        self.flags & flag.0 != 0
    }

    fn validate(&self) -> Result<(), Errno> {
        if self.flags & NAMESPACES != 0 {
            return Err(Errno::EPERM);
        }
        if self.flags & !SUPPORTED != 0 || self.exit_signal > 64 {
            return Err(Errno::EINVAL);
        }
        if self.has(CloneFlags::CLONE_SIGHAND) && !self.has(CloneFlags::CLONE_VM) {
            return Err(Errno::EINVAL);
        }
        if self.has(CloneFlags::CLONE_THREAD) && !self.has(CloneFlags::CLONE_SIGHAND) {
            return Err(Errno::EINVAL);
        }
        if self.has(CloneFlags::CLONE_PARENT) && current().process().pid() == 1 {
            return Err(Errno::EINVAL);
        }
        Ok(())
    }
}

/// Starts a thread, in the caller's process with `CLONE_THREAD` and in a
/// new child process otherwise, that returns 0 to user mode from a copy of
/// `frame`. Returns the new thread's id. With `CLONE_VFORK`, returns only
/// once the child has called `execve` or exited.
pub fn clone(frame: &TrapFrame, args: CloneArgs) -> Result<Pid, Errno> {
    args.validate()?;
    let current = current();
    let thread = current.thread();
    let parent = current.process();

    let cred = thread.cred();
    let counted = count_new_thread(parent, &cred)?;

    let mm = thread.mm();
    let mm = if args.has(CloneFlags::CLONE_VM) {
        mm
    } else {
        let space = mm.with(|space| space.fork())?;
        Mm::new(space)
    };
    let files = thread.files();
    let files = if args.has(CloneFlags::CLONE_FILES) {
        files
    } else {
        Arc::new(files.fork())
    };
    let fs = thread.fs();
    let fs = if args.has(CloneFlags::CLONE_FS) {
        fs
    } else {
        Arc::new(fs.fork())
    };

    let process = if args.has(CloneFlags::CLONE_THREAD) {
        parent.clone()
    } else {
        let handlers = parent.signal_handlers();
        let handlers = if args.has(CloneFlags::CLONE_SIGHAND) {
            handlers
        } else {
            handlers.copy()
        };
        let (family_parent, exit_signal) = if args.has(CloneFlags::CLONE_PARENT) {
            let grandparent = parent.parent().ok_or(Errno::EINVAL)?;
            (grandparent, parent.exit_signal)
        } else {
            let signal = (args.exit_signal != 0).then_some(Signal(args.exit_signal as u32));
            (parent.clone(), signal)
        };
        let child = Process::new(
            Arc::downgrade(&family_parent),
            exit_signal,
            parent.group(),
            cred.clone(),
            parent.personality(),
            *parent.rlimits.lock(),
            handlers,
        );
        job::inherit(parent, &child);
        // The death signal starts afresh.
        let undumpable = parent.controls.undumpable.load(Ordering::Relaxed);
        child
            .controls
            .undumpable
            .store(undumpable, Ordering::Relaxed);
        for (of_child, of_parent) in [
            (
                &child.controls.oom_score_adj,
                &parent.controls.oom_score_adj,
            ),
            (
                &child.controls.oom_score_adj_min,
                &parent.controls.oom_score_adj_min,
            ),
        ] {
            of_child.store(of_parent.load(Ordering::Relaxed), Ordering::Relaxed);
        }
        child
    };
    let tid = if args.has(CloneFlags::CLONE_THREAD) {
        allocate_pid()
    } else {
        process.pid
    };

    let (mask, altstack) = thread.with_signals(|signals| (signals.mask, signals.altstack));
    // A thread on its own stack starts without the caller's alternate
    // signal stack; a forked or vforked child keeps it.
    let shares_stack =
        args.flags & (CloneFlags::CLONE_VM.0 | CloneFlags::CLONE_VFORK.0) != CloneFlags::CLONE_VM.0;
    let mut context = CurrentArch::new_user_context();
    unsafe { CurrentArch::save_user_context(&mut context) };
    if args.has(CloneFlags::CLONE_SETTLS) {
        CurrentArch::set_context_tls(&mut context, args.tls);
    }
    let child = Thread::new(
        tid,
        process.clone(),
        cred,
        counted,
        Resources::new(Some(mm.clone()), files, fs),
        ThreadSignals::new(mask, if shares_stack { altstack } else { NO_ALTSTACK }),
        context,
    );
    child.set_comm(&thread.comm());
    if args.has(CloneFlags::CLONE_CHILD_CLEARTID) {
        child.set_clear_child_tid(args.child_tid);
    }
    let vfork = args.has(CloneFlags::CLONE_VFORK).then(Completion::new);
    *child.vfork.lock() = vfork.clone();

    let tid_bytes = tid.to_ne_bytes();
    if args.has(CloneFlags::CLONE_CHILD_SETTID) {
        mm.with(|space| space.copy_to_user(VirtAddr::new(args.child_tid), &tid_bytes))?;
    }
    if args.has(CloneFlags::CLONE_PARENT_SETTID) {
        thread
            .mm()
            .with(|space| space.copy_to_user(VirtAddr::new(args.parent_tid), &tid_bytes))?;
    }

    let mut child_frame = *frame;
    child_frame.set_return(0);
    if args.stack != 0 {
        child_frame.set_sp(args.stack);
    }

    if !Arc::ptr_eq(&process, parent) {
        process
            .family
            .lock()
            .parent
            .upgrade()
            .expect("the parent is alive while it clones")
            .family
            .lock()
            .children
            .push(process.clone());
    }
    let task = sched::new_user_task("user", child, current.task().affinity(), move || {
        enter_child(child_frame)
    })
    .map_err(|_| Errno::ENOMEM)?;
    // The thread joins its process before it can run on another CPU. An
    // `exit_group` that went over the threads before this one joined left
    // it to see the exit on its way to user mode.
    {
        let mut threads = process.threads.lock();
        let child = task.user().expect("a user task");
        child.inherit_limits(thread);
        threads.push(task.clone());
    }
    if matches!(process.life(), Life::Exiting(_)) {
        task.user().expect("a user task").notify();
    }
    sched::wake(&task);

    if let Some(vfork) = vfork {
        // Signals wait until the child lets go of the address space; only
        // an exit stops the wait.
        vfork.finished.wait_until(|| {
            (vfork.is_done() || matches!(parent.life(), Life::Exiting(_))).then_some(())
        });
    }
    Ok(tid)
}

/// The first code a new thread runs: its registers are the parent's at the
/// `clone`, with 0 for the result.
fn enter_child(frame: TrapFrame) {
    let slot = sched::current().trap_frame();
    // SAFETY: the slot at the top of this task's own stack holds no frame
    // yet, and nothing else writes it.
    let slot = unsafe {
        *slot = frame;
        &mut *slot
    };
    crate::trap::return_to_user(slot);
    unsafe { CurrentArch::enter_user(slot) }
}
