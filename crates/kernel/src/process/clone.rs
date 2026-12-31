//! `clone`: new threads and processes. `fork`, `vfork`, `posix_spawn` and
//! `pthread_create` all arrive here.

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};

use abi::{ptrace::TraceEvent, CloneFlags, Errno, OpenFlags, Signal};
use cred::{Capability, Cred};

use super::{
    current,
    limits::{count_new_thread, Counted},
    membership::Birthplace,
    pid,
    rest::{self, GoesOn},
    signal::{self, SI_KERNEL},
    trace, Birth, Completion, Life, Pid, Process, Resources, Thread, ThreadSignals, NO_ALTSTACK,
};
use crate::{
    arch::{Arch, Cpu, CurrentArch, TrapFrame, User, UserFrame},
    cgroup::memory,
    mm::{stack::KernelStack, VirtAddr},
    namespace::{self, PidNs},
    perf,
    pidfd::{self, PidFd},
    sched::{self, Task},
    syscall::keys,
    uaccess, vdso,
};

static FORKS: AtomicU64 = AtomicU64::new(0);

/// Successful clones since boot, including threads.
pub fn forks() -> u64 {
    FORKS.load(Ordering::Relaxed)
}

/// The flags `clone` acts on or accepts without effect.
const SUPPORTED: u64 = CloneFlags::CLONE_VM.0
    | CloneFlags::CLONE_FS.0
    | CloneFlags::CLONE_FILES.0
    | CloneFlags::CLONE_SIGHAND.0
    | CloneFlags::CLONE_PIDFD.0
    | CloneFlags::CLONE_PTRACE.0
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
    | CloneFlags::CLONE_IO.0
    | CloneFlags::CLONE_CLEAR_SIGHAND.0
    | CloneFlags::CLONE_INTO_CGROUP.0
    | CloneFlags::CLONE_AUTOREAP.0
    | CloneFlags::CLONE_NNP.0
    | CloneFlags::CLONE_PIDFD_AUTOKILL.0
    | CloneFlags::CLONE_EMPTY_MNTNS.0
    | namespace::KINDS;

/// A `clone` or `clone3` request in one form.
#[derive(Clone, Debug, Default)]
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
    /// Where `CLONE_PIDFD` writes the descriptor.
    pub pidfd: u64,
    /// The numbers the child must have, from its own pid namespace up.
    pub tids: Vec<Pid>,
    /// The directory of the child's control group, for `CLONE_INTO_CGROUP`.
    pub cgroup: i32,
}

impl CloneArgs {
    fn has(&self, flag: CloneFlags) -> bool {
        self.flags & flag.0 != 0
    }

    fn validate(&self) -> Result<(), Errno> {
        if self.flags & !SUPPORTED != 0 || self.exit_signal > 64 {
            return Err(Errno::EINVAL);
        }
        let autoreap = self.has(CloneFlags::CLONE_AUTOREAP);
        let nnp = self.has(CloneFlags::CLONE_NNP);
        if autoreap && (self.exit_signal != 0 || self.has(CloneFlags::CLONE_PARENT))
            || (autoreap || nnp) && self.has(CloneFlags::CLONE_THREAD)
            || self.has(CloneFlags::CLONE_PARENT) && current().process().autoreap
        {
            return Err(Errno::EINVAL);
        }
        if self.has(CloneFlags::CLONE_PIDFD_AUTOKILL) {
            if !self.has(CloneFlags::CLONE_PIDFD) || !autoreap {
                return Err(Errno::EINVAL);
            }
            if !nnp {
                current()
                    .thread()
                    .cred()
                    .require_here(Capability::SysAdmin)?;
            }
        }
        // A new tree of mounts takes a root and a working directory in it,
        // and who is in a new user namespace may change them.
        let apart = CloneFlags::CLONE_NEWNS.0 | CloneFlags::CLONE_NEWUSER.0;
        if self.flags & apart != 0 && self.has(CloneFlags::CLONE_FS) {
            return Err(Errno::EINVAL);
        }
        // Threads of one process are in the same.
        let of_process = CloneFlags::CLONE_NEWUSER.0 | CloneFlags::CLONE_NEWPID.0;
        if self.flags & of_process != 0 && self.has(CloneFlags::CLONE_THREAD) {
            return Err(Errno::EINVAL);
        }
        // Semaphores of one namespace are no business of those of another.
        if self.has(CloneFlags::CLONE_NEWIPC) && self.has(CloneFlags::CLONE_SYSVSEM) {
            return Err(Errno::EINVAL);
        }
        if self.has(CloneFlags::CLONE_SIGHAND)
            && (!self.has(CloneFlags::CLONE_VM) || self.has(CloneFlags::CLONE_CLEAR_SIGHAND))
        {
            return Err(Errno::EINVAL);
        }
        if self.has(CloneFlags::CLONE_THREAD) && !self.has(CloneFlags::CLONE_SIGHAND) {
            return Err(Errno::EINVAL);
        }
        // The siblings of the first process of a pid namespace would have
        // nobody to take their orphans.
        if self.has(CloneFlags::CLONE_PARENT) && current().process().spared() {
            return Err(Errno::EINVAL);
        }
        if self.has(CloneFlags::CLONE_PIDFD)
            && (self.has(CloneFlags::CLONE_DETACHED)
                || self.has(CloneFlags::CLONE_PARENT_SETTID) && self.pidfd == self.parent_tid)
        {
            return Err(Errno::EINVAL);
        }
        if self.has(CloneFlags::CLONE_SETTLS) && !CurrentArch::takes_tls(self.tls) {
            return Err(Errno::EPERM);
        }
        Ok(())
    }
}

/// Starts a thread, in the caller's process with `CLONE_THREAD` and in a
/// new child process otherwise, that returns 0 to user mode from a copy of
/// `frame`. Returns the new thread's id. With `CLONE_VFORK`, returns only
/// once the child has called `execve` or exited.
pub fn clone(frame: &mut TrapFrame, mut args: CloneArgs) -> Result<Pid, Errno> {
    if args.has(CloneFlags::CLONE_EMPTY_MNTNS) {
        args.flags |= CloneFlags::CLONE_NEWNS.0;
    }
    args.validate()?;
    let current = current();
    let thread = current.thread();
    let parent = current.process();
    let event = trace::clone_event(args.flags, args.exit_signal);
    let ends_with_tracer = trace::ends_with_tracer(thread);
    let sibling = args.has(CloneFlags::CLONE_THREAD);
    let making = match sibling {
        true => None,
        false => Some(signal::Making::begin(thread)?),
    };

    let mut cred = thread.cred();
    if args.has(CloneFlags::CLONE_NEWUSER) {
        let mounts = thread.namespaces().mounts.clone();
        cred = Arc::new(namespace::new_user(&cred, &thread.fs().root(), &mounts)?);
    }
    let counted = count_new_thread(parent, &cred)?;
    let into = match args.has(CloneFlags::CLONE_INTO_CGROUP) {
        true => Some(thread.files().get(args.cgroup)?),
        false => None,
    };
    let birthplace = Birthplace::reserve(thread, into.as_deref(), sibling)?;

    let mm = thread.mm();
    let mm = if args.has(CloneFlags::CLONE_VM) {
        mm
    } else {
        memory::patiently(|| mm.fork())?
    };
    let files = thread.files();
    let files = if args.has(CloneFlags::CLONE_FILES) {
        files
    } else {
        Arc::new(memory::patiently(|| files.try_fork())?)
    };
    let fs = thread.fs();
    let fs = if args.has(CloneFlags::CLONE_FS) {
        fs.share();
        fs
    } else {
        Arc::new(fs.fork())
    };
    let namespaces = thread
        .namespaces()
        .with_new(args.flags, &cred, &fs, parent.pid_ns())?;
    let namespaces = match namespaces.changes_time() && !args.has(CloneFlags::CLONE_VM) {
        true => {
            let clocks_apart = !namespaces.time_for_children.is_initial();
            mm.with(|space| vdso::change(space, clocks_apart))?;
            namespaces.with_new_time()
        }
        false => namespaces,
    };
    let stack = memory::patiently(|| sched::user_stack().map_err(|_| Errno::ENOMEM))?;
    let pid_ns = &namespaces.pids;
    if sibling && pid_ns != parent.pid_ns() {
        return Err(Errno::EINVAL);
    }
    may_number(&thread.cred(), pid_ns, args.tids.len())?;
    let number = pid::born_in(pid_ns, &args.tids)?;
    let identity = number.identity().clone();
    let tid = identity.pid();
    let (process, family_parent) = if sibling {
        (parent.clone(), None)
    } else {
        let handlers = parent.signal_handlers();
        let handlers = if args.has(CloneFlags::CLONE_SIGHAND) {
            handlers
        } else {
            handlers.copy()
        };
        if args.has(CloneFlags::CLONE_CLEAR_SIGHAND) {
            handlers.reset_caught();
        }
        let (family_parent, exit_signal, parent_execs) = if args.has(CloneFlags::CLONE_PARENT) {
            let family = parent.family.lock();
            let grandparent = family.parent.upgrade().ok_or(Errno::EINVAL)?;
            (grandparent, family.exit_signal, family.parent_execs)
        } else {
            let signal = (args.exit_signal != 0).then_some(Signal(args.exit_signal as u32));
            (parent.clone(), signal, parent.execs.load(Ordering::Relaxed))
        };
        let mother = if args.has(CloneFlags::CLONE_PARENT) {
            parent.mother.lock().clone()
        } else {
            Arc::downgrade(current.task())
        };
        let birth = Birth {
            autoreap: args.has(CloneFlags::CLONE_AUTOREAP),
            parent: Arc::downgrade(&family_parent),
            mother,
            exit_signal,
            parent_execs,
            group: parent.group(),
            cred: cred.clone(),
            personality: parent.personality(),
            is_native: parent.is_native(),
            rlimits: parent.rlimits.all(),
            signal_handlers: handlers,
        };
        let child = Process::new(identity.clone(), birth);
        let randomized = parent.state.lock().randomized;
        child.state.lock().randomized = randomized;
        child.oom.inherit(&parent.oom);
        (child, Some(family_parent))
    };

    let mut resources = Resources::new(Some(mm.clone()), files, fs, namespaces);
    if args.has(CloneFlags::CLONE_SYSVSEM) {
        resources.undo = Some(thread.semaphore_undo());
    }
    let parts = Parts {
        tid,
        process: process.clone(),
        // Kept here too, so that the thread lets go of nothing when it gets
        // the limits of its maker.
        cred: cred.clone(),
        counted,
        resources,
        stack,
    };
    let heritage = perf::heritage(thread, sibling)?;
    let Made { task, pidfd, vfork } = new_thread(frame, &args, thread, parts)?;

    // Nothing fails from here on, so nobody finds a child that never runs.
    heritage.go_to(&task);
    perf::made(current.task(), &task);
    FORKS.fetch_add(1, Ordering::Relaxed);
    if let Some(pidfd) = pidfd {
        pidfd.keep();
    }
    // As on Linux, an address that takes no id only goes without it.
    if args.has(CloneFlags::CLONE_CHILD_SETTID) {
        let at = VirtAddr::new(args.child_tid);
        let _ = mm.with_faults(|space| space.store_word(at, identity.own() as u32));
    }
    // The child is the last to hold its memory, and takes it down itself.
    drop(mm);
    if args.has(CloneFlags::CLONE_PARENT_SETTID) {
        let _ = uaccess::write(args.parent_tid, &identity.shown(parent.pid_ns()));
    }
    // The thread joins its process before it can run on another CPU. An
    // `exit_group` that went over the threads before this one joined left
    // it to see the exit on its way to user mode.
    match family_parent {
        Some(family_parent) => {
            process.hold_numbers();
            if identity.is_reaper() {
                identity.ns().set_reaper(&process);
            }
            join_family(&process, family_parent, parent);
            let condemned = birthplace.add_process(thread, &process, &task);
            if condemned || identity.ns().is_closed() {
                let _ = signal::send_process(&process, signal::info(Signal::SIGKILL, SI_KERNEL));
            }
        }
        None => {
            identity.ns().hold(tid);
            birthplace.add_thread(thread, &task);
            // A thread that another has end, to run a program, leaves things
            // as they are in the middle of making this one, which must not
            // come upon them.
            if signal::is_to_end(thread) {
                signal::end_thread(&task);
            }
        }
    }
    if let Some(making) = making {
        making.finish(&process);
    }
    drop(number);
    if event.is_some() || args.has(CloneFlags::CLONE_PTRACE) {
        trace::inherit(thread, &task, ends_with_tracer);
    }
    // Whoever stopped the process may have gone over its threads before.
    let runs = matches!(process.life(), Life::Running);
    if !runs || process.membership().freezing() {
        task.user().expect("a user task").notify();
    }
    // The caller may not be in user mode again before the child is done, or its
    // tracer lets it go on. So the child settles what it owes of memory, too, as
    // that may do nothing but the same.
    if thread.owes_memory() {
        task.user().expect("a user task").owe_memory();
    }
    sched::wake(&task);
    drop(task);

    let told = || trace::tracer_ns(thread).map_or(0, |ns| identity.shown(&ns) as u64);
    if let Some(event) = event {
        trace::event(frame, event, told());
    }
    if let Some(runs) = vfork {
        let behind = Behind { child: tid, runs };
        if behind.is_let_go() {
            trace::event(frame, TraceEvent::PTRACE_EVENT_VFORK_DONE, told());
        }
    }
    Ok(identity.shown(parent.pid_ns()))
}

/// What a thread waits for that made another one with `CLONE_VFORK`.
pub(super) struct Behind {
    pub child: Pid,
    /// It runs another program, or has ended.
    pub runs: Arc<Completion>,
}

impl Behind {
    /// Waits, and reports whether the child let the caller go. Signals wait
    /// until then; only the end of the process or of this thread stops the
    /// wait.
    fn is_let_go(&self) -> bool {
        let Self { child, runs } = self;
        let current = current();
        let (thread, process) = (current.thread(), current.process());
        let ends = || matches!(process.life(), Life::Exiting(_)) || signal::is_to_end(thread);
        let over = || runs.is_done() || ends();
        thread.while_resting(|| loop {
            let changed = || (over() || rest::is_due(thread)).then_some(());
            runs.finished.wait_until(changed);
            if over() {
                break;
            }
            rest::stand(thread, GoesOn::WithChild(*child));
        });
        runs.is_done()
    }

    /// Goes on with the wait that began under the last kernel.
    pub fn wait(self) {
        if self.is_let_go() {
            // SAFETY: the frame is in the stack of the task itself, which has
            // not been to user mode.
            let frame = unsafe { &mut *sched::current().trap_frame() };
            let told = self.child as u64;
            trace::event(frame, TraceEvent::PTRACE_EVENT_VFORK_DONE, told);
        }
    }
}

/// What `clone` got together for a new thread.
struct Parts {
    tid: Pid,
    process: Arc<Process>,
    cred: Arc<Cred>,
    counted: Counted,
    resources: Resources,
    stack: KernelStack,
}

/// A new thread that nobody finds yet.
struct Made {
    task: Arc<Task>,
    /// The descriptor of `CLONE_PIDFD`.
    pidfd: Option<NewFd>,
    /// What the caller waits for with `CLONE_VFORK`.
    vfork: Option<Arc<Completion>>,
}

/// What the thread starts with that the caller's `thread` asks for, from its own
/// or from `args`. It is never inlined, so that the thread and its registers are
/// in no frame that is still there when the task is made.
#[inline(never)]
fn copy_thread(
    args: &CloneArgs,
    thread: &Thread,
    tid: Pid,
    process: Arc<Process>,
    cred: Arc<Cred>,
    counted: Counted,
    resources: Resources,
) -> Box<Thread> {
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
    let child = Box::new(Thread::new(
        tid,
        process,
        cred,
        Some(counted),
        resources,
        ThreadSignals::new(mask, if shares_stack { altstack } else { NO_ALTSTACK }),
        context,
    ));
    if let Some(context) = thread.io_context.get() {
        let priority = context.load(Ordering::Relaxed);
        if args.has(CloneFlags::CLONE_IO) {
            child.io_context.call_once(|| context.clone());
        } else if priority != 0 {
            child.io_context.call_once(|| Arc::new(priority.into()));
        }
    }
    let persona = thread.persona.load(Ordering::Relaxed);
    child.persona.store(persona, Ordering::Relaxed);
    *child.login.lock() = *thread.login.lock();
    child.set_comm(&thread.comm());
    let policy = thread.policy.load(Ordering::Relaxed);
    child.policy.store(policy, Ordering::Relaxed);
    child.timer_slack.inherit(&thread.timer_slack);
    child.store_bypass.inherit(&thread.store_bypass);
    child.branches.inherit(&thread.branches);
    if args.has(CloneFlags::CLONE_NNP) {
        child.set_no_new_privs();
    }
    child.set_translated(thread.is_translated());
    // A thread in the same memory registers structures of its own.
    if !args.has(CloneFlags::CLONE_VM) {
        child.rseq.inherit(&thread.rseq);
        child.translation.inherit(&thread.translation);
    }
    *child.keyrings.lock() = match args.has(CloneFlags::CLONE_THREAD) {
        true => keys::for_thread(thread),
        false => thread.keyrings.lock().for_process(),
    };
    if args.has(CloneFlags::CLONE_CHILD_CLEARTID) {
        child.set_clear_child_tid(args.child_tid);
    }
    child
}

/// Makes the thread that the caller's `thread` asks for.
#[inline(never)]
fn new_thread(
    frame: &TrapFrame,
    args: &CloneArgs,
    thread: &Thread,
    parts: Parts,
) -> Result<Made, Errno> {
    let child = copy_thread(
        args,
        thread,
        parts.tid,
        parts.process.clone(),
        parts.cred,
        parts.counted,
        parts.resources,
    );
    let vfork = args.has(CloneFlags::CLONE_VFORK).then(Completion::new);
    *child.vfork.lock() = vfork.clone();

    let pidfd = if args.has(CloneFlags::CLONE_PIDFD) {
        let target = if args.has(CloneFlags::CLONE_THREAD) {
            PidFd::of_thread(parts.process, child.end())
        } else {
            PidFd::of_process(parts.process)
        };
        let flags = if args.has(CloneFlags::CLONE_PIDFD_AUTOKILL) {
            OpenFlags::O_TRUNC
        } else {
            OpenFlags::empty()
        };
        Some(NewFd::install(target, args.pidfd, flags)?)
    } else {
        None
    };

    let mut child_frame = *frame;
    child_frame.set_return(0);
    if args.stack != 0 {
        child_frame.set_sp(args.stack);
    }

    let cpus = current().task().wish();
    let body = move || start_child(child_frame);
    let task = sched::new_user_task("user", parts.stack, child, cpus, body);
    Ok(Made { task, pidfd, vfork })
}

/// `EPERM` unless a caller with `cred` may choose numbers in `levels` pid
/// namespaces from `ns` up.
fn may_number(cred: &Cred, ns: &PidNs, levels: usize) -> Result<(), Errno> {
    let up = core::iter::successors(Some(ns), |ns| ns.parent());
    for ns in up.take(levels) {
        if !cred.capable_in(ns.owner(), Capability::CheckpointRestore) {
            cred.require_in(ns.owner(), Capability::SysAdmin)?;
        }
    }
    Ok(())
}

/// Makes `child` a child of `parent`, which is `caller` or, with
/// `CLONE_PARENT`, its parent. That one may end meanwhile and leave
/// `caller` to init, and then `child` goes there too.
fn join_family(child: &Arc<Process>, mut parent: Arc<Process>, caller: &Arc<Process>) {
    loop {
        {
            let mut family = parent.family.lock();
            let still = Arc::ptr_eq(&parent, caller)
                || family.children.iter().any(|one| Arc::ptr_eq(one, caller));
            if still {
                family.children.push_back(child.clone());
                return;
            }
        }
        core::hint::spin_loop();
        if let Some(next) = caller.parent() {
            let mut family = child.family.lock();
            child.set_parent(&mut family, &next);
            // The caller has that from its new parent, too.
            family.exit_signal = (!child.autoreap).then_some(Signal::SIGCHLD);
            drop(family);
            parent = next;
        }
    }
}

/// The descriptor `CLONE_PIDFD` makes, which a `clone` that fails takes
/// back.
struct NewFd {
    fd: i32,
    kept: bool,
}

impl NewFd {
    /// Opens `target` and writes its descriptor to `address`.
    fn install(target: PidFd, address: u64, flags: OpenFlags) -> Result<NewFd, Errno> {
        let fd = pidfd::install(target, flags)?;
        let new = NewFd { fd, kept: false };
        uaccess::write(address, &fd)?;
        Ok(new)
    }

    fn keep(mut self) {
        self.kept = true;
    }
}

impl Drop for NewFd {
    fn drop(&mut self) {
        if !self.kept {
            let _ = current().thread().files().close(self.fd);
        }
    }
}

/// The first code a new thread runs: its registers are the parent's at the
/// `clone`, with 0 for the result.
fn start_child(frame: TrapFrame) -> sched::Next {
    // SAFETY: the slot at the top of this task's own stack holds no frame
    // yet, and nothing else writes it.
    unsafe { *sched::current().trap_frame() = frame };
    enter_user
}

/// Has the calling thread, which is new, run in user mode, with the registers
/// in its trap frame.
pub(super) fn enter_user() -> ! {
    // SAFETY: the frame is in the stack of the task itself, and whoever
    // filled it in is done.
    let frame = unsafe { &mut *sched::current().trap_frame() };
    crate::trap::return_to_user(frame);
    // SAFETY: the frame is the task's own, and complete.
    unsafe { CurrentArch::enter_user(frame) }
}

/// Has the calling thread, which another kernel left, go on in user mode with
/// the registers in its trap frame, or in the call that they have.
pub(super) fn go_on() -> ! {
    // SAFETY: the frame is in the stack of the task itself, and whoever
    // filled it in is done.
    let frame = unsafe { &mut *sched::current().trap_frame() };
    let current = current();
    let thread = current.thread();
    let restart = thread.take_restart();
    // First, so that a thaw meanwhile finds it at rest.
    if thread.is_resting() {
        CurrentArch::cpu().enable_interrupts();
        signal::wait_while_frozen(thread, GoesOn::ToUser(restart));
    }
    drop(current);
    crate::trap::go_on(frame, restart);
    // SAFETY: the frame is the task's own, and complete.
    unsafe { CurrentArch::enter_user(frame) }
}
