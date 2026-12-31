use alloc::{
    boxed::Box,
    sync::{Arc, Weak},
    vec,
    vec::Vec,
};
use core::sync::atomic::{AtomicBool, Ordering};

use abi::{Errno, OpenFlags, AT_FDCWD};
use cred::{record::Arrived as UserNamespaces, Cred};
use handover::Record;
use vfs::{Caller, FdTable, FsContext, Vfs};

use super::{
    arrive, clone::enter_user, exit_thread, limits, pid, rest, table, work, Birth, Completion,
    Counted, ExitStatus, Group, Mm, Pid, Process, Resources, SignalHandlers, Thread, ThreadSignals,
    NO_ALTSTACK,
};
use crate::{
    arch::{CurrentArch, User},
    cgroup::{self, record::Paying},
    cmdline, epoll,
    exec::{self, Strings},
    fanotify, fatal,
    fs::{self, places::Arrived, resume},
    inotify,
    kexec::{programs::pages_to_make, steps},
    log,
    mm::{
        self,
        frame::Purpose,
        paging::MapError,
        stack::{KernelStack, LARGE_STACK_PAGES},
        PAGE_SIZE,
    },
    namespace::{Identity, Namespaces, NetNs},
    netdev::{known, made},
    percpu::CpuSet,
    procfs::settings,
    sched::{self, Task},
    time, trial, vdso,
};

const INIT_ENV: [&[u8]; 3] = [b"PATH=/bin:/sbin", b"HOME=/root", b"TERM=vt100"];

/// Mounts the root filesystem and starts PID 1 on a new task,
/// with descriptors 0, 1 and 2 open on the console. As on Linux, the
/// console is nobody's controlling terminal until a session leader asks
/// for it with `TIOCSCTTY`. If the last kernel `left` PID 1, that one goes on
/// instead.
pub fn start_init(mut left: Option<Box<Record>>) {
    work::start_orphans();
    let arrived = left.as_deref_mut().map(groups_and_files);
    let (mut arrived, paying) = arrived.unwrap_or_default();
    let (vfs, rdinit) = fs::init(&mut arrived, left.as_deref_mut());
    steps::end("mounts");
    epoll::init();
    inotify::init();
    fanotify::init();
    // What nobody uses is let go of at the end.
    start_first(left.map(|record| (record, paying)), arrived, vfs, rdinit);
}

/// Has the groups and the filesystems of `record` go on, and returns those with
/// who pays for the memory. It is never inlined, so that what it needs is not
/// on the stack below the mount of the root.
#[inline(never)]
fn groups_and_files(record: &mut Record) -> (Arrived, Paying) {
    cgroup::record::arrive(record)
        .unwrap_or_else(|error| crate::fail(format_args!("cannot go on with the groups: {error}")));
    steps::end("control groups");
    let order = resume::order(record);
    let mut paying = Paying::of(record);
    // Each frame has one owner so far, for the one place that names it.
    let mut own = |frame, kind| paying.charge(frame, kind);
    let in_memory = fs::memory::arrive(record, &mut own).unwrap_or_else(|error| {
        crate::fail(format_args!("cannot go on with the files: {error}"));
    });
    steps::end("files in memory");
    // The root may be on one of their disks, and is that filesystem then.
    let on_disks = resume::all(record, order, &in_memory);
    cgroup::record::go_on_with_disks(record);
    steps::end("filesystems on disks");
    let users = UserNamespaces::of(&record.user_namespaces).unwrap_or_else(|why| {
        crate::fail(format_args!("cannot go on with the user namespaces: {why}"));
    });
    (Arrived::new(on_disks, in_memory, users), paying)
}

/// Starts the first process, whose root is that of `vfs`. It is never inlined,
/// so that the process is not in the frame of `start_init`.
#[inline(never)]
fn start_first(
    left: Option<(Box<Record>, Paying)>,
    arrived: Arrived,
    vfs: &'static Vfs,
    rdinit: Option<&'static str>,
) {
    let namespaces = Namespaces::initial(vfs.mounts().clone());
    if let Some((record, paying)) = left {
        if !record.processes.is_empty() {
            // Whoever pays for memory is a process.
            let number = pid::unused_in(&record);
            let fs = Arc::new(FsContext::new(vfs.root()));
            let made = run_apart(number, fs, namespaces, move || {
                go_on(record, paying, arrived, vfs)
            });
            return made.unwrap_or_else(|why| {
                crate::fail(format_args!("cannot make programs: {why:?}"));
            });
        }
        if let Err(error) = namespaces.uts.go_on_as(&record.machine) {
            crate::fail(format_args!("cannot take the machine's names: {error:?}"));
        }
        fatal::has_taken_over();
    }
    let number = pid::allocate().expect("no process has taken an id");
    debug_assert_eq!(number.get(), 1);
    let files = Arc::new(FdTable::new(vfs::DEFAULT_NOFILE));
    let fs_context = Arc::new(FsContext::new(vfs.root()));
    let cred = Arc::new(Cred::root());
    let caller = Caller {
        fs: &fs_context,
        files: &files,
        cred: &cred,
    };
    for _ in 0..3 {
        if let Err(err) = vfs.openat(&caller, AT_FDCWD, b"/dev/console", OpenFlags::O_RDWR, 0) {
            log!(
                Emergency,
                "Epitaph init failed: cannot open /dev/console: {err:?}"
            );
            return;
        }
    }
    match orphan(&number, None, files, fs_context, namespaces, move || {
        run_init(rdinit)
    }) {
        Ok((process, task)) => {
            process.publish();
            process.begin_with(&task);
            sched::wake(&task);
        }
        Err(err) => log!(Emergency, "Epitaph init failed: no kernel stack: {err:?}"),
    }
}

/// Has the processes go on that the last kernel left in `record`. There is no
/// way back: their memory is nowhere else.
fn go_on(record: Box<Record>, mut paying: Paying, mut files: Arrived, vfs: &Vfs) {
    if let Err(why) = known::wait_for_all() {
        crate::fail(format_args!("cannot go on with the network: {why}"));
    }
    steps::end("cards found");
    if let Err(why) = known::go_on(&record, &files) {
        crate::fail(format_args!("cannot go on with a network namespace: {why}"));
    }
    if let Err(why) = made::go_on(&record, |net| files.net(net)) {
        crate::fail(format_args!("cannot go on with the network: {why}"));
    }
    steps::end("interfaces");
    // For a test that what the last kernel counted is enough.
    #[cfg(feature = "handover")]
    let held = (crate::cmdline::value("epitaph.handover") == Some("tight"))
        .then(|| mm::taken::Held::all_but(pages_to_make(&record) as usize));
    let start = time::now();
    #[cfg(feature = "handover")]
    let (entered, taken) = mm::taken::by(|| make(&record, &mut paying, &mut files, vfs));
    #[cfg(not(feature = "handover"))]
    let entered = make(&record, &mut paying, &mut files, vfs);
    drop(paying);
    #[cfg(feature = "handover")]
    drop(held);
    let took = time::now().saturating_duration_since(start);
    let left = mm::stats().free_bytes;
    let counted = pages_to_make(&record) * PAGE_SIZE as u64;
    log!(
        Info,
        "Epitaph goes on with {} processes and {} threads, made in {} us, \
         with {} KiB counted for them and {} KiB left",
        record.processes.len(),
        entered.threads.len(),
        took.as_micros(),
        counted / 1024,
        left / 1024
    );
    #[cfg(feature = "handover")]
    log!(
        Info,
        "Epitaph took {} of {} KiB to make them, and read {} KiB of disks",
        taken.frames * PAGE_SIZE / 1024,
        counted / 1024,
        taken.of_disks * PAGE_SIZE / 1024
    );
    // All pages in swap are in an address space again.
    mm::swap::record::go_on();
    let set_next = || pid::set_next(record.machine.next_pid);
    // Until then the numbers of the programs count as free.
    set_next();
    let first = entered.threads.first().and_then(|task| task.user());
    let mut settings = vec![(NetNs::INITIAL, record.settings.clone())];
    for own in &record.net_namespaces {
        // They were there for its interfaces.
        settings.extend(files.net(own.net).map(|net| (net, own.settings.clone())));
    }
    settings.retain(|(_, own)| !own.is_empty());
    if let Some(first) = first.filter(|_| !settings.is_empty()) {
        let fs = Arc::new(FsContext::new(vfs.root()));
        let set = move || {
            let settings = settings.iter();
            settings.for_each(|(net, own)| settings::go_on(net, own))
        };
        let number = pid::allocate();
        let is_set = number.and_then(|number| run_apart(number, fs, first.namespaces(), set));
        if let Err(why) = is_set {
            log!(
                Error,
                "Epitaph cannot set /proc/sys as it was under the last kernel: {why:?}"
            );
        }
    }
    trial::hardware::settle();
    // That one took one too, which is free again.
    set_next();
    steps::end("settings");
    entered.set_timers(&record, &files);
    let quiet_since = record.network.as_ref().map(|left| left.quiet_since);
    let quiet_since = quiet_since.map(time::Instant::from_nanos);
    // Among the files is a mount of each disk, which would keep that busy for a
    // program that unmounts it at once.
    drop((record, files));
    fatal::has_taken_over();
    entered.threads.iter().for_each(sched::wake);
    steps::end("timers and connections");
    if let Some(since) = quiet_since {
        let quiet = time::now().saturating_duration_since(since);
        log!(
            Info,
            "Epitaph has the network go on after {} us",
            quiet.as_micros()
        );
    }
    steps::tell();
}

/// Runs `body` in a process of root's that nobody finds, and that is gone when
/// this returns. It has a large stack, as whoever makes programs goes deeper
/// than one of them.
fn run_apart(
    number: pid::NewPid,
    fs: Arc<FsContext>,
    namespaces: Arc<Namespaces>,
    body: impl FnOnce() + Send + 'static,
) -> Result<(), Errno> {
    let done = Completion::new();
    let tell = done.clone();
    let files = Arc::new(FdTable::new(0));
    let stack = KernelStack::new(LARGE_STACK_PAGES, Purpose::Contents);
    let stack = stack.map_err(|_| Errno::ENOMEM)?;
    let identity = Identity::of_host(number.get());
    let (process, task) = orphan_on(stack, identity, None, files, fs, namespaces, move || {
        body();
        tell.complete();
        sched::exit
    });
    sched::wake(&task);
    (done.finished).wait_until(|| done.is_done().then_some(()));
    end_apart(process, task);
    Ok(())
}

/// Takes `process`, which nobody finds and whose only thread `task` exits or
/// never ran, out of the way. The scheduler lets go of a dead task with
/// interrupts masked, so the last places of the thread wait for that.
///
/// The task goes before the process. A new process takes the memory that was
/// freed last, so a new task finds that of the old one even if both are of
/// one size.
pub(crate) fn end_apart(process: Arc<Process>, task: Arc<Task>) {
    let thread = task.user().expect("a user task");
    process.remove_thread(&task, thread, false);
    while Arc::strong_count(&task) > 1 {
        sched::yield_now();
    }
    drop(task);
    super::release(&process);
}

/// Makes them, up to where nothing but their timers and a wake is missing.
fn make(record: &Record, paying: &mut Paying, files: &mut Arrived, vfs: &Vfs) -> arrive::Entered {
    // Each frame has one owner so far, for whoever asks for it.
    let mut own = |frame, kind| paying.charge(frame, kind);
    let made = arrive::all(record, files, vfs, &mut own).and_then(|arrived| {
        vdso::keep(arrived.objects.vdsos());
        arrived.enter(record, files)
    });
    made.unwrap_or_else(|error| {
        crate::fail(format_args!("cannot go on with the programs: {error}"))
    })
}

/// A process of root's without a parent, in the address space `mm` if it is to
/// have one before it runs a program, that nothing finds until
/// [`Process::publish`], and the task for its first thread, which runs `body`
/// once it is in the process and woken.
pub(crate) fn orphan(
    number: &pid::NewPid,
    mm: Option<Arc<Mm>>,
    files: Arc<FdTable>,
    fs: Arc<FsContext>,
    namespaces: Arc<Namespaces>,
    body: impl FnOnce() -> sched::Next + Send + 'static,
) -> Result<(Arc<Process>, Arc<Task>), MapError> {
    let stack = sched::user_stack()?;
    let identity = Identity::of_host(number.get());
    Ok(orphan_on(stack, identity, mm, files, fs, namespaces, body))
}

/// [`orphan`] with this `identity`, whose first thread has `stack`.
pub(crate) fn orphan_on(
    stack: KernelStack,
    identity: Identity,
    mm: Option<Arc<Mm>>,
    files: Arc<FdTable>,
    fs: Arc<FsContext>,
    namespaces: Arc<Namespaces>,
    body: impl FnOnce() -> sched::Next + Send + 'static,
) -> (Arc<Process>, Arc<Task>) {
    let pid = identity.pid();
    limits::count_most_threads();
    table::init();
    let birth = Birth {
        autoreap: false,
        parent: Weak::new(),
        mother: Weak::new(),
        exit_signal: None,
        parent_execs: 0,
        group: Group {
            pgid: pid,
            sid: pid,
        },
        cred: Arc::new(Cred::root()),
        personality: exec::HOST_PERSONALITY,
        is_native: false,
        rlimits: limits::default_limits(),
        signal_handlers: SignalHandlers::new(),
    };
    let process = Process::new(identity, birth);
    let resources = Resources::new(mm, files, fs, namespaces);
    let task = thread_of(&process, pid, resources, stack, body);
    (process, task)
}

/// The task for a thread of `process`, which is root's, that runs `body` once
/// it is woken.
fn thread_of(
    process: &Arc<Process>,
    tid: Pid,
    resources: Resources,
    stack: KernelStack,
    body: impl FnOnce() -> sched::Next + Send + 'static,
) -> Arc<Task> {
    let thread = Box::new(Thread::new(
        tid,
        process.clone(),
        process.cred(),
        Some(Counted::thread(0)),
        resources,
        ThreadSignals::new(0, NO_ALTSTACK),
        CurrentArch::new_user_context(),
    ));
    sched::new_user_task("init", stack, thread, CpuSet::ALL, body)
}

/// The task for another thread of the process of `thread`, which is in it
/// once `Birthplace::add_thread` has put it there.
#[cfg(feature = "ktest")]
pub(crate) fn sibling_of(
    thread: &Thread,
    number: &pid::NewPid,
    body: impl FnOnce() -> sched::Next + Send + 'static,
) -> Result<Arc<Task>, MapError> {
    let resources = Resources::new(None, thread.files(), thread.fs(), thread.namespaces());
    let (process, stack) = (thread.process(), sched::user_stack()?);
    Ok(thread_of(process, number.get(), resources, stack, body))
}

fn run_init(rdinit: Option<&'static str>) -> sched::Next {
    let path = rdinit
        .or_else(|| cmdline::value("init"))
        .unwrap_or("/sbin/init");
    let mut arguments = vec![path.as_bytes().to_vec()];
    if rdinit.is_none() {
        arguments.extend(cmdline::init_args(cmdline::text()).map(|arg| arg.as_bytes().to_vec()));
    }
    execute(arguments, &INIT_ENV, |result| {
        if let Err(err) = result {
            log!(Emergency, "Epitaph init failed: cannot run {path}: {err:?}");
        }
    })
}

/// Runs the program that `arguments` name, as a child of nobody's that is
/// root's. `prepare` runs in the new process before that. Returns once the
/// program runs, or `false` if it does not.
pub(super) fn run_program(
    arguments: Vec<Vec<u8>>,
    files: Arc<FdTable>,
    (fs, namespaces): (Arc<FsContext>, Arc<Namespaces>),
    prepare: impl FnOnce(&Process) + Send + 'static,
) -> bool {
    let Ok(number) = pid::allocate() else {
        return false;
    };
    let started = Completion::new();
    let runs = Arc::new(AtomicBool::new(false));
    let (tell, result) = (started.clone(), runs.clone());
    let made = orphan(&number, None, files, fs, namespaces, move || {
        prepare(super::current().process());
        execute(arguments, &[], move |ran| {
            result.store(ran.is_ok(), Ordering::Release);
            tell.complete();
        })
    });
    let Ok((process, task)) = made else {
        return false;
    };
    process.publish();
    process.begin_with(&task);
    rest::came();
    drop(process);
    sched::wake(&task);
    drop(task);
    (started.finished).wait_until(|| started.is_done().then_some(()));
    runs.load(Ordering::Acquire)
}

/// Has the calling task, which is new, run the program that `arguments`
/// name, and tells `then` whether it does.
fn execute(
    arguments: Vec<Vec<u8>>,
    env: &[&[u8]],
    then: impl FnOnce(Result<(), Errno>),
) -> sched::Next {
    // SAFETY: the frame is in the stack of the task itself, which has not
    // been to user mode.
    let frame = unsafe { &mut *sched::current().trap_frame() };
    let path = super::Named::path(&arguments[0]);
    let result = Strings::of(arguments.iter().map(Vec::as_slice)).and_then(|argv| {
        let envp = Strings::of(env.iter().copied())?;
        super::execve(path, argv, envp, frame)
    });
    drop(arguments);
    let runs = result.is_ok();
    then(result);
    match runs {
        true => enter_user,
        false => || exit_thread(ExitStatus::Exited(127)),
    }
}
