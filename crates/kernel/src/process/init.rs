use alloc::{
    sync::{Arc, Weak},
    vec,
    vec::Vec,
};

use abi::{OpenFlags, AT_FDCWD};
use cred::{Cred, UserNs};
use vfs::{Caller, FdTable, FsContext};

use super::{
    exit_thread, limits, pid, work, Birth, Counted, ExitStatus, Group, Process, Resources,
    SignalHandlers, Thread, ThreadSignals, NO_ALTSTACK,
};
use crate::{
    arch::{CurrentArch, User},
    exec, fs, inotify, log,
    mm::paging::MapError,
    namespace::{Identity, Namespaces},
    percpu::CpuSet,
    sched::{self, Task},
};

const INIT_PATH: &[u8] = b"/init";
const INIT_ENV: [&[u8]; 3] = [b"PATH=/bin:/sbin", b"HOME=/root", b"TERM=vt100"];

/// Mounts the root filesystem and starts `/init` as pid 1 on a new task,
/// with descriptors 0, 1 and 2 open on the console. As on Linux, the
/// console is nobody's controlling terminal until a session leader asks
/// for it with `TIOCSCTTY`.
pub fn start_init() {
    work::start_orphans();
    let vfs = fs::init();
    inotify::init();
    let number = pid::allocate().expect("no process has taken an id");
    debug_assert_eq!(number.get(), 1);
    let files = Arc::new(FdTable::new(vfs::DEFAULT_NOFILE));
    let fs_context = Arc::new(FsContext::new(vfs.root()));
    let cred = Cred::root();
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
    let namespaces = Namespaces::initial(vfs.mounts().clone());
    match orphan(&number, files, fs_context, namespaces, run_init) {
        Ok((process, task)) => {
            process.publish();
            process.threads.lock().push(task.clone());
            sched::wake(&task);
        }
        Err(err) => log!(Emergency, "Epitaph init failed: no kernel stack: {err:?}"),
    }
}

/// A process of root's without a parent or an address space, that nothing
/// finds until [`Process::publish`], and the task for its first thread,
/// which runs `body` once it is in the process and woken.
pub(crate) fn orphan(
    number: &pid::NewPid,
    files: Arc<FdTable>,
    fs: Arc<FsContext>,
    namespaces: Arc<Namespaces>,
    body: fn(),
) -> Result<(Arc<Process>, Arc<Task>), MapError> {
    let pid = number.get();
    let birth = Birth {
        parent: Weak::new(),
        mother: Weak::new(),
        exit_signal: None,
        group: Group {
            pgid: pid,
            sid: pid,
        },
        cred: Arc::new(Cred::root()),
        program_ns: UserNs::INITIAL,
        personality: exec::HOST_PERSONALITY,
        rlimits: limits::default_limits(),
        signal_handlers: SignalHandlers::new(),
    };
    let process = Process::new(Identity::of_host(pid), birth);
    let thread = Thread::new(
        pid,
        process.clone(),
        process.cred(),
        Some(Counted::thread(0)),
        Resources::new(None, files, fs, namespaces),
        ThreadSignals::new(0, NO_ALTSTACK),
        CurrentArch::new_user_context(),
    );
    let task = sched::new_user_task("init", thread, CpuSet::ALL, body)?;
    Ok((process, task))
}

fn run_init() {
    // The task's own reference would never drop: entering user mode does
    // not return.
    let frame = unsafe { &mut *sched::current().trap_frame() };
    let argv: Vec<Vec<u8>> = vec![INIT_PATH.to_vec()];
    let envp: Vec<Vec<u8>> = INIT_ENV.iter().map(|var| var.to_vec()).collect();
    if let Err(err) = super::execve(super::Named::path(INIT_PATH), argv, envp, frame) {
        log!(Emergency, "Epitaph init failed: cannot run /init: {err:?}");
        exit_thread(ExitStatus::Exited(127));
    }
    crate::trap::return_to_user(frame);
    unsafe { CurrentArch::enter_user(frame) }
}
