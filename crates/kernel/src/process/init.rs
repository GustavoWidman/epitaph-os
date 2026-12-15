use alloc::{sync::Arc, vec, vec::Vec};

use abi::{OpenFlags, AT_FDCWD};
use cred::Cred;
use vfs::{Caller, FdTable, FsContext};

use super::{
    exit_thread, limits, pid, Birth, Counted, ExitStatus, Group, Process, Resources,
    SignalHandlers, Thread, ThreadSignals, NO_ALTSTACK,
};
use crate::{
    arch::{CurrentArch, User},
    exec, fs, inotify, kprintln,
    percpu::CpuSet,
    sched,
};

const INIT_PATH: &[u8] = b"/init";
const INIT_ENV: [&[u8]; 3] = [b"PATH=/bin:/sbin", b"HOME=/root", b"TERM=vt100"];

/// Mounts the root filesystem and starts `/init` as pid 1 on a new task,
/// with descriptors 0, 1 and 2 open on the console. As on Linux, the
/// console is nobody's controlling terminal until a session leader asks
/// for it with `TIOCSCTTY`.
pub fn start_init() {
    let vfs = fs::init();
    inotify::init();
    let number = pid::allocate().expect("no process has taken an id");
    let birth = Birth {
        parent: alloc::sync::Weak::new(),
        exit_signal: None,
        group: Group { pgid: 1, sid: 1 },
        cred: Arc::new(Cred::root()),
        personality: exec::HOST_PERSONALITY,
        rlimits: limits::default_limits(),
        signal_handlers: SignalHandlers::new(),
    };
    let process = Process::new(number.get(), birth);
    debug_assert_eq!(process.pid(), 1);
    process.publish();
    let files = Arc::new(FdTable::new(vfs::DEFAULT_NOFILE));
    let fs_context = Arc::new(FsContext::new(vfs.root()));
    let cred = process.cred();
    let caller = Caller {
        fs: &fs_context,
        files: &files,
        cred: &cred,
    };
    for _ in 0..3 {
        if let Err(err) = vfs.openat(&caller, AT_FDCWD, b"/dev/console", OpenFlags::O_RDWR, 0) {
            kprintln!("Epitaph init failed: cannot open /dev/console: {err:?}");
            return;
        }
    }
    let thread = Thread::new(
        process.pid(),
        process.clone(),
        cred,
        Counted::new(0),
        Resources::new(None, files, fs_context),
        ThreadSignals::new(0, NO_ALTSTACK),
        CurrentArch::new_user_context(),
    );
    match sched::new_user_task("init", thread, CpuSet::ALL, run_init) {
        Ok(task) => {
            process.threads.lock().push(task.clone());
            sched::wake(&task);
        }
        Err(err) => kprintln!("Epitaph init failed: no kernel stack: {err:?}"),
    }
}

fn run_init() {
    // The task's own reference would never drop: entering user mode does
    // not return.
    let frame = unsafe { &mut *sched::current().trap_frame() };
    let argv: Vec<Vec<u8>> = vec![INIT_PATH.to_vec()];
    let envp: Vec<Vec<u8>> = INIT_ENV.iter().map(|var| var.to_vec()).collect();
    if let Err(err) = super::execve(INIT_PATH, argv, envp, frame) {
        kprintln!("Epitaph init failed: cannot run /init: {err:?}");
        exit_thread(ExitStatus::Exited(127));
    }
    crate::trap::return_to_user(frame);
    unsafe { CurrentArch::enter_user(frame) }
}
