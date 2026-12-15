//! seccomp filters: what each action does to a call, how filters add up
//! and spread to threads and children, and who may install one.

use std::ffi::{c_int, c_void};
use std::fs;
use std::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Barrier};
use std::time::{Duration, Instant};

use cases::identity::*;
use cases::raw::{at, call, text, Sys, EACCES, EFAULT, EINVAL, ENOMEM, ENOSYS, EOPNOTSUPP, ESRCH};
use cases::sys;

const PR_GET_SECCOMP: u64 = 21;
const PR_SET_SECCOMP: u64 = 22;

const SET_MODE_STRICT: u64 = 0;
const SET_MODE_FILTER: u64 = 1;
const GET_ACTION_AVAIL: u64 = 2;
const TSYNC: u64 = 1;
const TSYNC_ESRCH: u64 = 16;

const KILL_PROCESS: u32 = 0x8000_0000;
const KILL_THREAD: u32 = 0;
const TRAP: u32 = 0x0003_0000;
const ERRNO: u32 = 0x0005_0000;
const TRACE: u32 = 0x7ff0_0000;
const LOG: u32 = 0x7ffc_0000;
const ALLOW: u32 = 0x7fff_0000;

const SIGKILL: i32 = 9;
const SIGSYS: i32 = 31;

const NUMBER: u32 = 0;
const ARCH: u32 = 4;
const ARGUMENT: u32 = 16;
const OWN_ARCH: u32 = if cfg!(target_arch = "x86_64") {
    0xc000_003e
} else {
    0xc000_00b7
};

/// `struct sock_filter`.
#[derive(Clone, Copy)]
#[repr(C)]
struct Op {
    code: u16,
    yes: u8,
    no: u8,
    k: u32,
}

/// `struct sock_fprog`.
#[repr(C)]
struct Prog {
    len: u16,
    ops: *const Op,
}

const fn load(offset: u32) -> Op {
    Op {
        code: 0x20,
        yes: 0,
        no: 0,
        k: offset,
    }
}

const fn skip_unless(value: u32, no: u8) -> Op {
    Op {
        code: 0x15,
        yes: 0,
        no,
        k: value,
    }
}

const fn ret(action: u32) -> Op {
    Op {
        code: 0x06,
        yes: 0,
        no: 0,
        k: action,
    }
}

fn seccomp(operation: u64, flags: u64, ops: &[Op]) -> Result<u64, i32> {
    let prog = Prog {
        len: ops.len() as u16,
        ops: ops.as_ptr(),
    };
    call(Sys::seccomp, [operation, flags, &raw const prog as u64])
}

fn install(flags: u64, ops: &[Op]) -> Result<u64, i32> {
    seccomp(SET_MODE_FILTER, flags, ops)
}

/// `action` for one system call, and every other allowed.
fn only(sys: Sys, action: u32) -> [Op; 4] {
    [
        load(NUMBER),
        skip_unless(sys.number() as u32, 1),
        ret(action),
        ret(ALLOW),
    ]
}

fn no_new_privs() {
    must(call(Sys::prctl, [PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0]), "prctl");
}

/// Two calls for the filters to judge: the first takes no arguments.
fn getpid() -> Result<u64, i32> {
    call(Sys::getpid, [])
}

fn gettid() -> Result<u64, i32> {
    call(Sys::gettid, [])
}

fn mode() -> Result<u64, i32> {
    call(Sys::prctl, [PR_GET_SECCOMP, 0, 0, 0, 0])
}

/// The wait status of a child that installs `ops` and calls `getpid`.
fn end_under(ops: &[Op]) -> c_int {
    let child = sys::spawn(|| {
        no_new_privs();
        must(install(0, ops), "a filter");
        let _ = getpid();
        7
    });
    sys::wait(child)
}

/// The `Seccomp` and `Seccomp_filters` lines of `/proc/self/status`.
fn shown() -> (String, String) {
    let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    let field = |name: &str| {
        let line = status.lines().find_map(|line| line.strip_prefix(name));
        line.unwrap_or("none").trim().to_string()
    };
    (field("Seccomp:"), field("Seccomp_filters:"))
}

/// What installing a filter asks for.
fn rules() {
    let allow = [ret(ALLOW)];
    isolated(|| {
        expect(mode(), Ok(0), "the mode at the start");
        become_user(1000, 1000, &[]);
        expect(install(0, &allow), Err(EACCES), "as a user");
        no_new_privs();
        must(install(0, &allow), "with no_new_privs");
        expect(mode(), Ok(2), "the mode with a filter");
        expect(shown(), ("2".into(), "1".into()), "the status");
        expect(
            call(Sys::prctl, [PR_SET_SECCOMP, 1, 0, 0, 0]),
            Err(EINVAL),
            "strict mode after a filter",
        );
    });
    isolated(|| {
        must(install(0, &allow), "as root");
        expect(install(1 << 20, &allow), Err(EINVAL), "an unknown flag");
        expect(seccomp(9, 0, &allow), Err(EINVAL), "an unknown operation");
        expect(
            seccomp(SET_MODE_STRICT, 0, &allow),
            Err(EINVAL),
            "strict mode with an argument",
        );
        expect(install(0, &[]), Err(EINVAL), "an empty program");
        expect(
            install(0, &[ret(ALLOW); 4097]),
            Err(EINVAL),
            "a program that is too long",
        );
        expect(
            install(0, &[load(64), ret(ALLOW)]),
            Err(EINVAL),
            "a load past the data",
        );
        expect(
            install(0, &[skip_unless(0, 1), ret(ALLOW)]),
            Err(EINVAL),
            "a jump past the end",
        );
        expect(install(0, &[load(0)]), Err(EINVAL), "no return");
        expect(
            call(Sys::seccomp, [SET_MODE_FILTER, 0, 8]),
            Err(EFAULT),
            "a bad pointer",
        );
        for (action, want) in [
            (KILL_PROCESS, Ok(0)),
            (KILL_THREAD, Ok(0)),
            (TRAP, Ok(0)),
            (ERRNO, Ok(0)),
            (LOG, Ok(0)),
            (ALLOW, Ok(0)),
            (0x1234_0000, Err(EOPNOTSUPP)),
        ] {
            let got = call(
                Sys::seccomp,
                [GET_ACTION_AVAIL, 0, &raw const action as u64],
            );
            expect(got, want, &format!("action {action:#x}"));
        }
    });
    isolated(|| {
        // Each filter counts four instructions more than it has.
        let mut long = [load(0); 4096];
        long[4095] = ret(ALLOW);
        for index in 0..7 {
            must(install(0, &long), &format!("long filter {index}"));
        }
        expect(install(0, &long), Err(ENOMEM), "too many instructions");
        must(install(0, &allow), "a short filter after them");
    });
}

fn actions() {
    isolated(|| {
        no_new_privs();
        // The child of a process with threads must not touch the runtime
        // under a filter that denies more than these calls.
        must(install(0, &only(Sys::getpid, ERRNO | 99)), "a filter");
        expect(getpid(), Err(99), "a call that fails");
        must(gettid(), "another call");
        must(install(0, &only(Sys::gettid, LOG)), "a filter");
        must(gettid(), "a logged call");
        must(install(0, &only(Sys::gettid, ERRNO | 0xffff)), "a filter");
        expect(gettid(), Err(4095), "the largest error");
        must(install(0, &only(Sys::gettid, ERRNO)), "a filter");
        expect(gettid(), Ok(0), "the newest among equals");
        expect(shown().1, "4".to_string(), "the filters counted");

        // The strictest answer holds, whichever filter gives it.
        must(install(0, &only(Sys::getpid, ALLOW)), "a filter");
        expect(getpid(), Err(99), "a call an older filter refuses");
        must(install(0, &only(Sys::getpid, TRACE)), "a filter");
        expect(getpid(), Err(99), "an error over a tracer");
    });
    isolated(|| {
        no_new_privs();
        must(install(0, &only(Sys::getpid, TRACE)), "a filter");
        expect(
            getpid(),
            Err(ENOSYS),
            "a call for a tracer that is not there",
        );
    });
    isolated(|| {
        // The architecture, and an argument whose halves are apart.
        no_new_privs();
        let ops = [
            load(ARCH),
            skip_unless(OWN_ARCH, 7),
            load(NUMBER),
            skip_unless(Sys::prctl.number() as u32, 5),
            load(ARGUMENT + 8),
            skip_unless(0x5566_7788, 3),
            load(ARGUMENT + 12),
            skip_unless(0x1122_3344, 1),
            ret(ERRNO | 77),
            ret(ALLOW),
        ];
        must(install(0, &ops), "a filter on an argument");
        let prctl = |argument: u64| call(Sys::prctl, [PR_GET_SECCOMP, argument, 0, 0, 0]);
        expect(prctl(0x1122_3344_5566_7788), Err(77), "the argument");
        expect(prctl(0x5566_7788), Ok(2), "half of it");
    });
    for (action, name) in [
        (KILL_PROCESS, "KILL_PROCESS"),
        (KILL_THREAD, "KILL_THREAD"),
        (0x1234_0000, "an unknown action"),
        (TRAP, "TRAP without a handler"),
    ] {
        let status = end_under(&only(Sys::getpid, action));
        expect(sys::term_signal(status), Some(SIGSYS), name);
    }
}

static TRAPPED: AtomicI32 = AtomicI32::new(0);
static TRAP_ERRNO: AtomicI32 = AtomicI32::new(0);
static TRAP_CODE: AtomicI32 = AtomicI32::new(0);
static TRAP_NUMBER: AtomicU32 = AtomicU32::new(0);
static TRAP_ARCH: AtomicU32 = AtomicU32::new(0);
static TRAP_ADDRESS: AtomicU64 = AtomicU64::new(0);

extern "C" fn on_trap(signal: c_int, info: *const u32, _context: *mut c_void) {
    // SAFETY: the kernel passes a whole `siginfo_t`.
    let word = |index: usize| unsafe { info.add(index).read() };
    TRAP_ERRNO.store(word(1) as i32, Ordering::Relaxed);
    TRAP_CODE.store(word(2) as i32, Ordering::Relaxed);
    let address = u64::from(word(4)) | u64::from(word(5)) << 32;
    TRAP_ADDRESS.store(address, Ordering::Relaxed);
    TRAP_NUMBER.store(word(6), Ordering::Relaxed);
    TRAP_ARCH.store(word(7), Ordering::Relaxed);
    TRAPPED.fetch_add(signal, Ordering::Relaxed);
}

fn traps() {
    isolated(|| {
        const SA_SIGINFO: c_int = 4;
        sys::set_handler(SIGSYS, on_trap as *const () as usize, SA_SIGINFO);
        no_new_privs();
        must(install(0, &only(Sys::getpid, TRAP | 0x1234)), "a filter");
        let returned = getpid();
        expect(TRAPPED.load(Ordering::Relaxed), SIGSYS, "the signal");
        expect(TRAP_ERRNO.load(Ordering::Relaxed), 0x1234, "si_errno");
        expect(TRAP_CODE.load(Ordering::Relaxed), 1, "si_code");
        let number = Sys::getpid.number() as u32;
        expect(TRAP_NUMBER.load(Ordering::Relaxed), number, "si_syscall");
        expect(TRAP_ARCH.load(Ordering::Relaxed), OWN_ARCH, "si_arch");
        if TRAP_ADDRESS.load(Ordering::Relaxed) == 0 {
            cases::fail("no si_call_addr");
        }
        // The registers are those of the call: its number, or its first
        // argument.
        let want = if cfg!(target_arch = "x86_64") {
            u64::from(number)
        } else {
            0
        };
        expect(returned, Ok(want), "what the call returns");
    });
}

fn inheritance() {
    install_program();
    isolated(|| {
        no_new_privs();
        must(install(0, &only(Sys::getpid, ERRNO | 99)), "a filter");
        let child = sys::spawn(|| i32::from(getpid() != Err(99)));
        expect(sys::wait(child), 0, "a child under its parent's filter");
        let thread = std::thread::spawn(getpid).join();
        expect(thread.ok(), Some(Err(99)), "a thread under the filter");
        let ran = run(PROGRAM, || {});
        expect(ran.err(), Some(99), "a program under the filter");
    });
}

const PROGRAM: &str = "/tmp/seccomp-program";

fn install_program() {
    cases::identity::install(PROGRAM, 0, 0, 0o755);
}

/// A thread that makes the calls it is asked for.
struct Worker {
    ask: mpsc::Sender<fn() -> Result<u64, i32>>,
    answer: mpsc::Receiver<Result<u64, i32>>,
}

impl Worker {
    fn new() -> Worker {
        let (ask, asked) = mpsc::channel::<fn() -> Result<u64, i32>>();
        let (answers, answer) = mpsc::channel();
        std::thread::spawn(move || {
            for call in asked {
                if answers.send(call()).is_err() {
                    break;
                }
            }
        });
        Worker { ask, answer }
    }

    fn run(&self, call: fn() -> Result<u64, i32>) -> Result<u64, i32> {
        let asked = self.ask.send(call).is_ok();
        match self.answer.recv() {
            Ok(result) if asked => result,
            _ => cases::fail("the worker is gone"),
        }
    }
}

fn threads() {
    let deny: fn() -> Result<u64, i32> = || install(0, &only(Sys::gettid, ERRNO | 98));
    let shown_nnp: fn() -> Result<u64, i32> = || call(Sys::prctl, [39, 0, 0, 0, 0]);
    isolated(|| {
        let worker = Worker::new();
        no_new_privs();
        expect(
            worker.run(shown_nnp),
            Ok(0),
            "no_new_privs is a thread's own",
        );
        must(install(0, &only(Sys::getpid, ERRNO | 99)), "a filter");
        must(worker.run(getpid), "a call of a thread without the filter");
        must(install(TSYNC, &only(Sys::getpid, ERRNO | 97)), "TSYNC");
        expect(worker.run(getpid), Err(97), "a call after TSYNC");
        expect(worker.run(shown_nnp), Ok(1), "no_new_privs after TSYNC");

        // A thread with a filter the caller lacks cannot be brought in line.
        must(worker.run(deny), "a filter of the worker's own");
        let tid = match install(TSYNC, &[ret(ALLOW)]) {
            Ok(tid) if tid > 0 => tid,
            other => cases::fail(format!("TSYNC over another filter gave {other:?}")),
        };
        let own = must(gettid(), "gettid");
        if tid == own {
            cases::fail("TSYNC blames the caller");
        }
        expect(
            install(TSYNC | TSYNC_ESRCH, &[ret(ALLOW)]),
            Err(ESRCH),
            "TSYNC_ESRCH over another filter",
        );
        expect(shown().1, "2".to_string(), "filters after refusals");
    });
    // Killing a thread leaves the others.
    isolated(|| {
        let (done, wait) = mpsc::channel::<()>();
        std::thread::spawn(move || {
            let _keep = done;
            no_new_privs();
            must(install(0, &only(Sys::getpid, KILL_THREAD)), "a filter");
            let _ = getpid();
            cases::fail("the call returned");
        });
        // The thread ends without dropping its end of the channel.
        let waited = wait.recv_timeout(std::time::Duration::from_millis(100));
        expect(
            waited.err(),
            Some(mpsc::RecvTimeoutError::Timeout),
            "the thread's end",
        );
        let tasks = fs::read_to_string("/proc/self/status").unwrap_or_default();
        if !tasks.lines().any(|line| line == "Threads:\t1") {
            cases::fail("the thread lives on");
        }
        must(getpid(), "the caller's own call");
    });
}

/// What [`PROGRAM`] ends with when it runs as root under a filter of the
/// user who ran it.
const DECEIVED: i32 = 42;
const DECEIVE: &str = "deceive";

/// A thread spreads a filter while another runs a set-user-ID program. The
/// program gets the filter or root, never both: with a filter that makes
/// calls fail, or look as if they had not, a user could steer it.
fn spread_into_execve() {
    const ROUNDS: u32 = 60;
    cases::identity::install(PROGRAM, 0, 0, 0o4755);
    let round = |delay: Option<Duration>| {
        let child = sys::spawn(|| {
            become_user(1000, 1000, &[]);
            let (ready, wait) = mpsc::channel();
            let start = Arc::new(Barrier::new(2));
            let started = start.clone();
            std::thread::spawn(move || {
                no_new_privs();
                let _ = ready.send(());
                started.wait();
                if let Some(delay) = delay {
                    let begun = Instant::now();
                    while begun.elapsed() < delay {
                        std::hint::spin_loop();
                    }
                    let _ = install(TSYNC, &only(Sys::getpid, ERRNO | 98));
                }
                std::thread::park();
            });
            let _ = wait.recv();
            let (program, argument) = (text(PROGRAM), text(DECEIVE));
            let argv = [at(&program), at(&argument), 0];
            let envp = [0u64];
            start.wait();
            let failed = call(
                Sys::execve,
                [at(&program), argv.as_ptr() as u64, envp.as_ptr() as u64],
            );
            cases::fail(format!("execve: {failed:?}"));
        });
        sys::wait(child)
    };
    let begun = Instant::now();
    expect(round(None), 0, "the program with no filter");
    let whole = begun.elapsed();
    for at in 0..ROUNDS {
        let status = round(Some(whole * at / ROUNDS));
        // A kernel may also end a process it finds in between.
        if status != 0 && sys::term_signal(status) != Some(SIGKILL) {
            cases::fail(match sys::exit_code(status) {
                Some(DECEIVED) => format!("round {at}: a user's filter holds a program of root"),
                _ => format!("round {at}: the program ended with status {status:#x}"),
            });
        }
    }
}

fn strict() {
    let under = |then: fn()| {
        let child = sys::spawn(|| {
            must(call(Sys::prctl, [PR_SET_SECCOMP, 1, 0, 0, 0]), "strict");
            then();
            0
        });
        sys::wait(child)
    };
    let exits = under(|| {
        let _ = sys::write_all(1, b"");
        extern "C" {
            fn syscall(number: std::ffi::c_long, ...) -> std::ffi::c_long;
        }
        let exit = if cfg!(target_arch = "x86_64") { 60 } else { 93 };
        // SAFETY: ends the only thread of this process.
        unsafe { syscall(exit, 5) };
    });
    expect(sys::exit_code(exits), Some(5), "exit in strict mode");
    let killed = under(|| {
        let _ = getpid();
    });
    expect(sys::term_signal(killed), Some(SIGKILL), "another call");
    let group = under(|| {
        // SAFETY: ends this process, by a call strict mode does not know.
        unsafe { sys::_exit(0) };
    });
    expect(sys::term_signal(group), Some(SIGKILL), "exit_group");
}

fn main() {
    // `execve` runs this program again under a filter.
    if std::env::args().nth(1).as_deref() == Some(DECEIVE) {
        let root = Identity::own().uids[1] == 0;
        let deceived = root && getpid().is_err();
        std::process::exit(if deceived { DECEIVED } else { 0 });
    }
    if std::env::args().nth(1).is_some() {
        let errno = getpid().err().unwrap_or(0);
        println!("execve: {errno}");
        return;
    }
    rules();
    actions();
    traps();
    inheritance();
    threads();
    spread_into_execve();
    strict();
    let _ = fs::remove_file(PROGRAM);
}
