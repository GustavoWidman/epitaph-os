//! Every call that takes the number of a thread takes that of a second one,
//! of the caller's process and of another: those about threads mean that very
//! thread, and those about processes mean its process. None finds a thread
//! that has ended.

use std::sync::atomic::{AtomicU64, Ordering};
use std::{fs, ptr};

use cases::identity::{expect, isolated, must};
use cases::raw::{call, Sys, EINVAL, ENOENT, ESRCH};
use cases::supervise::{close, end_with_parent, pause, pidfd_open, put_down, shared, until};
use cases::supervise::{until_counted, PIDFD_THREAD};
use cases::trace::{ptrace, SEIZE};
use cases::{fail, sys};

const RLIMIT_CORE: u64 = 4;
const PRIO_PROCESS: u64 = 0;
const SCHED_OTHER: u64 = 0;
const SCHED_BATCH: u64 = 3;
const VM: u64 = 1;
const F_SETOWN_EX: u64 = 15;
const F_GETOWN_EX: u64 = 16;
const F_OWNER_TID: i32 = 0;
const CAPABILITY_VERSION_3: u32 = 0x2008_0522;

/// What sets the process with the second thread apart from the others.
const LIMIT: u64 = 12345;
const NICE: u64 = 7;
/// What it has in its memory.
static WORD: AtomicU64 = AtomicU64::new(0);

/// A process with a second thread, and a third that has ended.
struct Numbers {
    process: u64,
    second: u64,
    third: u64,
    /// Where the second has its list of robust futexes.
    robust: u64,
}

fn number() -> u64 {
    must(call(Sys::gettid, []), "gettid")
}

/// Makes the calling process, a new one, what the calls are to find.
fn settle() -> Numbers {
    must(call(Sys::setsid, []), "setsid");
    let limit = [LIMIT, u64::MAX];
    must(
        call(Sys::prlimit64, [0, RLIMIT_CORE, at(&limit), 0]),
        "prlimit64",
    );
    WORD.store(LIMIT, Ordering::Relaxed);
    let third = std::thread::spawn(number);
    let third = third.join().unwrap_or_else(|_| fail("a thread panicked"));
    let (tell, told) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let list: &'static [u64; 3] = Box::leak(Box::new([0; 3]));
        must(call(Sys::set_robust_list, [at(list), 24]), "robust list");
        let zero = [0i32];
        let batch = [0, SCHED_BATCH, at(&zero)];
        must(call(Sys::sched_setscheduler, batch), "SCHED_BATCH");
        must(call(Sys::setpriority, [PRIO_PROCESS, 0, NICE]), "nice");
        must(fs::write("/proc/thread-self/comm", "second"), "comm");
        let _ = tell.send((number(), at(list)));
        pause()
    });
    let (second, robust) = must(told.recv(), "the second thread");
    Numbers {
        process: u64::from(std::process::id()),
        second,
        third,
        robust,
    }
}

fn at<T>(value: &T) -> u64 {
    ptr::from_ref(value) as u64
}

/// [`at`], for a value that a call writes.
fn out<T>(value: &mut T) -> u64 {
    ptr::from_mut(value) as u64
}

/// The calls that change nothing, as they answer for the thread `number`.
fn ask(number: u64) -> Vec<(&'static str, Result<u64, i32>)> {
    let node = [1u64];
    let node = at(&node);
    let mut room = [0u64; 64];
    let room = room.as_mut_ptr() as u64;
    let local = [room, 8];
    let remote = [WORD.as_ptr() as u64, 8];
    let header = [CAPABILITY_VERSION_3, number as u32];
    vec![
        ("getsid", call(Sys::getsid, [number])),
        ("getpgid", call(Sys::getpgid, [number])),
        (
            "prlimit64",
            call(Sys::prlimit64, [number, RLIMIT_CORE, 0, room]),
        ),
        (
            "migrate_pages",
            call(Sys::migrate_pages, [number, 2, node, node]),
        ),
        ("move_pages", call(Sys::move_pages, [number, 0, 0, 0, 0, 0])),
        ("kill", call(Sys::kill, [number, 0])),
        ("tkill", call(Sys::tkill, [number, 0])),
        (
            "sched_getscheduler",
            call(Sys::sched_getscheduler, [number]),
        ),
        ("sched_getparam", call(Sys::sched_getparam, [number, room])),
        (
            "sched_getattr",
            call(Sys::sched_getattr, [number, room, 48, 0]),
        ),
        (
            "sched_getaffinity",
            call(Sys::sched_getaffinity, [number, 512, room]).map(|_| 0),
        ),
        (
            "getpriority",
            call(Sys::getpriority, [PRIO_PROCESS, number]),
        ),
        ("capget", call(Sys::capget, [at(&header), room])),
        ("kcmp", call(Sys::kcmp, [number, number, VM])),
        (
            "get_robust_list",
            call(Sys::get_robust_list, [number, room, room + 8]),
        ),
        (
            "process_vm_readv",
            call(
                Sys::process_vm_readv,
                [number, at(&local), 1, at(&remote), 1, 0],
            ),
        ),
    ]
}

/// Has every call look for the threads of `numbers`, which is the caller's
/// own process or not.
fn find(numbers: &Numbers, is_own: bool) {
    let &Numbers {
        process,
        second,
        third,
        robust,
    } = numbers;
    let wanted = |name: &str| match name {
        "getsid" | "getpgid" => process,
        "sched_getscheduler" => SCHED_BATCH,
        "getpriority" => 20 - NICE,
        "process_vm_readv" => 8,
        _ => 0,
    };
    let mut wrong = ask(second);
    wrong.retain(|&(name, answer)| answer != Ok(wanted(name)));
    expect(wrong, vec![], "wrong answers for the second thread");
    until("the end of the third thread", || {
        call(Sys::tkill, [third, 0]) == Err(ESRCH)
    });
    let mut wrong = ask(third);
    wrong.retain(|&(_, answer)| answer != Err(ESRCH));
    expect(wrong, vec![], "wrong answers for an ended thread");

    // What the calls wrote.
    let mut limit = [0u64; 2];
    let asked = [second, RLIMIT_CORE, 0, out(&mut limit)];
    must(call(Sys::prlimit64, asked), "prlimit64");
    expect(limit[0], LIMIT, "the limit of the process");
    let mut list = [0u64; 2];
    let to = out(&mut list);
    let asked = [second, to, to + 8];
    must(call(Sys::get_robust_list, asked), "get_robust_list");
    expect(list[0], robust, "the list of the second thread");
    let mut word = 0u64;
    let (local, remote) = ([out(&mut word), 8], [WORD.as_ptr() as u64, 8]);
    let asked = [second, at(&local), 1, at(&remote), 1, 0];
    must(call(Sys::process_vm_readv, asked), "process_vm_readv");
    expect(word, LIMIT, "the memory of the process");
    let comm = must(fs::read_to_string(format!("/proc/{second}/comm")), "comm");
    expect(comm, "second\n".into(), "its name");

    change(process, second);

    let own = u64::from(std::process::id());
    expect(call(Sys::tgkill, [process, second, 0]), Ok(0), "tgkill");
    if !is_own {
        let strange = call(Sys::tgkill, [own, second, 0]);
        expect(strange, Err(ESRCH), "tgkill in another process");
    }
    expect(
        call(Sys::setpgid, [second, 0]),
        Err(EINVAL),
        "setpgid takes only a process",
    );
    let pidfd = must(pidfd_open(second as i32, PIDFD_THREAD), "pidfd_open");
    close(pidfd);
    let ended = pidfd_open(third as i32, PIDFD_THREAD);
    expect(ended, Err(ESRCH), "pidfd_open of an ended thread");
    owner(second);
    let ended = fs::metadata(format!("/proc/{third}")).map(drop);
    let ended = ended.map_err(|err| err.raw_os_error());
    expect(ended, Err(Some(ENOENT)), "/proc of an ended thread");
}

/// The calls that change a thread change the second one and not the first.
fn change(process: u64, second: u64) {
    let zero = [0i32];
    let policies = || [process, second].map(|of| call(Sys::sched_getscheduler, [of]));
    let other = [second, SCHED_OTHER, at(&zero)];
    must(call(Sys::sched_setscheduler, other), "sched_setscheduler");
    expect(policies(), [Ok(SCHED_OTHER); 2], "both threads");
    let batch = [second, SCHED_BATCH, at(&zero)];
    must(call(Sys::sched_setscheduler, batch), "sched_setscheduler");
    let wanted = [Ok(SCHED_OTHER), Ok(SCHED_BATCH)];
    expect(policies(), wanted, "only the second thread");
    let nice = || [process, second].map(|of| call(Sys::getpriority, [PRIO_PROCESS, of]));
    let more = [PRIO_PROCESS, second, NICE + 1];
    must(call(Sys::setpriority, more), "setpriority");
    expect(nice(), [Ok(20), Ok(20 - NICE - 1)], "the priorities");
}

/// A thread can own a file.
fn owner(second: u64) {
    let (from, _to) = must(std::io::pipe(), "pipe");
    let fd = std::os::fd::AsRawFd::as_raw_fd(&from) as u64;
    let owner = [F_OWNER_TID, second as i32];
    must(call(Sys::fcntl, [fd, F_SETOWN_EX, at(&owner)]), "SETOWN");
    let mut told = [0i32; 2];
    must(
        call(Sys::fcntl, [fd, F_GETOWN_EX, out(&mut told)]),
        "GETOWN",
    );
    expect(told, owner, "the owner of a file");
}

fn main() {
    isolated(|| find(&settle(), true));

    let told = shared::<5>();
    let child = sys::spawn(|| {
        end_with_parent();
        let numbers = settle();
        let all = [
            numbers.process,
            numbers.second,
            numbers.third,
            numbers.robust,
        ];
        for (to, number) in told.iter().zip(all) {
            to.store(number, Ordering::Relaxed);
        }
        told[4].store(1, Ordering::Release);
        pause()
    });
    until_counted("the other process", &told[4]);
    let [process, second, third, robust] =
        [0, 1, 2, 3].map(|place| told[place].load(Ordering::Relaxed));
    let numbers = Numbers {
        process,
        second,
        third,
        robust,
    };
    find(&numbers, false);
    trace(second as i32);
    put_down(child);
}

/// A tracer takes just the second thread.
fn trace(second: i32) {
    isolated(|| {
        must(ptrace(SEIZE, second, 0, 0), "PTRACE_SEIZE");
        let status = must(
            fs::read_to_string(format!("/proc/{second}/status")),
            "status",
        );
        let tracer = status
            .lines()
            .find_map(|line| line.strip_prefix("TracerPid:"));
        let own = std::process::id().to_string();
        expect(tracer.map(str::trim), Some(own.as_str()), "its tracer");
    });
}
