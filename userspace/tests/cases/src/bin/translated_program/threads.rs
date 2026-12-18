//! Processes and threads of a program, what else they run, and its filters.

use std::ffi::{CStr, CString};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use abi::{
    native::translation::{GONE, SIGNALLED},
    OpenFlags, Personality, Sysno,
};
use cases::filter::{self, load, ret, skip_unless, Prog};
use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use cases::{fail, sys};
use epitaph::translation::{program_call, signal, PROGRAM};

use super::foreign::{HOST, PERSONALITY};
use super::program::{program, Program, Shared, AREA};
use super::signals::set_action;

const CLONE_VM: u64 = 0x100;
const CLONE_VFORK: u64 = 0x4000;
/// What threads of one process share, and what the kernel sets and clears for
/// a new one.
const THREAD: u64 = 0x100 | 0x200 | 0x400 | 0x800 | 0x1_0000 | 0x4_0000;
const CLONE_SETTLS: u64 = 0x8_0000;
const CLONE_PARENT_SETTID: u64 = 0x10_0000;
const CLONE_CHILD_CLEARTID: u64 = 0x20_0000;

const HANDLER: u64 = 0x40_0def;
const EPERM: i32 = 1;
const ENOTDIR: i32 = 20;

fn wait(child: u64) -> i32 {
    let mut status = 0i32;
    let args = [child, &raw mut status as u64, 0, 0];
    expect(program(Sysno::wait4, args), Ok(child), "wait4");
    status
}

pub fn fork(this: &Program) {
    AREA.share();
    set_action(sys::SIGUSR1, HANDLER, 0, 0);
    let args = [sys::SIGCHLD as u64, 0, 0, 0, 0];
    let child = must(program(Sysno::clone, args), "fork");
    if child == 0 {
        // Its area is where that of its parent is.
        let own = must(program(Sysno::getpid, []), "getpid");
        must(program(Sysno::kill, [own, sys::SIGUSR1 as u64]), "kill");
        let state = AREA.state.load(Ordering::Relaxed);
        expect(state, SIGNALLED, "a signal for the child");
        expect(this.next_signal().handler, HANDLER, "the child's handler");
        let _ = program(Sysno::exit_group, [7]);
        fail("exit_group returned");
    }
    expect(wait(child), 7 << 8, "the child");
    let state = AREA.state.load(Ordering::Relaxed);
    expect(state, 0, "nothing came for the parent");
}

/// Makes the program's call `clone` for a thread or process that runs `entry`
/// on the stack that ends at `stack`.
///
/// # Safety
///
/// Nothing else uses the stack, and `entry` does not need the thread-local
/// variables of the C library if `tls` is not for them.
unsafe fn start(
    flags: u64,
    stack: u64,
    tid: &AtomicU32,
    tls: u64,
    entry: extern "C" fn() -> !,
) -> i64 {
    let number = PERSONALITY.syscall_number(Sysno::clone).unwrap();
    let number = PROGRAM | u64::from(number);
    let tid = tid.as_ptr() as u64;
    let [fourth, fifth] = match PERSONALITY {
        Personality::LinuxX86_64 => [tid, tls],
        Personality::LinuxAarch64 => [tls, tid],
    };
    let result: i64;
    // SAFETY: the child leaves this frame alone, as it only calls `entry` on
    // its own stack, and the kernel keeps the parent's registers.
    #[cfg(target_arch = "aarch64")]
    unsafe {
        std::arch::asm!(
            "svc #0",
            "cbnz x0, 2f",
            "mov x29, xzr",
            "blr {entry}",
            "2:",
            entry = in(reg) entry,
            in("x8") number,
            inlateout("x0") flags => result,
            in("x1") stack,
            in("x2") tid,
            in("x3") fourth,
            in("x4") fifth,
        );
    }
    // SAFETY: as above.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        std::arch::asm!(
            "syscall",
            "test rax, rax",
            "jnz 2f",
            "xor ebp, ebp",
            "call {entry}",
            "2:",
            entry = in(reg) entry,
            inlateout("rax") number => result,
            in("rdi") flags,
            in("rsi") stack,
            in("rdx") tid,
            in("r10") fourth,
            in("r8") fifth,
            out("rcx") _,
            out("r11") _,
        );
    }
    result
}

fn new_stack() -> u64 {
    let stack = Box::leak(vec![0u128; 4096].into_boxed_slice());
    stack.as_ptr_range().end as u64
}

/// A call of the program by a thread that has no thread-local variables.
fn quiet(sysno: Sysno, args: [u64; 6]) -> u64 {
    let number = PERSONALITY.syscall_number(sysno).unwrap_or(u32::MAX);
    // SAFETY: as for `program`.
    let result = unsafe { program_call(number.into(), args) };
    result.unwrap_or_else(|error| -i64::from(error.0) as u64)
}

static SECOND: Shared = Shared::new();
static TID: AtomicU32 = AtomicU32::new(0);
/// What the thread pointer of the second thread points to.
static LOCAL: AtomicU64 = AtomicU64::new(0);
/// What the second thread found.
static POINTER: AtomicU64 = AtomicU64::new(0);
static TAKEN: AtomicU64 = AtomicU64::new(0);

fn thread_pointer() -> u64 {
    let pointer: u64;
    // SAFETY: reads the thread pointer, or on x86-64 what it points to, which
    // is its own address.
    unsafe {
        #[cfg(target_arch = "aarch64")]
        std::arch::asm!("mrs {}, tpidr_el0", out(reg) pointer);
        #[cfg(target_arch = "x86_64")]
        std::arch::asm!("mov {}, fs:[0]", out(reg) pointer);
    }
    pointer
}

extern "C" fn second_thread() -> ! {
    POINTER.store(thread_pointer(), Ordering::Relaxed);
    SECOND.share();
    while SECOND.state.load(Ordering::Acquire) != SIGNALLED {
        std::hint::spin_loop();
    }
    SECOND.state.store(0, Ordering::Relaxed);
    if let Ok((true, delivery)) = signal(None, 0) {
        TAKEN.store(delivery.handler, Ordering::Relaxed);
    }
    quiet(Sysno::exit, [0; 6]);
    std::process::abort()
}

pub fn thread(_this: &Program) {
    AREA.share();
    set_action(sys::SIGUSR1, HANDLER, 0, 0);
    let local = LOCAL.as_ptr() as u64;
    LOCAL.store(local, Ordering::Relaxed);
    let flags = THREAD | CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID;
    // SAFETY: the stack is new, and the thread has no use for the variables.
    let tid = unsafe { start(flags, new_stack(), &TID, local, second_thread) };
    expect(tid > 0, true, "clone");
    let own = must(program(Sysno::getpid, []), "getpid");
    let args = [own, tid as u64, sys::SIGUSR1 as u64];
    must(program(Sysno::tgkill, args), "tgkill");
    while TID.load(Ordering::Acquire) != 0 {
        let args = [TID.as_ptr() as u64, 0, tid as u64, 0, 0, 0];
        let _ = call(Sys::futex, args);
    }
    expect(POINTER.load(Ordering::Relaxed), local, "its thread pointer");
    expect(TAKEN.load(Ordering::Relaxed), HANDLER, "its signal");
    let state = SECOND.state.load(Ordering::Relaxed);
    expect(state, GONE, "the area of a thread that ended");
    let state = AREA.state.load(Ordering::Relaxed);
    expect(state, 0, "the first thread has no signal");
}

/// `execve` of the program in `path` for the scenario `name`.
fn run(this: &Program, path: &str, name: &str) -> i32 {
    let strings = |strings: &[&str]| -> Vec<CString> {
        let strings = strings.iter().map(|it| CString::new(*it).unwrap());
        strings.collect()
    };
    let pointers = |strings: &[CString]| -> Vec<u64> {
        let pointers = strings.iter().map(|it| it.as_ptr() as u64);
        pointers.chain([0]).collect()
    };
    let (path, arguments) = (
        CString::new(path).unwrap(),
        strings(&[path, name, "two words"]),
    );
    let environment = strings(&[&format!("ORDINARY={}", this.variable("ORDINARY"))]);
    let (arguments, environment) = (pointers(&arguments), pointers(&environment));
    let args = [
        path.as_ptr() as u64,
        arguments.as_ptr() as u64,
        environment.as_ptr() as u64,
    ];
    program(Sysno::execve, args).unwrap_err()
}

pub fn exec(this: &Program) {
    AREA.share();
    let error = run(this, &this.arguments[0], "start");
    fail(format!("execve failed with {error}"));
}

pub fn exec_ordinary(this: &Program) {
    AREA.share();
    let error = run(this, this.variable("ORDINARY"), "ordinary");
    fail(format!("execve failed with {error}"));
}

/// The strings for the `execve` of a process that has no variables.
static EXEC: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

extern "C" fn second_process() -> ! {
    let [path, arguments, environment] = EXEC.each_ref().map(|it| it.load(Ordering::Relaxed));
    quiet(Sysno::execve, [path, arguments, environment, 0, 0, 0]);
    quiet(Sysno::exit_group, [1, 0, 0, 0, 0, 0]);
    std::process::abort()
}

/// A process in the memory of its parent, which goes on when the process runs
/// another program.
pub fn vfork(this: &Program) {
    AREA.share();
    let path = CString::new(this.variable("ORDINARY")).unwrap();
    let arguments = [path.as_ptr() as u64, c"ordinary".as_ptr() as u64, 0];
    let values = [
        path.as_ptr() as u64,
        arguments.as_ptr() as u64,
        &raw const arguments[2] as u64,
    ];
    for (place, value) in EXEC.iter().zip(values) {
        place.store(value, Ordering::Relaxed);
    }
    let flags = CLONE_VM | CLONE_VFORK | sys::SIGCHLD as u64;
    // SAFETY: the stack is new, and the process makes no call of the library.
    let child = unsafe { start(flags, new_stack(), &TID, 0, second_process) };
    expect(child > 0, true, "clone");
    expect(wait(child as u64), super::ORDINARY << 8, "the process");
    let state = AREA.state.load(Ordering::Relaxed);
    expect(state, 0, "the area of the parent");
}

/// A filter sees the calls of the program, and leaves the translator none that
/// it could want to see.
pub fn filter(this: &Program) {
    const ANSWER: i32 = 77;
    AREA.share();
    let machine = match PERSONALITY {
        Personality::LinuxX86_64 => 0xc000_003e,
        Personality::LinuxAarch64 => 0xc000_00b7,
    };
    let getppid = PERSONALITY.syscall_number(Sysno::getppid).unwrap();
    let ops = [
        load(filter::ARCH),
        skip_unless(machine, 4),
        load(filter::NUMBER),
        skip_unless(getppid, 1),
        ret(filter::ERRNO | ANSWER as u32),
        ret(filter::ALLOW),
        ret(filter::KILL_PROCESS),
    ];
    let file = must(
        call(Sys::memfd_create, [c"file".as_ptr() as u64, 0]),
        "memfd",
    );
    must(program(Sysno::prctl, [38, 1, 0, 0, 0]), "prctl");
    let filter = Prog::new(&ops);
    let args = [filter::SET_MODE_FILTER, 0, &raw const filter as u64];
    must(program(Sysno::seccomp, args), "seccomp");

    expect(program(Sysno::getppid, []), Err(ANSWER), "getppid");
    expect(program(Sysno::getpid, []).is_ok(), true, "getpid");
    expect(call(Sys::getppid, []), Err(EPERM), "another number for it");
    let own = [0, 0x1000, 3, 0x22, u64::MAX, 0];
    must(call(Sys::mmap, own), "the translator's memory");
    let of_file = [0, 0x1000, 1, 2, file, 0];
    expect(call(Sys::mmap, of_file), Err(EPERM), "the memory of a file");
    let descriptor = epitaph::Queue::new(1 << 20).map(drop);
    expect(
        descriptor.map_err(|error| error.0),
        Err(EPERM),
        "a call of Epitaph's own",
    );
    set_action(sys::SIGUSR1, HANDLER, 0, 0);
    let pid = must(program(Sysno::getpid, []), "getpid");
    must(program(Sysno::kill, [pid, sys::SIGUSR1 as u64]), "kill");
    expect(this.next_signal().handler, HANDLER, "a signal");
}

const SANDBOXED: &CStr = c"/tmp/translated-program/sandboxed";
const AT_FDCWD: u64 = -100i64 as u64;

/// The program's `open`, or `openat` where it has none.
fn open(flags: OpenFlags, mode: u64) -> Result<u64, i32> {
    let (path, flags) = (
        SANDBOXED.as_ptr() as u64,
        u64::from(flags.encode(PERSONALITY)),
    );
    match PERSONALITY.syscall_number(Sysno::open) {
        Some(_) => program(Sysno::open, [path, flags, mode]),
        None => program(Sysno::openat, [AT_FDCWD, path, flags, mode]),
    }
}

/// The program's `chmod`, or `fchmodat` where it has none.
fn chmod(mode: u64) -> Result<u64, i32> {
    let path = SANDBOXED.as_ptr() as u64;
    match PERSONALITY.syscall_number(Sysno::chmod) {
        Some(_) => program(Sysno::chmod, [path, mode]),
        None => program(Sysno::fchmodat, [AT_FDCWD, path, mode, 0]),
    }
}

/// A filter that a call of this architecture installed, which ends a thread
/// that makes a call of another, sees the program's calls as calls of this
/// architecture, the legacy calls of `x86_64` among them.
pub fn sandboxed() {
    filter::no_new_privs();
    must(filter::add_filter(0, &filter::sandbox(HOST)), "seccomp");
    expect(program(Sysno::getppid, []), Err(EPERM), "getppid");
    expect(program(Sysno::getpid, []).is_ok(), true, "getpid");
    let created = open(OpenFlags::O_CREAT | OpenFlags::O_WRONLY, 0o644);
    must(program(Sysno::close, [must(created, "creating")]), "close");
    must(chmod(0o755), "chmod");
    expect(chmod(0o4755), Err(EPERM), "chmod with S_ISUID");
    let nofollow = open(OpenFlags::O_RDONLY | OpenFlags::O_NOFOLLOW, 0);
    expect(nofollow, Err(EPERM), "open with O_NOFOLLOW");
    let directory = open(OpenFlags::O_RDONLY | OpenFlags::O_DIRECTORY, 0);
    expect(directory, Err(ENOTDIR), "open with O_DIRECTORY");
    let opened = must(open(OpenFlags::O_RDONLY, 0), "open");
    if PERSONALITY.syscall_number(Sysno::poll).is_some() {
        expect(program(Sysno::poll, [0, 0, 0]), Ok(0), "poll");
        let same = program(Sysno::dup2, [opened, opened]);
        expect(same, Ok(opened), "dup2 of a descriptor onto itself");
    }
    must(program(Sysno::close, [opened]), "close");
    let path = SANDBOXED.as_ptr() as u64;
    must(program(Sysno::unlinkat, [AT_FDCWD, path, 0]), "unlinkat");
}

/// The same filter ends the program at a call that this architecture has no
/// counterpart for.
pub fn sandboxed_alone() {
    filter::no_new_privs();
    must(filter::add_filter(0, &filter::sandbox(HOST)), "seccomp");
    match PERSONALITY.syscall_number(Sysno::modify_ldt) {
        Some(_) => drop(program(Sysno::modify_ldt, [0, 0, 0])),
        // Every call of aarch64 is one of x86_64 too, but for numbers that
        // are no call at all.
        // SAFETY: the call takes nothing.
        None => drop(unsafe { program_call(1000, [0; 6]) }),
    }
    fail("the program goes on");
}

/// A filter that the program installs sees the calls of a program of this
/// architecture that it runs as calls of its own architecture.
pub fn filtered_ordinary(this: &Program) {
    AREA.share();
    must(program(Sysno::prctl, [38, 1, 0, 0, 0]), "prctl");
    let ops = filter::sandbox(PERSONALITY);
    let filter = Prog::new(&ops);
    let args = [filter::SET_MODE_FILTER, 0, &raw const filter as u64];
    must(program(Sysno::seccomp, args), "seccomp");
    let error = run(this, this.variable("ORDINARY"), "ordinary_filtered");
    fail(format!("execve failed with {error}"));
}
