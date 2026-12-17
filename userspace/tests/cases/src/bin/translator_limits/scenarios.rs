//! What the translator does, by the program's first argument.

use std::ffi::CString;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst};
use std::time::{Duration, Instant};

use abi::{
    native::translation::{
        FAILS, GONE, INTERRUPTED, REPEATS, RESTORE, SIGNAL, SIGNALLED, START, THREAD,
    },
    KernelSigaction, Pod, Siginfo, Sysno,
};
use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use cases::uring::{Op, Ring, Sqe};
use cases::{fail, sys};
use epitaph::translation::{program_call, signal, PROGRAM};

use super::foreign::PERSONALITY;
use super::program::{program, Program, Shared, AREA};

const SIGALRM: i32 = 14;
const SIG_BLOCK: u64 = 0;
/// Where the program's handlers are. Nothing runs them.
const HANDLER: u64 = 0x40_0abc;

pub fn run(this: &Program) {
    match this.arguments[1].as_str() {
        "interrupted" => interrupted(this),
        "read" => read(this),
        "spin" => spin(),
        "retargeted" => retargeted(this),
        "retargeted_at_exit" => retargeted_at_exit(),
        "hint" => hint(),
        "own_hint" => own_hint(),
        "robust" => robust(),
        "section" => section(),
        "ring" => ring(),
        "nonsense" => nonsense(),
        "storm" => storm(this),
        "exhausted" => exhausted(),
        "end" => {}
        name => fail(format!("there is no {name}")),
    }
}

fn spin() -> ! {
    AREA.share();
    loop {
        std::hint::spin_loop();
    }
}

fn set_handler(signal: i32) {
    let action = KernelSigaction {
        sa_handler: HANDLER,
        ..KernelSigaction::zeroed()
    };
    let args = [signal as u64, &raw const action as u64, 0, 8];
    must(program(Sysno::rt_sigaction, args), "rt_sigaction");
}

fn pipe() -> [i32; 2] {
    let mut ends = [0i32; 2];
    let args = [ends.as_mut_ptr() as u64, 0];
    must(program(Sysno::pipe2, args), "pipe2");
    ends
}

fn interrupted(this: &Program) {
    AREA.share();
    set_handler(SIGALRM);
    let ends = pipe();
    let once = [0u64, 0, 0, 100_000];
    let args = [0, once.as_ptr() as u64, 0];
    must(program(Sysno::setitimer, args), "setitimer");
    let mut byte = 0u8;
    let args = [ends[0] as u64, &raw mut byte as u64, 1];
    expect(program(Sysno::read, args), Err(INTERRUPTED), "read");
    let delivery = this.next_signal();
    expect(delivery.info.si_signo, SIGALRM, "si_signo");
    expect(delivery.call, FAILS, "what becomes of the read");
}

/// Reads a byte that comes late.
fn read(this: &Program) {
    AREA.share();
    let ends = pipe();
    sys::spawn(|| {
        std::thread::sleep(Duration::from_millis(600));
        must(
            call(Sys::write, [ends[1] as u64, b"x".as_ptr() as u64, 1]),
            "write",
        );
        0
    });
    let mut byte = 0u8;
    let args = [ends[0] as u64, &raw mut byte as u64, 1];
    loop {
        match program(Sysno::read, args) {
            Err(INTERRUPTED) => {
                AREA.state.store(0, SeqCst);
                let (has_handler, delivery) = must(signal(None, this.sp), "signal");
                expect((has_handler, delivery.call), (false, REPEATS), "the read");
            }
            result => break expect(result, Ok(1), "read"),
        }
    }
    expect(byte, b'x', "the byte");
}

/// What threads of one process share.
const CLONE_THREAD: u64 = 0x100 | 0x200 | 0x400 | 0x800 | 0x1_0000 | 0x4_0000;

/// Starts a thread of the program that runs `entry`, which has no use for
/// thread-local variables.
fn start(entry: extern "C" fn() -> !) -> u64 {
    let stack = Box::leak(vec![0u128; 8192].into_boxed_slice());
    let stack = stack.as_ptr_range().end as u64;
    let number = PROGRAM | u64::from(PERSONALITY.syscall_number(Sysno::clone).unwrap());
    let result: i64;
    // SAFETY: the thread calls `entry` on its own stack and nothing else.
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
            inlateout("x0") CLONE_THREAD => result,
            in("x1") stack,
            in("x2") 0,
            in("x3") 0,
            in("x4") 0,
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
            in("rdi") CLONE_THREAD,
            in("rsi") stack,
            in("rdx") 0,
            in("r10") 0,
            in("r8") 0,
            out("rcx") _,
            out("r11") _,
        );
    }
    if result <= 0 {
        fail(format!("clone: {result}"));
    }
    result as u64
}

/// The program's call `sysno` in a thread without thread-local variables.
fn quiet(sysno: Sysno, args: [u64; 6]) -> Result<u64, i32> {
    let number = PERSONALITY.syscall_number(sysno).unwrap_or(u32::MAX);
    // SAFETY: the places are those of the tests.
    unsafe { program_call(number.into(), args) }.map_err(|error| error.0)
}

fn block(signal: i32) {
    let set = 1u64 << (signal - 1);
    let args = [SIG_BLOCK, &raw const set as u64, 0, 8, 0, 0];
    let _ = quiet(Sysno::rt_sigprocmask, args);
}

static WAITER: Shared = Shared::new();
static SPINNER: Shared = Shared::new();
/// The number of the signal that the waiting thread took.
static TAKEN: AtomicU32 = AtomicU32::new(0);

/// Waits for a signal of the process.
extern "C" fn waiter() -> ! {
    WAITER.share();
    loop {
        let _ = quiet(Sysno::ppoll, [0, 0, 0, 0, 8, 0]);
        WAITER.state.store(0, SeqCst);
        if let Ok((true, delivery)) = signal(None, 0) {
            TAKEN.store(delivery.info.si_signo as u32, SeqCst);
        }
    }
}

/// Has another process send `SIGUSR1` to this one soon.
fn send_soon() {
    let this = must(program(Sysno::getpid, []), "getpid");
    sys::spawn(|| {
        std::thread::sleep(Duration::from_millis(100));
        must(call(Sys::kill, [this, sys::SIGUSR1 as u64]), "kill");
        0
    });
}

fn expect_taken() {
    let start = Instant::now();
    while TAKEN.load(SeqCst) == 0 {
        if start.elapsed() > Duration::from_secs(1) {
            let mut set = 0u64;
            must(
                call(Sys::rt_sigpending, [&raw mut set as u64, 8]),
                "pending",
            );
            fail(format!(
                "a thread that lets the signal through sleeps on; pending here: {set:#x}"
            ));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    expect(TAKEN.load(SeqCst), sys::SIGUSR1 as u32, "the signal");
}

/// The translator has the thread block the signal before it takes it, so the
/// signal is for the other thread.
fn retargeted(this: &Program) {
    AREA.share();
    set_handler(sys::SIGUSR1);
    start(waiter);
    send_soon();
    while AREA.state.load(SeqCst) != SIGNALLED {
        std::hint::spin_loop();
    }
    let set = 1u64 << (sys::SIGUSR1 - 1);
    let args = [SIG_BLOCK, &raw const set as u64, 0, 8];
    must(call(Sys::rt_sigprocmask, args), "rt_sigprocmask");
    AREA.state.store(0, SeqCst);
    let (has_handler, _) = must(signal(None, this.sp), "signal");
    expect(has_handler, false, "a signal that is blocked");
    expect_taken();
}

extern "C" fn spinner() -> ! {
    SPINNER.share();
    while SPINNER.state.load(SeqCst) != SIGNALLED {
        std::hint::spin_loop();
    }
    let _ = call(Sys::exit, [0]);
    std::process::abort()
}

fn retargeted_at_exit() {
    AREA.share();
    set_handler(sys::SIGUSR1);
    // Neither this thread nor the child that sends the signal takes it.
    start(spinner);
    std::thread::sleep(Duration::from_millis(30));
    start(waiter);
    block(sys::SIGUSR1);
    send_soon();
    expect_taken();
}

/// The program's memory is in its own part, whatever it asks for.
fn hint() {
    let place = START + (64 << 30) + (32 << 30);
    let args = [place, 0x1000, 3, 0x22, u64::MAX, 0];
    let at = must(program(Sysno::mmap, args), "mmap");
    let maps = must(std::fs::read_to_string("/proc/self/maps"), "maps");
    let is_shown = maps
        .lines()
        .any(|line| line.starts_with(&format!("{at:08x}-")));
    if at >= START || !is_shown {
        fail(format!(
            "mmap with a hint: {at:#x}, shown in maps: {is_shown}"
        ));
    }
}

/// The translator's memory is in its part, if the place that it asked for is
/// taken.
fn own_hint() {
    let args = [0, 0x1000, 3, 0x22, u64::MAX, 0];
    let taken = must(call(Sys::mmap, args), "mmap");
    let args = [taken, 0x1000, 3, 0x22, u64::MAX, 0];
    let at = must(call(Sys::mmap, args), "mmap with a hint");
    if at < START {
        fail(format!("mmap near {taken:#x}: {at:#x}"));
    }
}

const NODES: usize = 2000;
/// Entries of a robust list: the next one, and the word of the mutex.
static LIST: [[AtomicU64; 2]; NODES] = [const { [const { AtomicU64::new(0) }; 2] }; NODES];
static HEAD: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

extern "C" fn owner() -> ! {
    SPINNER.share();
    let tid = quiet(Sysno::gettid, [0; 6]).unwrap_or(0);
    let mut next = HEAD.as_ptr() as u64;
    for node in LIST.iter().rev() {
        node[1].store(tid, SeqCst);
        node[0].store(next, SeqCst);
        next = node.as_ptr() as u64;
    }
    HEAD[0].store(next, SeqCst);
    HEAD[1].store(8, SeqCst);
    let args = [HEAD.as_ptr() as u64, 24, 0, 0, 0, 0];
    let _ = quiet(Sysno::set_robust_list, args);
    let _ = quiet(Sysno::exit, [0; 6]);
    std::process::abort()
}

/// Who hears of the end of a thread by a robust mutex finds that it is gone.
fn robust() {
    const OWNER_DIED: u64 = 0x4000_0000;
    AREA.share();
    start(owner);
    while LIST[0][1].load(SeqCst) & OWNER_DIED == 0 {
        std::hint::spin_loop();
    }
    let state = SPINNER.state.load(SeqCst);
    expect(state, GONE, "the area behind the death of an owner");
}

/// A page that nothing has mapped.
const HOLE: u64 = 0x60_0000;

extern "C" fn on_fault() {
    let args = [HOLE, 0x1000, 3, 0x32, u64::MAX, 0];
    expect(call(Sys::mmap, args), Ok(HOLE), "filling the hole");
}

extern "C" {
    fn limits_fault_entry();
    fn limits_section(area: *const u64, section: *const u64, hole: u64) -> u64;
    fn limits_section_start();
    fn limits_section_end();
    fn limits_section_abort();
}

#[cfg(target_arch = "aarch64")]
std::arch::global_asm!(
    "limits_fault_entry:",
    "b {on_fault}",
    "limits_section:",
    "str x1, [x0, #8]",
    "limits_section_start:",
    "ldr x3, [x2]",
    "limits_section_end:",
    "mov x0, #1",
    "ret",
    ".inst 0xd428bc00",
    "limits_section_abort:",
    "mov x0, #0",
    "ret",
    on_fault = sym on_fault,
);
#[cfg(target_arch = "x86_64")]
std::arch::global_asm!(
    "limits_fault_entry:",
    "sub rsp, 8",
    "call {on_fault}",
    "add rsp, 16",
    "mov eax, 15",
    "syscall",
    "limits_section:",
    "mov [rdi + 8], rsi",
    "limits_section_start:",
    "mov rcx, [rdx]",
    "limits_section_end:",
    "mov eax, 1",
    "ret",
    ".byte 0x0f, 0xb9, 0x3d",
    ".long 0x53053053",
    "limits_section_abort:",
    "xor eax, eax",
    "ret",
    on_fault = sym on_fault,
);

#[repr(C, align(64))]
struct Aligned([u64; 8]);

/// A restartable section of the translator that takes a fault starts over.
fn section() {
    let stack = Box::leak(vec![0u128; 8192].into_boxed_slice());
    AREA.stack.store(stack.as_ptr_range().end as u64, SeqCst);
    AREA.handler
        .store(limits_fault_entry as *const () as u64, SeqCst);
    AREA.share();
    let registered = Aligned([0; 8]);
    let signature = match cfg!(target_arch = "x86_64") {
        true => 0x5305_3053,
        false => 0xd428_bc00,
    };
    let args = [registered.0.as_ptr() as u64, 32, 0, signature];
    must(call(Sys::rseq, args), "rseq");
    let start = limits_section_start as *const () as u64;
    let end = limits_section_end as *const () as u64;
    let abort = limits_section_abort as *const () as u64;
    let about = Aligned([0, start, end - start, abort, 0, 0, 0, 0]);
    // SAFETY: the handler of the fault has a page there.
    let went_through = unsafe { limits_section(registered.0.as_ptr(), about.0.as_ptr(), HOLE) };
    expect(went_through, 0, "whether the section went on after a fault");
}

/// The translator's calls have the numbers of its own architecture, and so
/// have what it asks of a ring.
fn ring() {
    const CWD: i32 = -100;
    const ENOTDIR: i32 = 20;
    let directory = match cfg!(target_arch = "x86_64") {
        true => 0o200000,
        false => 0o40000,
    };
    let path = c"/proc/self/exe";
    let here = CWD as i64 as u64;
    let args = [here, path.as_ptr() as u64, directory, 0];
    expect(call(Sys::openat, args), Err(ENOTDIR), "openat as a call");
    let open = Sqe::new(Op::OPENAT, 1)
        .fd(CWD)
        .at(path.as_ptr() as u64, 0)
        .op_flags(directory as u32);
    expect(Ring::new(4).run(open), -ENOTDIR, "openat in a ring");
}

const ADDRESSES: [u64; 10] = [
    0,
    1,
    8,
    0xfff,
    HOLE,
    START - 4,
    (1 << 47) - 8,
    1 << 47,
    0xffff_8000_0000_0000,
    u64::MAX - 7,
];

/// The kernel takes any argument.
fn nonsense() {
    for first in ADDRESSES {
        for second in ADDRESSES {
            for number in [THREAD, SIGNAL, RESTORE] {
                let _ = raw(number, [first, second, u64::MAX, 0, 0, 0]);
            }
            let child = sys::spawn(|| {
                AREA.stack.store(first, SeqCst);
                AREA.handler.store(second, SeqCst);
                AREA.share();
                // SAFETY: whatever comes of it, it is this process's.
                unsafe { (HOLE as *const u64).read_volatile() };
                0
            });
            sys::wait(child);
        }
    }
    let mut info = Siginfo::zeroed();
    for signo in [i32::MIN, -1, 0, 9, 19, 64, 65, i32::MAX] {
        info.si_signo = signo;
        let refused = signal(Some(&info), 0).map(drop).map_err(|error| error.0);
        expect(refused, Err(22), "a signal that is no fault");
    }
    for number in [
        u64::MAX,
        PROGRAM | 0xffff_ffff,
        PROGRAM | 1 << 63,
        PROGRAM - 1,
    ] {
        let _ = raw(number, [0; 6]);
    }
}

fn raw(number: u64, args: [u64; 6]) -> i64 {
    let [a0, a1, a2, ..] = args;
    let result: i64;
    // SAFETY: the callers pass what the kernel refuses or nobody uses.
    #[cfg(target_arch = "aarch64")]
    unsafe {
        std::arch::asm!("svc #0", in("x8") number, inlateout("x0") a0 => result, in("x1") a1, in("x2") a2);
    }
    // SAFETY: as above.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        std::arch::asm!("syscall", inlateout("rax") number => result, in("rdi") a0, in("rsi") a1,
            in("rdx") a2, out("rcx") _, out("r11") _);
    }
    result
}

/// Exits with the signal that the handler of a fault is told.
extern "C" fn on_exhaustion(signal: i32) -> ! {
    let _ = call(Sys::exit_group, [signal as u64]);
    std::process::abort()
}

/// Takes all the memory there is.
fn exhausted() {
    const LEN: u64 = 1 << 30;
    let stack = Box::leak(vec![1u128; 8192].into_boxed_slice());
    // A call would have pushed the address to return to.
    let top = stack.as_ptr_range().end as u64;
    AREA.stack.store(top, SeqCst);
    AREA.handler
        .store(on_exhaustion as *const () as u64, SeqCst);
    AREA.share();
    loop {
        let args = [0, LEN, 3, 0x4022, u64::MAX, 0];
        let start = must(call(Sys::mmap, args), "mmap");
        for page in (start..start + LEN).step_by(4096) {
            // SAFETY: the memory is this function's.
            unsafe { (page as *mut u64).write_volatile(page) };
        }
    }
}

static AREAS: [Shared; 6] = [const { Shared::new() }; 6];
static NEXT: AtomicU64 = AtomicU64::new(0);

extern "C" fn busy() -> ! {
    let area = &AREAS[NEXT.fetch_add(1, SeqCst) as usize];
    area.share();
    let time = [0u64, 50_000];
    loop {
        let args = [time.as_ptr() as u64, 0, 0, 0, 0, 0];
        let result = quiet(Sysno::nanosleep, args);
        if area.state.swap(0, SeqCst) == SIGNALLED || result == Err(INTERRUPTED) {
            let _ = signal(None, 0);
            let mask = 0u64;
            let _ = quiet(
                Sysno::rt_sigprocmask,
                [2, &raw const mask as u64, 0, 8, 0, 0],
            );
        }
    }
}

/// Threads take signals of the process and their own until one of them runs
/// another program.
fn storm(this: &Program) {
    AREA.share();
    set_handler(sys::SIGUSR1);
    set_handler(sys::SIGUSR2);
    let pid = must(program(Sysno::getpid, []), "getpid");
    let threads: Vec<u64> = AREAS.iter().map(|_| start(busy)).collect();
    block(sys::SIGUSR1);
    block(sys::SIGUSR2);
    for round in 0..300 {
        let _ = program(Sysno::kill, [pid, sys::SIGUSR1 as u64]);
        let tid = threads[round % threads.len()];
        let _ = program(Sysno::tgkill, [pid, tid, sys::SIGUSR2 as u64]);
        if round % 50 == 0 {
            let child = sys::spawn(|| 0);
            sys::wait(child);
        }
    }
    let path = CString::new(this.arguments[0].as_str()).unwrap();
    let arguments = [path.as_ptr() as u64, c"end".as_ptr() as u64, 0];
    let nothing = [0u64];
    let args = [
        path.as_ptr() as u64,
        arguments.as_ptr() as u64,
        nothing.as_ptr() as u64,
    ];
    let error = program(Sysno::execve, args);
    fail(format!("execve: {error:?}"));
}
