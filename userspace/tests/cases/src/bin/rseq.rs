// standalone: Defines global assembly and executes itself.
//! Restartable sequences. The structure a thread registers names its CPU
//! wherever it runs, and a section of code that the thread is interrupted in,
//! by a signal, by another thread, by a move or by a `membarrier`, starts over:
//! counters of each CPU that threads add to without a lock or an atomic
//! instruction come out exact. A forked child keeps the registration, a thread
//! or a program does not.

use std::ffi::{c_int, c_void};
use std::ptr::null_mut;
use std::sync::atomic::{
    AtomicBool, AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering::SeqCst,
};
use std::thread;
use std::time::{Duration, Instant};

use cases::identity::{expect, must};
use cases::raw::{call, Sys, EBUSY, EFAULT, EINVAL, EPERM};
use cases::{cpu, fail, sys};

const UNREGISTER: u32 = 1;
/// `struct rseq` as its first version has it.
const SIZE: u32 = 32;
/// What precedes the code that a section starts over at.
const SIGNATURE: u32 = if cfg!(target_arch = "x86_64") {
    0x5305_3053
} else {
    0xd428_bc00
};
/// The turns of a section that something interrupts, which takes long enough for
/// that. It ends all the same, as what comes just before it is over by then, and
/// nothing else may run on the CPU.
const LONG: u64 = 1 << 28;
/// `cpu_id` without a registration.
const NO_CPU: u32 = u32::MAX;

/// `struct rseq`. The kernel writes it behind the compiler's back.
#[repr(C, align(64))]
#[derive(Default)]
struct Area {
    cpu_id_start: AtomicU32,
    cpu_id: AtomicU32,
    section: AtomicPtr<Section>,
    flags: AtomicU32,
    node_id: AtomicU32,
    rest: [AtomicU32; 10],
}

/// `struct rseq_cs`
#[repr(C, align(32))]
struct Section {
    version: u32,
    flags: u32,
    start: u64,
    len: u64,
    abort: u64,
}

/// A counter of one CPU, on a cache line of its own.
#[repr(C, align(64))]
#[derive(Default)]
struct Counter(AtomicU64);

// Adds one to the counter of this CPU in a section that takes `turns` turns
// of a loop between the load and the store. Returns whether it did, or else
// the section was left.
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    "rseq_add:",
    "mov [rdi + 8], rsi",
    "rseq_add_start:",
    "mov eax, [rdi + 4]",
    "shl rax, 6",
    "add rax, rdx",
    "mov r8, [rax]",
    "add r8, 1",
    "2: sub rcx, 1",
    "jnz 2b",
    "mov [rax], r8",
    "rseq_add_end:",
    "mov eax, 1",
    "ret",
    ".byte 0x0f, 0xb9, 0x3d",
    ".long {signature}",
    "rseq_add_abort:",
    "xor eax, eax",
    "ret",
    ".long 0",
    "rseq_add_unsigned:",
    "xor eax, eax",
    "ret",
    signature = const SIGNATURE,
);
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    "rseq_add:",
    "str x1, [x0, #8]",
    "rseq_add_start:",
    "ldr w4, [x0, #4]",
    "add x4, x2, x4, lsl #6",
    "ldr x5, [x4]",
    "add x5, x5, #1",
    "2: subs x3, x3, #1",
    "b.ne 2b",
    "str x5, [x4]",
    "rseq_add_end:",
    "mov x0, #1",
    "ret",
    ".inst {signature}",
    "rseq_add_abort:",
    "mov x0, #0",
    "ret",
    ".inst 0",
    "rseq_add_unsigned:",
    "mov x0, #0",
    "ret",
    signature = const SIGNATURE,
);

extern "C" {
    fn rseq_add(
        area: *const Area,
        section: *const Section,
        counters: *const Counter,
        turns: u64,
    ) -> u64;
    fn rseq_add_start();
    fn rseq_add_end();
    fn rseq_add_abort();
    fn rseq_add_unsigned();
}

fn address(code: unsafe extern "C" fn()) -> u64 {
    code as *const () as u64
}

/// The section inside `rseq_add`, which is left for `abort`.
fn section(abort: unsafe extern "C" fn()) -> Section {
    let start = address(rseq_add_start);
    Section {
        version: 0,
        flags: 0,
        start,
        len: address(rseq_add_end) - start,
        abort: address(abort),
    }
}

fn rseq(area: u64, size: u32, flags: u32, signature: u32) -> Result<(), i32> {
    let args = [area, size.into(), flags.into(), signature.into()];
    call(Sys::rseq, args).map(|_| ())
}

impl Area {
    fn at(&self) -> u64 {
        &raw const *self as u64
    }

    fn register(&self) -> Result<(), i32> {
        rseq(self.at(), SIZE, 0, SIGNATURE)
    }

    fn unregister(&self) -> Result<(), i32> {
        rseq(self.at(), SIZE, UNREGISTER, SIGNATURE)
    }

    fn cpus(&self) -> (u32, u32) {
        (self.cpu_id_start.load(SeqCst), self.cpu_id.load(SeqCst))
    }

    /// One try of the section.
    fn add(&self, section: &Section, counters: &[Counter], turns: u64) -> bool {
        // SAFETY: the calling thread registered `self`, so `cpu_id` is the
        // number of a CPU, and there is a counter for each.
        unsafe { rseq_add(self, section, counters.as_ptr(), turns) == 1 }
    }
}

/// A counter for each CPU a machine of the tests may have.
fn counters() -> Vec<Counter> {
    (0..256).map(|_| Counter::default()).collect()
}

fn refusals(area: &Area) {
    let at = area.at();
    for (args, errno, what) in [
        ((at + 8, SIZE, 0), EINVAL, "a structure out of line"),
        ((at, SIZE - 1, 0), EINVAL, "a short structure"),
        ((at, SIZE, 1 << 4), EINVAL, "an unknown flag"),
        ((at, SIZE, UNREGISTER), EINVAL, "ending no registration"),
        ((0, SIZE, 0), EFAULT, "a null pointer"),
        ((4096, SIZE, 0), EFAULT, "an address with no memory"),
        ((1 << 63, SIZE, 0), EFAULT, "an address of the kernel"),
    ] {
        let (at, size, flags) = args;
        expect(rseq(at, size, flags, SIGNATURE), Err(errno), what);
    }

    must(area.register(), "rseq");
    let other = Area::default();
    for flags in [0, UNREGISTER] {
        let of = |at, size, signature| rseq(at, size, flags, signature);
        let wrong = SIGNATURE + 1;
        expect(of(other.at(), SIZE, SIGNATURE), Err(EINVAL), "another");
        expect(of(at, SIZE * 2, SIGNATURE), Err(EINVAL), "another size");
        expect(of(at, SIZE, wrong), Err(EPERM), "another signature");
    }
    expect(area.register(), Err(EBUSY), "registering again");
    must(area.unregister(), "ending the registration");
    expect(area.cpus(), (0, NO_CPU), "the CPU without a registration");
    expect(area.unregister(), Err(EINVAL), "ending it again");
}

/// The structure follows the thread over every CPU.
fn names_the_cpu(area: &Area) {
    let cpus = cpu::usable();
    for &on in cpus.iter().chain(cpus.iter().rev()) {
        cpu::pin(on);
        expect(area.cpus(), (on as u32, on as u32), "the CPU it names");
        expect(cpu::current(), on, "the CPU the thread is on");
        expect(area.node_id.load(SeqCst), 0, "the node it names");
    }
    must(cpu::set_affinity(&cpu::mask_of(&cpus)), "the affinity");
}

const SIG_DFL: usize = 0;

/// Where the last `SIGUSR1` interrupted a thread.
static INTERRUPTED: AtomicU64 = AtomicU64::new(0);

#[cfg(target_arch = "x86_64")]
const PC_OFFSET: usize = 168;
#[cfg(target_arch = "aarch64")]
const PC_OFFSET: usize = 440;

extern "C" fn note_place(_signal: c_int, _info: *mut c_void, context: *mut c_void) {
    // SAFETY: `context` is the kernel's `ucontext`, which has the program
    // counter there.
    let pc = unsafe { context.cast::<u8>().add(PC_OFFSET).cast::<u64>().read() };
    INTERRUPTED.store(pc, SeqCst);
}

fn note_signals() {
    let handler = note_place as extern "C" fn(c_int, *mut c_void, *mut c_void);
    sys::set_handler(sys::SIGUSR1, handler as usize, sys::SA_SIGINFO);
}

/// Runs `interrupt` on the id of a thread again and again while that thread,
/// first on `on`, is in one long section after another, until it left one and
/// `is_enough`.
fn interrupted(on: usize, interrupt: impl Fn(u64), is_enough: impl Fn(&Area) -> bool + Sync) {
    let id = AtomicU64::new(0);
    let done = AtomicBool::new(false);
    thread::scope(|scope| {
        scope.spawn(|| {
            cpu::pin(on);
            let area = Area::default();
            must(area.register(), "rseq of a thread");
            id.store(must(call(Sys::gettid, []), "gettid"), SeqCst);
            let (section, counters) = (section(rseq_add_abort), counters());
            loop {
                if area.add(&section, &counters, LONG) {
                    continue;
                }
                expect(
                    area.section.load(SeqCst),
                    null_mut(),
                    "the section after it",
                );
                if is_enough(&area) {
                    break;
                }
            }
            must(area.unregister(), "ending the registration of a thread");
            done.store(true, SeqCst);
        });
        while !done.load(SeqCst) {
            thread::sleep(Duration::from_millis(1));
            let at = INTERRUPTED.load(SeqCst);
            let inside = address(rseq_add_start)..address(rseq_add_end);
            expect(inside.contains(&at), false, "a handler inside the section");
            match id.load(SeqCst) {
                0 => {}
                id => interrupt(id),
            }
        }
    });
}

fn starts_over_after_a_signal(cpus: &[usize]) {
    let process = u64::from(std::process::id());
    interrupted(
        cpus[0],
        |id| {
            // The thread may have ended.
            let _ = call(Sys::tgkill, [process, id, sys::SIGUSR1 as u64]);
        },
        |_| INTERRUPTED.load(SeqCst) == address(rseq_add_abort),
    );
}

/// The thread that looks on wakes up on the CPU of the section.
fn starts_over_after_a_switch(cpus: &[usize]) {
    cpu::pin(cpus[0]);
    interrupted(cpus[0], |_| {}, |_| true);
    must(cpu::set_affinity(&cpu::mask_of(cpus)), "the affinity");
}

fn starts_over_after_a_move(cpus: &[usize]) {
    let [from, to, ..] = *cpus else {
        return;
    };
    let masks = [to, from].map(|cpu| cpu::mask_of(&[cpu]));
    let moves = AtomicUsize::new(0);
    interrupted(
        from,
        |id| {
            // Back as well: a thread that is there already does not move.
            let mask = &masks[moves.fetch_add(1, SeqCst) % 2];
            let args = [id, size_of_val(mask) as u64, mask.as_ptr() as u64];
            let _ = call(Sys::sched_setaffinity, args);
        },
        |area| area.cpu_id.load(SeqCst) == to as u32,
    );
}

/// A thread on another CPU has it leave a section that has no end.
fn starts_over_after_a_barrier(cpus: &[usize]) {
    const LEAVE_SECTION: u64 = 1 << 7;
    const REGISTER: u64 = 1 << 8;
    const FLAG_CPU: u64 = 1;
    /// More than other threads interrupt by chance in the time.
    const TIMES: u32 = 50;
    const LIMIT: Duration = Duration::from_secs(5);
    let [on, from, ..] = *cpus else {
        return;
    };
    let barrier = |args: [u64; 3]| must(call(Sys::membarrier, args), "membarrier");
    barrier([REGISTER, 0, 0]);
    cpu::pin(from);
    for args in [[LEAVE_SECTION, FLAG_CPU, on as u64], [LEAVE_SECTION, 0, 0]] {
        let left = AtomicU32::new(0);
        thread::scope(|scope| {
            scope.spawn(|| {
                cpu::pin(on);
                let area = Area::default();
                must(area.register(), "rseq of a thread");
                let (section, counters) = (section(rseq_add_abort), counters());
                while left.load(SeqCst) < TIMES {
                    let ended = area.add(&section, &counters, u64::MAX);
                    expect(ended, false, "the end of a section without one");
                    left.fetch_add(1, SeqCst);
                }
                must(area.unregister(), "ending the registration of a thread");
            });
            let start = Instant::now();
            while left.load(SeqCst) < TIMES {
                expect(start.elapsed() < LIMIT, true, "a barrier ends a section");
                barrier(args);
                thread::sleep(Duration::from_millis(1));
            }
        });
    }
    must(cpu::set_affinity(&cpu::mask_of(cpus)), "the affinity");
}

/// Two threads for each CPU add to its counter with a plain load and store,
/// for as long as it takes one to be interrupted between them.
fn counts_exactly(cpus: &[usize]) {
    const TIME: Duration = Duration::from_millis(60);
    const LIMIT: Duration = Duration::from_secs(5);
    const TURNS: u64 = 2_000;
    let counters = counters();
    let (added, left) = (AtomicU64::new(0), AtomicU64::new(0));
    thread::scope(|scope| {
        for _ in 0..cpus.len() * 2 {
            scope.spawn(|| {
                let area = Area::default();
                must(area.register(), "rseq of a thread");
                let section = section(rseq_add_abort);
                let start = Instant::now();
                let goes_on = || match left.load(SeqCst) {
                    0 => start.elapsed() < LIMIT,
                    _ => start.elapsed() < TIME,
                };
                while goes_on() {
                    let result = match area.add(&section, &counters, TURNS) {
                        true => &added,
                        false => &left,
                    };
                    result.fetch_add(1, SeqCst);
                }
                must(area.unregister(), "ending the registration of a thread");
            });
        }
    });
    let sum: u64 = counters.iter().map(|it| it.0.load(SeqCst)).sum();
    expect(sum, added.load(SeqCst), "the sum of the counters");
    expect(left.load(SeqCst) > 0, true, "a section was left");
}

/// A section that would go on at code without the signature is an error.
fn needs_the_signature(area: &Area) {
    let pid = sys::spawn(|| {
        // Rust has a handler, which returns from an error it knows nothing of.
        sys::set_handler(sys::SIGSEGV, SIG_DFL, 0);
        let (section, counters) = (section(rseq_add_unsigned), counters());
        while area.add(&section, &counters, LONG) {}
        0
    });
    let mut status = 0;
    // SAFETY: `status` is a valid out pointer; the child is ours.
    while unsafe { sys::waitpid(pid, &mut status, 1) } == 0 {
        // SAFETY: plain libc call.
        unsafe { sys::kill(pid, sys::SIGUSR1) };
        thread::sleep(Duration::from_millis(1));
    }
    expect(
        sys::term_signal(status),
        Some(sys::SIGSEGV),
        "the signal that ended a section without a signature",
    );
}

/// A child has a copy of the memory, with the structure. A thread shares it
/// and a program has another.
fn who_keeps_it(area: &Area) {
    let pid = sys::spawn(|| {
        expect(area.register(), Err(EBUSY), "registering again in a child");
        names_the_cpu(area);
        0
    });
    expect(sys::exit_code(sys::wait(pid)), Some(0), "the child");
    let registers = || {
        let own = Area::default();
        must(own.register(), "the rseq of a thread");
        must(own.unregister(), "ending it");
    };
    thread::scope(|scope| drop(scope.spawn(registers)));
    let program = std::env::current_exe().unwrap_or_else(|err| fail(err));
    let status = std::process::Command::new(program).arg("again").status();
    let status = status.unwrap_or_else(|err| fail(format!("running it again: {err}")));
    expect(status.success(), true, "registering in a program");
}

fn main() {
    // The kernel writes to it until it is unregistered, which has to be
    // before its place on the stack serves something else.
    let area = Area::default();
    if std::env::args().len() > 1 {
        must(area.register(), "the rseq of a program");
        must(area.unregister(), "ending it in a program");
        return;
    }
    refusals(&area);
    let cpus = cpu::usable();
    note_signals();
    starts_over_after_a_signal(&cpus);
    starts_over_after_a_switch(&cpus);
    starts_over_after_a_move(&cpus);
    starts_over_after_a_barrier(&cpus);
    counts_exactly(&cpus);
    must(area.register(), "rseq");
    names_the_cpu(&area);
    needs_the_signature(&area);
    who_keeps_it(&area);
    must(area.unregister(), "ending the registration at last");
}
