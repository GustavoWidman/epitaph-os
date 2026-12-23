// standalone: Executes itself with registers that the new program must not mind.
//! A thread keeps the registers that the kernel has no use for: vectors, those
//! that control and report arithmetic, and the bases through which it finds its
//! own data. It finds them after every sleep, whether its CPU ran nothing
//! meanwhile, another thread with others, or it moved to a CPU where it had
//! others before; and through signals, a debugger and the end of threads whose
//! place in the kernel's memory it takes.

use std::{
    arch::asm,
    ffi::{c_char, c_int},
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed},
    thread,
    time::Duration,
};

use cases::{
    cpu,
    identity::{expect, must},
    raw::{self, call, Sys},
    sys,
    trace::{expect_next, get_set, go_on, set_set, traced, Event, NT_PRFPREG},
};

/// What of [`Registers`] the CPU and the kernel let a program use, for
/// [`Registers::through`].
static HAS: AtomicU64 = AtomicU64::new(0);
const WIDE: u64 = 1;
const BASES: u64 = 2;

fn look_at_cpu() {
    #[cfg(target_arch = "x86_64")]
    let has = {
        let wide = is_x86_feature_detected!("avx");
        let bases = cases::segment::is_free();
        (u64::from(wide) * WIDE) | (u64::from(bases) * BASES)
    };
    #[cfg(target_arch = "aarch64")]
    let has = BASES;
    HAS.store(has, Relaxed);
}

#[repr(C, align(32))]
#[derive(Clone, Debug, PartialEq)]
struct Registers {
    /// 16 of them on x86_64, with 16 bytes each if they are not wide, as on
    /// aarch64.
    vectors: [[u64; 4]; 32],
    /// MXCSR and the control word of the x87, or `FPCR` and `FPSR`.
    control: [u64; 2],
    /// Of FS and GS, or `TPIDR_EL0` and nothing.
    bases: [u64; 2],
    /// Those of MMX, which are the x87's.
    small: [u64; 8],
}

impl Registers {
    /// Registers that all differ from those of any other `seed`.
    fn of(seed: u64) -> Registers {
        const X86_64: bool = cfg!(target_arch = "x86_64");
        let has = HAS.load(Relaxed);
        let rounding = seed % 4;
        let value = |at: usize| (seed << 16) | 0xa500 | at as u64;
        let (count, words) = match (X86_64, has & WIDE != 0) {
            (true, true) => (16, 4),
            (true, false) => (16, 2),
            _ => (32, 2),
        };
        let mut registers = Registers {
            vectors: [[0; 4]; 32],
            control: match X86_64 {
                // How they round, and flags that arithmetic sets.
                true => [
                    0x1f80 | rounding << 13 | (seed % 64),
                    0x37f | rounding << 10,
                ],
                false => [rounding << 22, seed % 32],
            },
            bases: [0; 2],
            small: [0; 8],
        };
        for (n, vector) in registers.vectors[..count].iter_mut().enumerate() {
            (0..words).for_each(|word| vector[word] = value(n * 4 + word));
        }
        if has & BASES != 0 {
            registers.bases[0] = 0x10000 + seed % 0x10000 * 16;
        }
        if X86_64 {
            registers.bases[1] = registers.bases[0] * 2;
            (0..8).for_each(|n| registers.small[n] = value(128 + n));
        }
        registers
    }

    /// Puts them in the CPU and makes call `sys`. Returns what that does and
    /// leaves what is in the CPU then. It may run in a signal handler that
    /// interrupts itself.
    fn through(&mut self, sys: Sys, args: [u64; 4]) -> i64 {
        let result;
        // SAFETY: the calls of this test touch no memory that Rust does not know
        // of, every register is declared as changed or put back, and nothing
        // looks for the thread's own data before the bases are.
        #[cfg(target_arch = "x86_64")]
        unsafe {
            asm!(
                "test r13, 1",
                "jz 2f",
                ".irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15",
                "vmovdqu ymm\\i, [r12 + 32 * \\i]",
                ".endr",
                "jmp 3f",
                "2:",
                ".irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15",
                "movdqu xmm\\i, [r12 + 32 * \\i]",
                ".endr",
                "3:",
                "ldmxcsr [r12 + 1024]",
                "fldcw [r12 + 1032]",
                ".irp i,0,1,2,3,4,5,6,7",
                "movq mm\\i, [r12 + 1056 + 8 * \\i]",
                ".endr",
                "test r13, 2",
                "jz 4f",
                "rdfsbase r14",
                "rdgsbase r15",
                "mov r8, [r12 + 1040]",
                "wrfsbase r8",
                "mov r8, [r12 + 1048]",
                "wrgsbase r8",
                "4:",
                "syscall",
                "test r13, 2",
                "jz 5f",
                "rdfsbase r8",
                "mov [r12 + 1040], r8",
                "rdgsbase r8",
                "mov [r12 + 1048], r8",
                "wrfsbase r14",
                "wrgsbase r15",
                "5:",
                ".irp i,0,1,2,3,4,5,6,7",
                "movq [r12 + 1056 + 8 * \\i], mm\\i",
                ".endr",
                "emms",
                "fnstcw [r12 + 1032]",
                "stmxcsr [r12 + 1024]",
                "fninit",
                "mov r8d, 0x1f80",
                "push r8",
                "ldmxcsr [rsp]",
                "pop r8",
                "test r13, 1",
                "jz 6f",
                ".irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15",
                "vmovdqu [r12 + 32 * \\i], ymm\\i",
                ".endr",
                "vzeroupper",
                "jmp 7f",
                "6:",
                ".irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15",
                "movdqu [r12 + 32 * \\i], xmm\\i",
                ".endr",
                "7:",
                in("r12") self,
                in("r13") HAS.load(Relaxed),
                out("r14") _,
                out("r15") _,
                inout("rax") sys.number() => result,
                in("rdi") args[0],
                in("rsi") args[1],
                in("rdx") args[2],
                in("r10") args[3],
                clobber_abi("C"),
            );
        }
        // SAFETY: as above.
        #[cfg(target_arch = "aarch64")]
        unsafe {
            asm!(
                ".macro every_vector op",
                ".irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15",
                "\\op q\\i, [x20, #32 * \\i]",
                ".endr",
                ".irp i,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
                "\\op q\\i, [x20, #32 * \\i]",
                ".endr",
                ".endm",
                "every_vector ldr",
                "add x11, x20, #1024",
                "ldp x9, x10, [x11]",
                "msr fpcr, x9",
                "msr fpsr, x10",
                "mrs x21, tpidr_el0",
                "ldr x9, [x20, #1040]",
                "msr tpidr_el0, x9",
                "svc #0",
                "mrs x9, tpidr_el0",
                "str x9, [x20, #1040]",
                "msr tpidr_el0, x21",
                "mrs x9, fpcr",
                "mrs x10, fpsr",
                "add x11, x20, #1024",
                "stp x9, x10, [x11]",
                "msr fpcr, xzr",
                "every_vector str",
                ".purgem every_vector",
                in("x20") self,
                out("x21") _,
                in("x8") sys.number(),
                inout("x0") args[0] => result,
                in("x1") args[1],
                in("x2") args[2],
                in("x3") args[3],
                out("v8") _, out("v9") _, out("v10") _, out("v11") _,
                out("v12") _, out("v13") _, out("v14") _, out("v15") _,
                clobber_abi("C"),
            );
        }
        result
    }
}

/// Makes call `sys` with the registers of `seed`, and fails the test if others
/// come out of it.
fn keeps(seed: u64, sys: Sys, args: [u64; 4], what: &str) -> i64 {
    let mine = Registers::of(seed);
    let mut registers = mine.clone();
    let result = registers.through(sys, args);
    if registers != mine {
        cases::fail(format!(
            "other registers {what}: {registers:x?} for {mine:x?}"
        ));
    }
    result
}

fn sleeps(seed: u64, time: Duration, what: &str) -> i64 {
    const CLOCK_MONOTONIC: u64 = 1;
    let time = [time.as_secs(), time.subsec_nanos().into()];
    let args = [CLOCK_MONOTONIC, 0, time.as_ptr() as u64, 0];
    keeps(seed, Sys::clock_nanosleep, args, what)
}

fn moves(seed: u64, cpu: usize, what: &str) {
    let mask = cpu::mask_of(&[cpu]);
    let args = [0, size_of_val(&mask) as u64, mask.as_ptr() as u64, 0];
    let result = keeps(seed, Sys::sched_setaffinity, args, what);
    expect(result, 0, "sched_setaffinity");
}

const SHORT: Duration = Duration::from_micros(200);

/// Nothing else runs on the CPU, but the kernel uses vectors for random bytes.
fn alone(cpu: usize) {
    cpu::pin(cpu);
    let mut bytes = [0u8; 8192];
    for seed in 0..100 {
        expect(sleeps(seed, SHORT, "after a sleep"), 0, "clock_nanosleep");
        let args = [bytes.as_mut_ptr() as u64, bytes.len() as u64, 0, 0];
        let result = keeps(seed, Sys::getrandom, args, "after random bytes");
        expect(result, bytes.len() as i64, "getrandom");
    }
}

/// Each CPU still has what the thread left there when it comes back with
/// something else.
fn across(cpus: &[usize]) {
    let mut seed = 0;
    for _ in 0..100 {
        for &cpu in cpus {
            seed += 1;
            moves(seed, cpu, "after a move");
            expect(cpu::current(), cpu, "the CPU");
            sleeps(seed + 1000, SHORT, "after a sleep between moves");
        }
    }
}

/// Threads that share a CPU, of which each sleeps while the others run.
fn between_others(cpu: usize) {
    thread::scope(|scope| {
        for thread in 0..3 {
            scope.spawn(move || {
                cpu::pin(cpu);
                for round in 0..200 {
                    let seed = round * 3 + thread;
                    let time = SHORT / (thread as u32 + 1);
                    sleeps(seed, time, "after others ran");
                    keeps(seed + 1, Sys::sched_yield, [0; 4], "after giving way");
                }
            });
        }
    });
}

/// Threads that go wherever there is room.
fn everywhere(cpus: &[usize]) {
    thread::scope(|scope| {
        for thread in 0..2 * cpus.len() as u64 + 1 {
            scope.spawn(move || {
                for round in 0..200 {
                    let seed = round * 100 + thread;
                    match (round + thread) % 3 {
                        0 => keeps(seed, Sys::sched_yield, [0; 4], "in a crowd"),
                        _ => sleeps(seed, SHORT, "after a sleep in a crowd"),
                    };
                }
            });
        }
    });
}

/// A child begins with the registers of its parent, not with those that the one
/// before it had when it ended.
fn in_children() {
    for seed in 0..200 {
        let args = [sys::SIGCHLD as u64, 0, 0, 0];
        let child = keeps(seed, Sys::clone, args, "after a fork");
        if child == 0 {
            Registers::of(seed + 1000).through(Sys::exit_group, [0; 4]);
        }
        expect(child > 0, true, "a child");
        expect(sys::wait(child as i32), 0, "the end of a child");
    }
}

static HANDLED: AtomicUsize = AtomicUsize::new(0);

/// Leaves other registers in the CPU. The thread's own data is out of reach.
extern "C" fn handle(_: c_int) {
    Registers::of(77_777).through(Sys::getppid, [0; 4]);
    HANDLED.fetch_add(1, Relaxed);
}

fn through_signals(cpus: &[usize]) {
    sys::set_handler(sys::SIGUSR1, handle as *const () as usize, 0);
    // SAFETY: only asks.
    let pid = unsafe { sys::getpid() } as u64;
    let tid = must(call(Sys::gettid, [0]), "gettid");
    let args = [pid, tid, sys::SIGUSR1 as u64, 0];
    for seed in 0..50 {
        keeps(seed, Sys::tgkill, args, "after a signal");
    }
    expect(HANDLED.load(Relaxed), 50, "signals");
    let done = AtomicBool::new(false);
    thread::scope(|scope| {
        scope.spawn(|| {
            cpu::pin(cpus[cpus.len() - 1]);
            while !done.load(Relaxed) {
                must(call(Sys::tgkill, [pid, tid, args[2]]), "tgkill");
                thread::sleep(SHORT);
            }
        });
        cpu::pin(cpus[0]);
        for seed in 0..200 {
            let result = sleeps(seed, SHORT * 2, "after a sleep with signals");
            expect(
                [0, -i64::from(raw::EINTR)].contains(&result),
                true,
                "a sleep",
            );
        }
        done.store(true, Relaxed);
    });
}

/// A debugger on another CPU changes a vector of a thread that slept meanwhile.
fn for_debuggers(cpus: &[usize]) {
    const ROUNDS: u64 = 20;
    const CHANGED: usize = 3;
    let place = if cfg!(target_arch = "x86_64") { 160 } else { 0 } + 16 * CHANGED;
    cpu::pin(cpus[0]);
    let pid = traced(0, || {
        cpu::pin(cpus[cpus.len() - 1]);
        // SAFETY: only asks.
        let pid = unsafe { sys::getpid() } as u64;
        let differs = |seed: u64| {
            let mut registers = Registers::of(seed);
            registers.through(Sys::tgkill, [pid, pid, sys::SIGUSR1 as u64, 0]);
            let mut want = Registers::of(seed);
            want.vectors[CHANGED][0] = !seed;
            registers != want
        };
        c_int::from((0..ROUNDS).any(differs))
    });
    let mut image = [0; 1024];
    for seed in 0..ROUNDS {
        go_on(pid, 0);
        expect_next(pid, Event::Signal(sys::SIGUSR1), "a stop");
        let size = must(get_set(pid, NT_PRFPREG, &mut image), "NT_PRFPREG");
        image[place..][..8].copy_from_slice(&(!seed).to_le_bytes());
        must(
            set_set(pid, NT_PRFPREG, &image[..size]),
            "setting NT_PRFPREG",
        );
    }
    go_on(pid, 0);
    expect_next(pid, Event::Exited(0), "what the tracee has");
}

/// A new program has its own from the start.
fn in_a_new_program() {
    let pid = sys::spawn(|| {
        let args = [
            c"kept_registers".as_ptr(),
            c"new".as_ptr(),
            std::ptr::null(),
        ];
        let none: [*const c_char; 1] = [std::ptr::null()];
        let path = c"/proc/self/exe".as_ptr() as u64;
        let args = [path, args.as_ptr() as u64, none.as_ptr() as u64, 0];
        Registers::of(1).through(Sys::execve, args);
        1
    });
    expect(sys::wait(pid), 0, "a new program");
}

fn main() {
    look_at_cpu();
    let cpus = cpu::usable();
    if std::env::args().nth(1).is_some_and(|arg| arg == "new") {
        return alone(cpus[0]);
    }
    in_children();
    everywhere(&cpus);
    alone(cpus[0]);
    across(&cpus[..cpus.len().min(2)]);
    between_others(cpus[0]);
    through_signals(&cpus);
    for_debuggers(&cpus);
    in_a_new_program();
}
