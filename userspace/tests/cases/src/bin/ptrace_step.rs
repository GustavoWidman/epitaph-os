// standalone: Compares the exact address of a signal handler across functions.
//! A tracer that steps its tracee, over instructions, system calls and into
//! a signal handler, and stops it at breakpoints in its code and at the
//! hardware's breakpoints and watchpoints.

use std::ffi::c_int;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::{Duration, Instant};

use cases::identity::{expect, must};
use cases::supervise::{pause, put_down};
use cases::{cpu, fail, raw, sched, sys, trace::*};

const X86_64: bool = cfg!(target_arch = "x86_64");
/// The trap flag, with which x86_64 steps. The tracer never sees it.
const TRAP_FLAG: u64 = 1 << 8;
/// What DR6 has of a step and of the four breakpoints.
const CAUSES: u64 = 1 << 14 | 0xf;

/// Four instructions that do nothing and a return.
#[unsafe(naked)]
extern "C" fn slide() {
    core::arch::naked_asm!("nop", "nop", "nop", "nop", "ret");
}

/// `getppid`, with a name for the instruction that makes the call and for
/// the one behind it.
#[unsafe(naked)]
extern "C" fn parent_by_hand() {
    #[cfg(target_arch = "x86_64")]
    core::arch::naked_asm!("mov eax, 110", "syscall", "nop", "nop", "ret");
    #[cfg(target_arch = "aarch64")]
    core::arch::naked_asm!("mov x8, #173", "svc #0", "nop", "nop", "ret");
}

/// Reads a register that the kernel answers for.
#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
extern "C" fn processor() {
    core::arch::naked_asm!("mrs x0, midr_el1", "nop", "nop", "ret");
}

/// Waits for an interrupt, which the kernel does not let a program do.
#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
extern "C" fn waiting() {
    core::arch::naked_asm!("wfi", "nop", "nop", "ret");
}

/// The lengths of a `nop`, of the instruction that loads a call's number,
/// and of the one that makes it.
const NOP: u64 = if X86_64 { 1 } else { 4 };
const LOAD: u64 = if X86_64 { 5 } else { 4 };
const CALL: u64 = if X86_64 { 2 } else { 4 };

static mut WATCHED: u64 = 0;

fn watched() -> u64 {
    &raw const WATCHED as u64
}

/// Steps the tracee and returns the `siginfo_t` of the trap.
fn step(pid: Pid) -> SigInfo {
    resume(SINGLESTEP, pid);
    expect_next(pid, Event::Signal(SIGTRAP), "a step");
    must(siginfo(pid), "the siginfo of a step")
}

/// Puts the tracee at the first instruction of `function`.
fn enter(pid: Pid, function: extern "C" fn()) -> u64 {
    let start = function as *const () as u64;
    let mut registers = Registers::of(pid);
    registers.set_pc(start);
    registers.set(pid);
    start
}

/// Whether the CPU says that it is a hypervisor's.
#[cfg(target_arch = "x86_64")]
fn is_guest() -> bool {
    std::arch::x86_64::__cpuid(1).ecx & 1 << 31 != 0
}

#[cfg(target_arch = "aarch64")]
fn is_guest() -> bool {
    false
}

/// Whether DR6 was empty at a step, so that the kernel could not know what
/// stopped the tracee and says what it says of an `int1`. Hyper-V on an
/// Intel Xeon 8573C loses DR6 before the guest reads it, some five times in a
/// million steps, and Linux reports the same there.
fn lost_its_cause(pid: Pid, info: &SigInfo) -> bool {
    is_guest()
        && (info.signo, info.code) == (SIGTRAP, TRAP_BRKPT)
        && must(debug_register(pid, 6), "DR6") & CAUSES == 0
}

fn steps_over_instructions() {
    let pid = traced(0, pause);
    let start = enter(pid, slide);
    let mut lost = 0;
    for n in 1..=3 {
        let info = step(pid);
        let registers = Registers::of(pid);
        let pc = registers.pc();
        expect(pc, start + n * NOP, "the program counter after a step");
        // Two in three steps are more than a host loses.
        if lost == 0 && lost_its_cause(pid, &info) {
            lost += 1;
        } else {
            expect((info.signo, info.code), (SIGTRAP, TRAP_TRACE), "a step");
        }
        expect(info.address(), pc, "where a step stopped");
        if X86_64 {
            expect(registers.flags() & TRAP_FLAG, 0, "the trap flag");
        }
    }
    if lost != 0 {
        let line = format!("ptrace_step: the host lost the cause of {lost} of 3 steps\n");
        must(std::fs::write("/dev/console", line), "/dev/console");
    }
    put_down(pid);
}

fn steps_over_a_call() {
    let pid = traced(0, pause);
    let start = enter(pid, parent_by_hand);
    step(pid);
    expect(Registers::of(pid).pc(), start + LOAD, "behind the load");
    let info = step(pid);
    let registers = Registers::of(pid);
    expect(registers.pc(), start + LOAD + CALL, "behind the call");
    expect(
        registers.result() as Pid,
        own_tid(),
        "what the call returned",
    );
    let code = if X86_64 { TRAP_BRKPT } else { sys::SI_USER };
    expect(
        (info.signo, info.code),
        (SIGTRAP, code),
        "a step over a call",
    );
    put_down(pid);
}

/// An instruction that the kernel carries out is a step like any other.
#[cfg(target_arch = "aarch64")]
fn steps_over_what_traps() {
    let pid = traced(0, pause);
    let start = enter(pid, processor);
    for n in 1..=2 {
        step(pid);
        let registers = Registers::of(pid);
        expect(registers.pc(), start + n * NOP, "a step over a register");
        expect(registers.result() != 0, true, "what the register has");
    }
    let start = enter(pid, waiting);
    for n in 1..=2 {
        step(pid);
        let pc = Registers::of(pid).pc();
        expect(pc, start + n * NOP, "a step over a wait");
    }
    put_down(pid);
}

/// A step stays a single instruction if another thread takes the CPU between
/// the instruction and the stop.
fn steps_without_the_cpu() {
    const TIME: Duration = Duration::from_millis(500);
    let cpus = cpu::usable();
    let pid = traced(0, pause);
    let mask = cpu::mask_of(&cpus[..1]);
    let args = [pid as u64, size_of_val(&mask) as u64, mask.as_ptr() as u64];
    must(raw::call(raw::Sys::sched_setaffinity, args), "the CPU");
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            cpu::pin(cpus[0]);
            must(sched::set(0, sched::FIFO, 1), "a real-time thread");
            while !done.load(SeqCst) {
                std::thread::sleep(Duration::from_micros(100));
            }
        });
        let start = Instant::now();
        while start.elapsed() < TIME {
            let at = enter(pid, slide);
            step(pid);
            expect(Registers::of(pid).pc(), at + NOP, "a step");
            #[cfg(target_arch = "aarch64")]
            {
                let at = enter(pid, processor);
                step(pid);
                let pc = Registers::of(pid).pc();
                expect(pc, at + NOP, "a step over a register");
            }
        }
        done.store(true, SeqCst);
    });
    put_down(pid);
}

extern "C" fn handler(_: c_int) {}

/// A step that delivers a signal stops at the handler's first instruction.
fn steps_into_a_handler() {
    let pid = traced(0, || {
        sys::set_handler(SIGUSR2, handler as *const () as usize, 0);
        raise(SIGUSR2);
        9
    });
    go_on(pid, 0);
    expect_next(pid, Event::Signal(SIGUSR2), "the delivery");
    must(
        ptrace(SINGLESTEP, pid, 0, SIGUSR2 as u64),
        "a step with a signal",
    );
    expect_next(pid, Event::Signal(SIGTRAP), "the handler");
    let registers = Registers::of(pid);
    expect(
        registers.pc(),
        handler as *const () as u64,
        "where the handler starts",
    );
    if X86_64 {
        expect(registers.flags() & TRAP_FLAG, 0, "the trap flag");
    }
    let info = must(siginfo(pid), "the siginfo");
    expect(
        (info.signo, info.code),
        (SIGTRAP, SIGTRAP),
        "the stop at a handler",
    );
    go_on(pid, 0);
    expect_next(pid, Event::Exited(9), "the end");
}

/// A breakpoint in the code, as a debugger sets it, steps over it and sets
/// it back.
fn breakpoint() {
    let pid = traced(0, || {
        slide();
        slide();
        5
    });
    let at = slide as *const () as u64 + NOP;
    let old = must(peek(pid, at), "the code");
    let trap = if X86_64 {
        old & !0xff | 0xcc
    } else {
        old & !0xffff_ffff | 0xd420_0000
    };
    must(poke(pid, at, trap), "setting a breakpoint");
    expect(
        must(peek(pid, at), "the code"),
        trap,
        "the code with a breakpoint",
    );
    for _ in 0..2 {
        go_on(pid, 0);
        expect_next(pid, Event::Signal(SIGTRAP), "a breakpoint");
        let info = must(siginfo(pid), "the siginfo");
        let mut registers = Registers::of(pid);
        if X86_64 {
            // Behind the breakpoint, and from the kernel.
            expect(registers.pc(), at + 1, "behind the breakpoint");
            expect((info.code, info.address()), (SI_KERNEL, 0), "an int3");
            registers.set_pc(at);
            registers.set(pid);
        } else {
            expect(registers.pc(), at, "at the breakpoint");
            expect((info.code, info.address()), (TRAP_BRKPT, at), "a brk");
        }
        must(poke(pid, at, old), "taking the breakpoint out");
        step(pid);
        expect(Registers::of(pid).pc(), at + NOP, "behind the instruction");
        must(poke(pid, at, trap), "setting the breakpoint again");
    }
    must(poke(pid, at, old), "taking the breakpoint out");
    go_on(pid, 0);
    expect_next(pid, Event::Exited(5), "the end");
    // The tracer's own copy of the code never had it.
    slide();
}

fn hardware(what: Watch, name: &str) {
    let pid = traced(0, || {
        slide();
        // SAFETY: the child has one thread.
        unsafe { (&raw mut WATCHED).write_volatile(1) };
        // SAFETY: as above.
        let read = unsafe { (&raw const WATCHED).read_volatile() };
        6 + read as c_int
    });
    if hardware_count(pid, what) == 0 {
        fail(format!("no hardware for {name}"));
    }
    let (at, len) = match what {
        Watch::Execute => (slide as *const () as u64 + NOP, 4),
        _ => (watched(), 8),
    };
    must(arm(pid, what, at, len), name);
    go_on(pid, 0);
    expect_next(pid, Event::Signal(SIGTRAP), name);
    let info = must(siginfo(pid), name);
    let pc = Registers::of(pid).pc();
    expect((info.signo, info.code), (SIGTRAP, TRAP_HWBKPT), name);
    if what == Watch::Execute {
        expect(pc, at, "where a hardware breakpoint stopped");
    }
    // x86_64 says where the thread is, aarch64 what it touched.
    let said = if X86_64 { pc } else { at };
    expect(info.address(), said, "the address of a hardware trap");
    // x86_64 stops behind the store, aarch64 before it.
    let stored = u64::from(X86_64 && what != Watch::Execute);
    expect(must(peek(pid, watched()), name), stored, "what is stored");
    disarm(pid, what);
    go_on(pid, 0);
    expect_next(pid, Event::Exited(7), "the end");
}

/// A process that a thread forks, and the program it runs next, have none
/// of its breakpoints.
fn hardware_stays_with_its_thread() {
    let pid = traced(0, || {
        let child = sys::spawn(|| {
            slide();
            3
        });
        let (_, status) = must(wait_status(child, 0), "waiting for a child");
        status >> 8
    });
    let at = slide as *const () as u64;
    must(arm(pid, Watch::Execute, at, 4), "a hardware breakpoint");
    go_on(pid, 0);
    expect_next(pid, Event::Signal(sys::SIGCHLD), "the child's end");
    go_on(pid, 0);
    expect_next(pid, Event::Exited(3), "the end");
}

/// Addresses of the kernel are refused.
fn no_kernel_breakpoints() {
    let pid = traced(0, pause);
    let kernel = 0xffff_8000_0000_0000;
    let refused = match arm(pid, Watch::Execute, kernel, 4) {
        Err(raw::EINVAL) => true,
        // x86_64 refuses where the address is known bad, at its own write.
        Err(raw::EIO) if X86_64 => true,
        _ => false,
    };
    if !refused {
        fail("a breakpoint in the kernel");
    }
    put_down(pid);
}

fn main() {
    steps_over_instructions();
    steps_over_a_call();
    #[cfg(target_arch = "aarch64")]
    steps_over_what_traps();
    steps_without_the_cpu();
    steps_into_a_handler();
    breakpoint();
    hardware(Watch::Execute, "a hardware breakpoint");
    hardware_stays_with_its_thread();
    no_kernel_breakpoints();
    if !watchpoints_hang() {
        hardware(Watch::Write, "a write watchpoint");
        hardware(Watch::Access, "an access watchpoint");
    }
}
