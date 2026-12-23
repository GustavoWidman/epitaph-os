use std::arch::asm;
use std::ffi::c_int;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use cases::identity::{expect, must};
use cases::raw::{at, call, text, Sys, EFAULT, EIO, EPERM};
use cases::trace::*;
use cases::{cpu, fail, segment, sys};

const ARCH_SET_GS: u64 = 0x1001;
const ARCH_GET_GS: u64 = 0x1004;
/// Where `struct user_regs_struct` has `gs_base`.
const GS_BASE: usize = 22;

/// The last address of a program with four levels of page tables.
const LAST: u64 = (1 << 47) - 4096 - 1;
/// Addresses that no program has, whatever the levels. The second and the third
/// are not canonical either.
const PAST_USER: [u64; 5] = [
    (1 << 56) - 4096,
    1 << 56,
    1 << 63,
    0xffff_8000_0000_0000,
    u64::MAX,
];

/// How often threads that share a CPU take turns.
const TURNS: usize = 2000;
/// The argument of the program that this one becomes.
const FRESH: &str = "fresh";

fn set(base: u64) -> Result<u64, i32> {
    call(Sys::arch_prctl, [ARCH_SET_GS, base])
}

fn get() -> u64 {
    let mut base = 0u64;
    let place = &raw mut base as u64;
    must(call(Sys::arch_prctl, [ARCH_GET_GS, place]), "ARCH_GET_GS");
    std::hint::black_box(base)
}

/// The word at the base.
fn word() -> u64 {
    let word;
    // SAFETY: the base is that of a word.
    unsafe {
        asm!("mov {}, qword ptr gs:[0]", out(reg) word, options(readonly, nostack, preserves_flags))
    };
    word
}

/// Sets the base to that of a word, which is never freed.
fn point_to(value: u64) -> u64 {
    let base = &raw const *Box::leak(Box::new(value)) as u64;
    must(set(base), "ARCH_SET_GS");
    base
}

/// Loads the segment of a program's data into GS, whose base is 0.
fn load_segment() {
    // SAFETY: nothing else reads through GS.
    unsafe { asm!("mov gs, {:e}", in(reg) 0x2b, options(nostack, preserves_flags)) };
}

fn values() {
    expect(get(), 0, "the base of a program that set none");
    for base in [0, 4096, LAST, 0] {
        expect(set(base), Ok(0), &format!("setting {base:#x}"));
        expect(get(), base, "the base set");
    }
    let base = point_to(5);
    for past in PAST_USER {
        expect(set(past), Err(EPERM), &format!("setting {past:#x}"));
    }
    expect(
        call(Sys::arch_prctl, [ARCH_GET_GS, 1 << 63]),
        Err(EFAULT),
        "ARCH_GET_GS to a bad address",
    );
    expect((get(), word()), (base, 5), "the base after errors");
}

/// Whether the calling thread keeps its base while others run on its CPU. The
/// thread `number` 0 has none.
fn keeps(number: u64) -> bool {
    let base = match number {
        0 => {
            must(set(0), "ARCH_SET_GS");
            0
        }
        _ => point_to(number),
    };
    (0..TURNS).all(|turn| {
        if turn % 64 == 0 {
            thread::sleep(Duration::from_micros(50));
        } else {
            thread::yield_now();
        }
        get() == base && (number == 0 || word() == number)
    })
}

/// Bases that a program writes itself. The kernel keeps any that it can write.
const WRITTEN: [u64; 5] = [
    0,
    LAST,
    0xffff_8000_0000_0000,
    0xffff_ffff_8000_0000,
    u64::MAX,
];

/// Whether the calling thread keeps the bases that it writes, across system
/// calls, faults, signals and the threads that take turns with it.
fn keeps_written(first: usize) -> bool {
    (0..TURNS).all(|turn| {
        let base = WRITTEN[(first + turn) % WRITTEN.len()];
        segment::set_gs(base);
        match turn % 64 {
            0 => thread::sleep(Duration::from_micros(50)),
            1 => drop(std::hint::black_box(vec![1u8; 1 << 20])),
            _ => thread::yield_now(),
        }
        let yields = Sys::sched_yield.number() as u64;
        segment::gs() == base && get() == base && segment::fs_after(yields, base) == base
    })
}

/// A program may write its bases exactly if the kernel tells so.
fn written() {
    expect(
        segment::is_free(),
        segment::cpu_has(),
        "HWCAP2_FSGSBASE on a CPU that has the instructions",
    );
    if !segment::is_free() {
        return;
    }
    cpu::pin(cpu::usable()[0]);
    let children: Vec<_> = (0..2)
        .map(|first| sys::spawn(move || c_int::from(!keeps_written(first))))
        .collect();
    let thread = thread::spawn(|| keeps_written(2));
    expect(keeps_written(3), true, "a thread keeps what it writes");
    expect(thread.join().ok(), Some(true), "another thread does");
    for child in children {
        let code = sys::exit_code(sys::wait(child));
        expect(code, Some(0), "a process keeps what it writes");
    }
    traps();
}

/// Exceptions of a program whose base of GS is the last address: an `int3`, and
/// a watchpoint that the `mov ss` before a `syscall` hits, which the CPU reports
/// at the first instruction of the kernel.
fn traps() {
    static STACK_SEGMENT: AtomicU64 = AtomicU64::new(0x2b);
    static HITS: AtomicU64 = AtomicU64::new(0);
    extern "C" fn handler(_: c_int) {
        if segment::gs() == u64::MAX {
            HITS.fetch_add(1, Ordering::Relaxed);
        }
    }
    sys::set_handler(SIGTRAP, handler as *const () as usize, 0);
    segment::set_gs(u64::MAX);
    // SAFETY: the handler returns behind it.
    unsafe { asm!("int3") };
    expect(HITS.load(Ordering::Relaxed), 1, "the base in a trap");
    expect(segment::gs(), u64::MAX, "the base after a trap");
    segment::set_gs(0);
    if watchpoints_hang() {
        return;
    }
    let word = STACK_SEGMENT.as_ptr() as u64;
    let pid = traced(0, move || {
        segment::set_gs(u64::MAX);
        let mut parent = Sys::getppid.number() as u64;
        // SAFETY: the word holds the selector that SS has already.
        unsafe {
            asm!(
                "mov ss, word ptr [{}]",
                "syscall",
                in(reg) word,
                inout("rax") parent,
                out("rcx") _,
                out("r11") _,
                options(nostack),
            )
        };
        let is_right = parent == call(Sys::getppid, [0; 0]).unwrap_or(0);
        c_int::from(!is_right || segment::gs() != u64::MAX)
    });
    must(arm(pid, Watch::Access, word, 2), "an access watchpoint");
    go_on(pid, 0);
    // A kernel may tell the tracer of the hit or not.
    let mut event = next(pid);
    if event == Event::Signal(SIGTRAP) {
        go_on(pid, 0);
        event = next(pid);
    }
    expect(event, Event::Exited(0), "a system call after `mov ss`");
}

/// Threads and processes that take turns on one CPU, and one that goes from CPU
/// to CPU meanwhile.
fn switches() {
    let cpus = cpu::usable();
    cpu::pin(cpus[0]);
    let children: Vec<_> = (0..4)
        .map(|number| sys::spawn(|| c_int::from(!keeps(number))))
        .collect();
    let threads: Vec<_> = (0..3)
        .map(|number| thread::spawn(move || keeps(number)))
        .collect();
    let base = point_to(9);
    for turn in 0..TURNS {
        cpu::pin(cpus[turn % cpus.len()]);
        expect((get(), word()), (base, 9), "the base on another CPU");
    }
    for thread in threads {
        expect(thread.join().ok(), Some(true), "a thread keeps its base");
    }
    for child in children {
        let code = sys::exit_code(sys::wait(child));
        expect(code, Some(0), "a process keeps its base");
    }
}

fn children() {
    let base = point_to(3);
    let child = sys::spawn(|| {
        let inherits = (get(), word()) == (base, 3);
        point_to(4);
        c_int::from(!inherits)
    });
    expect(
        sys::exit_code(sys::wait(child)),
        Some(0),
        "a child has the base",
    );
    // A thread has a TLS pointer of its own, but this base.
    let inherits = thread::spawn(move || {
        let inherits = (get(), word()) == (base, 3);
        point_to(4);
        inherits
    });
    expect(inherits.join().ok(), Some(true), "a thread has the base");
    expect((get(), word()), (base, 3), "the base of the parent");
}

/// A segment that the program loads takes the base with it.
fn segments() {
    let base = point_to(6);
    for _ in 0..3 {
        load_segment();
        expect(get(), 0, "the base of a segment");
        thread::sleep(Duration::from_millis(1));
        expect(get(), 0, "the base of a segment after a sleep");
        must(set(base), "ARCH_SET_GS");
        load_segment();
        must(set(base), "ARCH_SET_GS");
        expect((get(), word()), (base, 6), "the base set again");
    }
}

/// A handler runs with the base of its thread, and what it sets stays.
fn handlers() {
    static SEEN: AtomicU64 = AtomicU64::new(0);
    static OTHER: AtomicU64 = AtomicU64::new(8);
    extern "C" fn handler(_: c_int) {
        SEEN.store(get(), Ordering::Relaxed);
        must(set(&raw const OTHER as u64), "ARCH_SET_GS in a handler");
    }
    let base = point_to(7);
    sys::set_handler(sys::SIGUSR1, handler as *const () as usize, 0);
    raise(sys::SIGUSR1);
    expect(SEEN.load(Ordering::Relaxed), base, "the base in a handler");
    expect(word(), 8, "the base that a handler set");
}

/// A new program starts without one, whoever wrote that of the last.
fn programs() {
    becomes(|| {
        point_to(2);
    });
    if segment::is_free() {
        becomes(|| segment::set_gs(u64::MAX));
    }
}

fn becomes(prepare: impl FnOnce()) {
    let child = sys::spawn(|| {
        prepare();
        let (path, name, arg) = (text("/proc/self/exe"), text("bases"), text(FRESH));
        let (argv, envp) = ([at(&name), at(&arg), 0], [0u64]);
        let args = [at(&path), argv.as_ptr() as u64, envp.as_ptr() as u64];
        let _ = call(Sys::execve, args);
        2
    });
    let code = sys::exit_code(sys::wait(child));
    expect(code, Some(0), "the base of a new program");
}

fn tracers() {
    static WORDS: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
    let [first, second, third] = WORDS.each_ref().map(|word| word.as_ptr() as u64);
    let pid = traced(0, || {
        must(set(first), "ARCH_SET_GS");
        raise(sys::SIGUSR1);
        let poked = get();
        raise(sys::SIGUSR1);
        let called = get();
        // The tracer gives back a base that a segment took.
        load_segment();
        raise(sys::SIGUSR1);
        c_int::from((poked, called, get()) == (second, third, third))
    });
    let step = |what| {
        go_on(pid, 0);
        expect_next(pid, Event::Signal(sys::SIGUSR1), what);
        Registers::of(pid).0[GS_BASE]
    };
    let poke_base = |base| ptrace(POKEUSER, pid, GS_BASE as u64 * 8, base);
    let set_base = |base| ptrace(ARCH_PRCTL, pid, base, ARCH_SET_GS);

    expect(step("the first stop"), first, "the base that a tracer sees");
    for past in PAST_USER {
        expect(poke_base(past), Err(EIO), "PTRACE_POKEUSER past the end");
        expect(set_base(past), Err(EPERM), "ARCH_SET_GS past the end");
    }
    must(poke_base(second), "PTRACE_POKEUSER");
    expect(Registers::of(pid).0[GS_BASE], second, "the base poked");

    expect(step("the second stop"), second, "the base after a stop");
    must(set_base(third), "ARCH_SET_GS by the tracer");
    let mut base = 0u64;
    let place = &raw mut base as u64;
    must(
        ptrace(ARCH_PRCTL, pid, place, ARCH_GET_GS),
        "ARCH_GET_GS by the tracer",
    );
    expect(std::hint::black_box(base), third, "the base that it set");

    expect(step("the third stop"), 0, "the base of a segment");
    must(set_base(third), "ARCH_SET_GS by the tracer");
    go_on(pid, 0);
    expect_next(pid, Event::Exited(1), "what the tracee had");
}

pub fn run() {
    if std::env::args().nth(1).as_deref() == Some(FRESH) {
        if get() != 0 {
            fail("a new program has the base of the last one");
        }
        return;
    }
    values();
    switches();
    written();
    children();
    segments();
    handlers();
    programs();
    tracers();
}
