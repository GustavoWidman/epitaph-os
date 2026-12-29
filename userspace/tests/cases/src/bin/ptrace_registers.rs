// standalone: Declares mmap with different Rust types from other tests.
//! The registers and the memory of a tracee as each request shows and
//! changes them: the register sets of both architectures, the words of
//! `struct user`, and memory that the tracee itself may not write or read.

use std::ffi::c_int;

use cases::identity::{expect, must};
use cases::raw;
use cases::supervise::{pause, put_down};
use cases::{fail, sys, trace::*};

const X86_64: bool = cfg!(target_arch = "x86_64");
const PAGE: usize = 4096;

const PROT_NONE: u64 = 0;
const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const MAP_SHARED: u64 = 1;
const MAP_PRIVATE: u64 = 2;
const MAP_ANONYMOUS: u64 = 0x20;

extern "C" {
    fn mmap(at: usize, len: usize, prot: c_int, flags: c_int, fd: c_int, offset: i64) -> *mut u64;
    fn mprotect(at: *mut u64, len: usize, prot: c_int) -> c_int;
}

fn map(prot: u64, flags: u64) -> *mut u64 {
    // SAFETY: a new mapping disturbs no other.
    unsafe {
        mmap(
            0,
            PAGE,
            prot as c_int,
            (flags | MAP_ANONYMOUS) as c_int,
            -1,
            0,
        )
    }
}

fn protect(at: *mut u64, prot: u64) {
    // SAFETY: the page is the caller's own.
    if unsafe { mprotect(at, PAGE, prot as c_int) } != 0 {
        fail("mprotect failed");
    }
}

/// A tracer writes private memory that its tracee may only read, and reads
/// what the tracee may not, but leaves shared memory to its protection.
fn memory() {
    let private = map(PROT_READ | PROT_WRITE, MAP_PRIVATE);
    let hidden = map(PROT_READ | PROT_WRITE, MAP_PRIVATE);
    let shared = map(PROT_READ | PROT_WRITE, MAP_SHARED);
    let untouched = map(PROT_READ, MAP_PRIVATE);
    // SAFETY: the pages are writable.
    unsafe {
        private.write(1);
        hidden.write(2);
        shared.write(3);
    }
    protect(private, PROT_READ);
    protect(hidden, PROT_NONE);
    protect(shared, PROT_READ);
    let pid = traced(0, move || {
        raise(sys::SIGUSR1);
        protect(hidden, PROT_READ);
        // SAFETY: every page may be read.
        let got = unsafe { [private, hidden, shared, untouched].map(|page| page.read_volatile()) };
        c_int::from(got == [11, 12, 3, 14])
    });
    go_on(pid, 0);
    expect_next(pid, Event::Signal(sys::SIGUSR1), "a stop");
    let at = |page: *mut u64| page as u64;
    expect(peek(pid, at(private)), Ok(1), "read-only memory");
    expect(peek(pid, at(hidden)), Ok(2), "memory without permissions");
    expect(
        poke(pid, at(private), 11),
        Ok(0),
        "writing read-only memory",
    );
    expect(
        poke(pid, at(hidden), 12),
        Ok(0),
        "writing memory without permissions",
    );
    expect(
        poke(pid, at(shared), 13),
        Err(raw::EIO),
        "writing shared read-only memory",
    );
    expect(
        poke(pid, at(untouched), 14),
        Ok(0),
        "writing a page never touched",
    );
    expect(peek(pid, 0), Err(raw::EIO), "memory that is not there");
    expect(poke(pid, 0, 0), Err(raw::EIO), "writing what is not there");
    expect(peek(pid, 1 << 63), Err(raw::EIO), "the kernel's memory");
    // Across the end of a page, into one that is not there or is another.
    expect(
        peek(pid, at(private) + 1),
        Ok(0),
        "a word at an odd address",
    );
    let bad = ptrace(PEEKDATA, pid, at(private), 8);
    expect(bad, Err(raw::EFAULT), "a word for a bad address");
    go_on(pid, 0);
    expect_next(pid, Event::Exited(1), "what the tracee read");
    // SAFETY: the page may be read.
    expect(
        unsafe { private.read_volatile() },
        1,
        "the tracer's own page",
    );
}

/// Register values that the child puts in place and finds again.
fn general() {
    let pid = traced(0, pause);
    let before = Registers::of(pid);
    expect(
        get_set(pid, NT_PRSTATUS, &mut [0; 16]),
        Ok(16),
        "a part of a set",
    );
    expect(
        get_set(pid, NT_PRSTATUS, &mut [0; 12]),
        Err(raw::EINVAL),
        "half a register",
    );
    expect(
        get_set(pid, 0x999, &mut [0; 16]),
        Err(raw::EINVAL),
        "a set nobody has",
    );
    let mut large = [0u8; 1024];
    expect(
        get_set(pid, NT_PRSTATUS, &mut large),
        Ok(Registers::COUNT * 8),
        "more room",
    );
    let mut vector = [8u64, 16];
    let bad = ptrace(GETREGSET, pid, NT_PRSTATUS, vector.as_mut_ptr() as u64);
    expect(bad, Err(raw::EFAULT), "a set for a bad address");
    // The start of a set alone.
    must(
        set_set(pid, NT_PRSTATUS, &77u64.to_ne_bytes()),
        "the first register",
    );
    let mut want = before;
    want.0[0] = 77;
    expect(Registers::of(pid), want, "the registers");

    // Flags that are the kernel's stay.
    let flags = if X86_64 { 1 << 9 | 3 << 12 } else { 0xf };
    let mut changed = want;
    let place = Registers::COUNT - if X86_64 { 9 } else { 1 };
    changed.0[place] ^= flags;
    let bytes: Vec<u8> = changed
        .0
        .iter()
        .flat_map(|word| word.to_ne_bytes())
        .collect();
    match set_set(pid, NT_PRSTATUS, &bytes) {
        Ok(_) if X86_64 => {
            expect(
                Registers::of(pid).flags() & flags,
                before.flags() & flags,
                "the flags",
            );
        }
        Err(raw::EINVAL) if !X86_64 => {}
        other => fail(format!("setting the kernel's flags: {other:?}")),
    }
    put_down(pid);
}

fn floating_point() {
    let pid = traced(0, || {
        raise(sys::SIGUSR1);
        // What the tracer left in a register that no call changes.
        let got: u64;
        // SAFETY: only reads a register.
        unsafe {
            #[cfg(target_arch = "x86_64")]
            std::arch::asm!("movq {}, xmm9", out(reg) got);
            #[cfg(target_arch = "aarch64")]
            std::arch::asm!("fmov {}, d9", out(reg) got);
        }
        c_int::from(got == 0x1234_5678)
    });
    go_on(pid, 0);
    expect_next(pid, Event::Signal(sys::SIGUSR1), "a stop");
    let size = if X86_64 { 512 } else { 528 };
    let register = if X86_64 { 160 + 9 * 16 } else { 9 * 16 };
    let mut set = [0u8; 1024];
    expect(get_set(pid, NT_PRFPREG, &mut set), Ok(size), "NT_PRFPREG");
    set[register..][..8].copy_from_slice(&0x1234_5678u64.to_ne_bytes());
    must(set_set(pid, NT_PRFPREG, &set[..size]), "setting NT_PRFPREG");
    let mut again = [0u8; 1024];
    must(get_set(pid, NT_PRFPREG, &mut again), "NT_PRFPREG");
    expect(
        again[register..][..8] == set[register..][..8],
        true,
        "the register set",
    );
    go_on(pid, 0);
    expect_next(pid, Event::Exited(1), "what the tracee found");
}

/// The sets that only aarch64 has.
fn of_aarch64() {
    let pid = traced(0, pause);
    let mut word = [0u8; 8];
    expect(get_set(pid, NT_ARM_TLS, &mut word), Ok(8), "NT_ARM_TLS");
    expect(u64::from_ne_bytes(word) != 0, true, "a thread pointer");
    must(
        set_set(pid, NT_ARM_TLS, &0x1000u64.to_ne_bytes()),
        "setting NT_ARM_TLS",
    );
    must(get_set(pid, NT_ARM_TLS, &mut word), "NT_ARM_TLS");
    expect(u64::from_ne_bytes(word), 0x1000, "the thread pointer set");
    let mut number = [0u8; 4];
    expect(
        get_set(pid, NT_ARM_SYSTEM_CALL, &mut number),
        Ok(4),
        "NT_ARM_SYSTEM_CALL",
    );
    expect(
        i32::from_ne_bytes(number),
        -1,
        "the call at a signal, which is over",
    );
    expect(
        hardware_count(pid, Watch::Execute) >= 2,
        true,
        "hardware breakpoints",
    );
    expect(
        hardware_count(pid, Watch::Write) >= 2,
        true,
        "hardware watchpoints",
    );
    let mut value = 0u64;
    let place = &raw mut value as u64;
    expect(
        ptrace(PEEKUSER, pid, 0, place),
        Err(raw::EIO),
        "PTRACE_PEEKUSR",
    );
    put_down(pid);
}

/// `struct user`, and the requests from before register sets.
fn of_x86_64() {
    const GET_FS: u64 = 0x1003;
    const SET_FS: u64 = 0x1002;
    const OLD_SETOPTIONS: u64 = 21;
    let pid = traced(0, pause);
    must(ptrace(OLD_SETOPTIONS, pid, 0, 0), "PTRACE_OLDSETOPTIONS");
    expect(
        ptrace(OLD_SETOPTIONS, pid, 0, 1 << 30),
        Err(raw::EINVAL),
        "an option that does not exist, by the old number",
    );
    let registers = Registers::of(pid);
    let user = |offset: u64| {
        let mut word = 0u64;
        let place = &raw mut word as u64;
        ptrace(PEEKUSER, pid, offset, place).map(|_| std::hint::black_box(word))
    };
    for (n, &want) in registers.0.iter().enumerate() {
        expect(user(n as u64 * 8), Ok(want), "a register in struct user");
    }
    expect(user(4), Err(raw::EIO), "an odd offset");
    expect(user(10_000), Err(raw::EIO), "an offset past the end");
    expect(user(600), Ok(0), "the rest of struct user");
    expect(user(920), Ok(0), "the last word of struct user");
    expect(user(928), Err(raw::EIO), "the word after struct user");
    must(ptrace(POKEUSER, pid, 5 * 8, 55), "setting rbx");
    expect(Registers::of(pid).0[5], 55, "rbx");
    expect(
        ptrace(POKEUSER, pid, 17 * 8, 0),
        Err(raw::EIO),
        "a null code segment",
    );

    let mut all = [0u64; Registers::COUNT];
    must(
        ptrace(GETREGS, pid, 0, all.as_mut_ptr() as u64),
        "PTRACE_GETREGS",
    );
    expect(
        std::hint::black_box(all),
        Registers::of(pid).0,
        "PTRACE_GETREGS",
    );
    all[5] = 66;
    must(
        ptrace(SETREGS, pid, 0, all.as_ptr() as u64),
        "PTRACE_SETREGS",
    );
    expect(Registers::of(pid).0[5], 66, "PTRACE_SETREGS");
    let mut float = [0u8; 512];
    must(
        ptrace(GETFPREGS, pid, 0, float.as_mut_ptr() as u64),
        "PTRACE_GETFPREGS",
    );
    let control = u16::from_ne_bytes([float[0], float[1]]);
    expect(std::hint::black_box(control), 0x37f, "the control word");
    must(
        ptrace(SETFPREGS, pid, 0, float.as_ptr() as u64),
        "PTRACE_SETFPREGS",
    );

    let mut base = 0u64;
    must(
        ptrace(ARCH_PRCTL, pid, &raw mut base as u64, GET_FS),
        "ARCH_GET_FS",
    );
    expect(
        std::hint::black_box(base),
        registers.0[21],
        "the thread pointer",
    );
    must(ptrace(ARCH_PRCTL, pid, 0x2000, SET_FS), "ARCH_SET_FS");
    expect(Registers::of(pid).0[21], 0x2000, "the thread pointer set");

    let mut state = vec![0u8; 16384];
    match get_set(pid, NT_X86_XSTATE, &mut state) {
        Ok(size) => {
            expect(size >= 576, true, "the size of NT_X86_XSTATE");
            expect(&state[..2], &float[..2], "the start of NT_X86_XSTATE");
            let masks = u64::from_ne_bytes(state[464..472].try_into().unwrap());
            expect(masks & 3, 3, "what XCR0 has");
            must(
                set_set(pid, NT_X86_XSTATE, &state[..size]),
                "setting NT_X86_XSTATE",
            );
        }
        // A CPU without XSAVE.
        Err(raw::EINVAL) | Err(raw::ENODEV) => {}
        Err(errno) => fail(format!("NT_X86_XSTATE failed with error {errno}")),
    }
    // Debug registers keep their bits, and the status is the tracer's.
    must(set_debug_register(pid, 6, 0), "setting dr6");
    expect(set_debug_register(pid, 4, 0), Err(raw::EIO), "dr4");
    put_down(pid);
}

/// What a thread registered for restartable sequences. The child has what
/// this thread registers, and musl registers nothing.
fn restartable_sequences() {
    const SIGNATURE: u64 = 0x5305_3053;
    #[repr(align(32))]
    struct Area(#[allow(dead_code)] [u32; 8]);
    let area = Area([0; 8]);
    let at = &raw const area as u64;
    let configuration = |room: u64| {
        let pid = traced(0, pause);
        let mut words = [1u64; 3];
        let place = words.as_mut_ptr() as u64;
        expect(
            ptrace(GET_RSEQ_CONFIGURATION, pid, room, place),
            Ok(24),
            "the whole size",
        );
        put_down(pid);
        std::hint::black_box(words)
    };
    expect(configuration(24), [0; 3], "no registration");
    expect(
        configuration(8),
        [0, 1, 1],
        "no more than there is room for",
    );
    must(raw::call(raw::Sys::rseq, [at, 32, 0, SIGNATURE]), "rseq");
    expect(
        configuration(24),
        [at, 32 | SIGNATURE << 32, 0],
        "the registration",
    );
    let end = [at, 32, 1, SIGNATURE];
    must(raw::call(raw::Sys::rseq, end), "ending the registration");
}

fn main() {
    memory();
    general();
    floating_point();
    if X86_64 {
        of_x86_64();
    } else {
        of_aarch64();
    }
    restartable_sequences();
}
