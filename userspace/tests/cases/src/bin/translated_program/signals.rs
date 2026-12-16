//! Signals, which the kernel announces and the translator takes, and faults.

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use abi::{
    native::translation::{Delivery, FAILS, INTERRUPTED, NO_CALL, REPEATS, RESUMES, SIGNALLED},
    KernelSigaction, Pod, SigaltStack, Siginfo, Sysno, Timespec,
};
use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use cases::{fail, sys};
use epitaph::translation::{restore, signal};

use super::program::{program, Program, AREA};

const SIGALRM: i32 = 14;
const SIGCONT: u64 = 18;
const SIGSTOP: u64 = 19;

const SA_RESTART: u64 = 0x1000_0000;
const SA_ONSTACK: u64 = 0x0800_0000;
const SA_RESETHAND: u64 = 0x8000_0000;

const SS_ONSTACK: i32 = 1;
const SS_DISABLE: i32 = 2;

const EPERM: i32 = 1;
const EINVAL: i32 = 22;

/// Where the program's handlers are. Nothing runs them.
const HANDLER: u64 = 0x40_0abc;

pub fn bit(signal: i32) -> u64 {
    1 << (signal - 1)
}

pub fn set_action(signal: i32, sa_handler: u64, sa_flags: u64, sa_mask: u64) {
    let action = KernelSigaction {
        sa_handler,
        sa_flags,
        sa_mask,
        ..KernelSigaction::zeroed()
    };
    let args = [signal as u64, &raw const action as u64, 0, 8];
    must(program(Sysno::rt_sigaction, args), "rt_sigaction");
}

fn set_mask(mask: u64) {
    let args = [2, &raw const mask as u64, 0, 8];
    must(program(Sysno::rt_sigprocmask, args), "rt_sigprocmask");
}

fn mask() -> u64 {
    let mut mask = 0u64;
    let args = [0, 0, &raw mut mask as u64, 8];
    must(program(Sysno::rt_sigprocmask, args), "rt_sigprocmask");
    mask
}

fn raise(signal: i32) {
    let this = must(program(Sysno::getpid, []), "getpid");
    must(program(Sysno::kill, [this, signal as u64]), "kill");
}

/// Has `SIGALRM` come in `milliseconds`.
fn alarm(milliseconds: u64) {
    let once = [0, 0, 0, milliseconds * 1000];
    let args = [0, once.as_ptr() as u64, 0];
    must(program(Sysno::setitimer, args), "setitimer");
}

fn is_announced() -> bool {
    AREA.state.load(Ordering::Relaxed) == SIGNALLED
}

/// What `rt_sigreturn` does after the handler of `delivery`.
fn leave(this: &Program, delivery: &Delivery) {
    must(
        restore(delivery.mask, &delivery.altstack, this.sp),
        "restore",
    );
}

pub fn handlers(this: &Program) {
    AREA.share();
    set_action(sys::SIGUSR1, HANDLER, 0, bit(sys::SIGPIPE));
    raise(sys::SIGUSR1);
    expect(is_announced(), true, "the signal is announced");
    let delivery = this.next_signal();
    expect(delivery.info.si_signo, sys::SIGUSR1, "si_signo");
    expect(delivery.handler, HANDLER, "the handler");
    expect(delivery.call, NO_CALL, "no call was interrupted");
    expect(
        (delivery.mask, delivery.stack),
        (0, 0),
        "what the frame has",
    );
    expect(
        mask(),
        bit(sys::SIGUSR1) | bit(sys::SIGPIPE),
        "the mask of the handler",
    );
    // One more waits for the handler to return.
    raise(sys::SIGUSR1);
    expect(is_announced(), false, "a blocked signal");
    set_action(sys::SIGUSR1, HANDLER, SA_RESETHAND, 0);
    leave(this, &delivery);
    expect(is_announced(), true, "the signal that waited");
    // Its handler runs before the program makes another call.
    let early = program(Sysno::getppid, []);
    expect(early, Err(INTERRUPTED), "a call before the handler");
    let delivery = this.next_signal();
    expect(delivery.call, REPEATS, "what becomes of that call");
    expect(delivery.flags, SA_RESETHAND, "the flags");
    leave(this, &delivery);
    let mut action = KernelSigaction::zeroed();
    let args = [sys::SIGUSR1 as u64, 0, &raw mut action as u64, 8];
    must(program(Sysno::rt_sigaction, args), "rt_sigaction");
    expect(action.sa_handler, 0, "the handler after SA_RESETHAND");

    // Nothing is left to do about one that is ignored.
    set_action(sys::SIGUSR1, 1, 0, 0);
    raise(sys::SIGUSR1);
    expect(is_announced(), false, "an ignored signal");
    let (has_handler, _) = must(signal(None, this.sp), "the next signal");
    expect(has_handler, false, "no signal is left");
}

pub fn alternate_stack(this: &Program) {
    AREA.share();
    let stack = SigaltStack {
        ss_sp: 0x50_0000,
        ss_size: 0x8000,
        ..SigaltStack::zeroed()
    };
    let end = stack.ss_sp + stack.ss_size;
    let new = &raw const stack as u64;
    must(
        program(Sysno::sigaltstack, [new, 0, this.sp]),
        "sigaltstack",
    );
    set_action(sys::SIGUSR1, HANDLER, SA_ONSTACK, 0);
    set_action(sys::SIGUSR2, HANDLER, SA_ONSTACK, 0);
    raise(sys::SIGUSR1);
    let first = this.next_signal();
    expect(first.stack, end, "the stack of the handler");
    expect(first.altstack.ss_sp, stack.ss_sp, "the alternate stack");
    expect(first.altstack.ss_flags, 0, "it was not in use");

    let inside = end - 0x400;
    let refused = program(Sysno::sigaltstack, [new, 0, inside]);
    expect(refused, Err(EPERM), "replacing the stack that is in use");
    let mut old = SigaltStack::zeroed();
    let args = [0, &raw mut old as u64, inside];
    must(program(Sysno::sigaltstack, args), "sigaltstack");
    expect(old.ss_flags, SS_ONSTACK, "the stack is in use");
    raise(sys::SIGUSR2);
    let second = this.next_signal_at(inside);
    expect(second.stack, 0, "a second handler stays on the stack");
    must(
        restore(second.mask, &second.altstack, inside),
        "leaving the second handler",
    );
    // The frame of the first says that there is none.
    let none = SigaltStack {
        ss_flags: SS_DISABLE,
        ..SigaltStack::zeroed()
    };
    must(
        restore(first.mask, &none, this.sp),
        "leaving the first handler",
    );
    let args = [0, &raw mut old as u64, this.sp];
    must(program(Sysno::sigaltstack, args), "sigaltstack");
    expect(old.ss_flags, SS_DISABLE, "the stack that the frame had");
}

pub fn interrupted(this: &Program) {
    AREA.share();
    let mut ends = [0i32; 2];
    let args = [ends.as_mut_ptr() as u64, 0];
    must(program(Sysno::pipe2, args), "pipe2");
    let mut byte = 0u8;
    let read = [ends[0] as u64, &raw mut byte as u64, 1];
    for (flags, fate) in [(SA_RESTART, REPEATS), (0, FAILS)] {
        set_action(SIGALRM, HANDLER, flags, 0);
        alarm(30);
        expect(program(Sysno::read, read), Err(INTERRUPTED), "read");
        expect(is_announced(), true, "the signal is announced");
        let delivery = this.next_signal();
        expect(delivery.info.si_signo, SIGALRM, "si_signo");
        expect(delivery.call, fate, "what becomes of the read");
        leave(this, &delivery);
    }
    let time = Timespec {
        tv_sec: 20,
        tv_nsec: 0,
    };
    let mut left = Timespec::zeroed();
    set_action(SIGALRM, HANDLER, SA_RESTART, 0);
    alarm(30);
    let args = [&raw const time as u64, &raw mut left as u64];
    expect(
        program(Sysno::nanosleep, args),
        Err(INTERRUPTED),
        "nanosleep",
    );
    let delivery = this.next_signal();
    expect(delivery.call, FAILS, "what becomes of the sleep");
    expect(left.tv_sec, 19, "the time that is left");
    leave(this, &delivery);
    // A signal that comes before the call interrupts it too.
    set_mask(bit(SIGALRM));
    raise(SIGALRM);
    set_mask(0);
    let ready = program(Sysno::read, read);
    expect(ready, Err(INTERRUPTED), "a read after the signal");
    let delivery = this.next_signal();
    expect(delivery.call, REPEATS, "what becomes of that read");
}

/// Calls that have another mask while they wait.
pub fn masks(this: &Program) {
    AREA.share();
    set_action(SIGALRM, HANDLER, 0, 0);
    let blocked = bit(SIGALRM) | bit(sys::SIGUSR2);
    set_mask(blocked);
    let none = 0u64;
    let moment = Timespec::zeroed();
    let poll = |time: u64| program(Sysno::ppoll, [0, 0, time, &raw const none as u64, 8]);
    expect(poll(&raw const moment as u64), Ok(0), "ppoll");
    expect(mask(), blocked, "the mask after ppoll");
    alarm(30);
    expect(
        poll(0),
        Err(INTERRUPTED),
        "a ppoll that a signal interrupts",
    );
    let delivery = this.next_signal();
    expect(delivery.call, FAILS, "what becomes of ppoll");
    expect(delivery.mask, blocked, "the mask that the frame has");
    expect(mask(), bit(SIGALRM), "the mask of the handler");
    leave(this, &delivery);
    expect(mask(), blocked, "the mask after the handler");
}

/// A stop interrupts a sleep, which goes on after it.
pub fn resumed(this: &Program) {
    AREA.share();
    let parent = must(program(Sysno::getpid, []), "getpid");
    let child = sys::spawn(|| {
        let pause = || std::thread::sleep(Duration::from_millis(40));
        pause();
        must(program(Sysno::kill, [parent, SIGSTOP]), "SIGSTOP");
        pause();
        must(program(Sysno::kill, [parent, SIGCONT]), "SIGCONT");
        0
    });
    let start = Instant::now();
    let time = Duration::from_millis(200);
    let parts = [0, time.as_nanos() as u64];
    let args = [parts.as_ptr() as u64, 0];
    let mut result = program(Sysno::nanosleep, args);
    while result == Err(INTERRUPTED) {
        AREA.state.store(0, Ordering::Relaxed);
        let (has_handler, delivery) = must(signal(None, this.sp), "the next signal");
        expect(has_handler, false, "a stop has no handler");
        expect(delivery.call, RESUMES, "what becomes of the sleep");
        result = program(Sysno::restart_syscall, []);
    }
    expect(result, Ok(0), "the sleep");
    expect(start.elapsed() >= time, true, "the time it took");
    expect(sys::wait(child), 0, "the child");
}

pub fn announced(this: &Program) {
    AREA.share();
    set_action(SIGALRM, HANDLER, 0, 0);
    alarm(20);
    // The program is between two calls.
    while !is_announced() {
        std::hint::spin_loop();
    }
    // What the translator does before it takes the signal goes undisturbed.
    raise_by_translator(sys::SIGUSR1);
    let time = [0u64, 30_000_000];
    let args = [time.as_ptr() as u64, 0];
    expect(
        call(Sys::nanosleep, args),
        Ok(0),
        "a sleep of the translator",
    );
    for signal in [sys::SIGUSR1, SIGALRM] {
        let delivery = this.next_signal();
        expect(delivery.info.si_signo, signal, "si_signo");
        expect(delivery.call, NO_CALL, "no call was interrupted");
        leave(this, &delivery);
    }

    // One that comes when there is no area is in the next.
    must(
        // SAFETY: there is none.
        unsafe { epitaph::translation::set_area(std::ptr::null()) },
        "no area",
    );
    raise(SIGALRM);
    expect(is_announced(), false, "nobody is told");
    AREA.share();
    expect(is_announced(), true, "the new area tells of it");
    leave(this, &this.next_signal());
}

/// The translator's own calls set the program's handlers, which run for its
/// signals.
fn raise_by_translator(signal: i32) {
    let action = [HANDLER, 0x0400_0000, 0, 0];
    let args = [signal as u64, action.as_ptr() as u64, 0, 8];
    must(call(Sys::rt_sigaction, args), "rt_sigaction");
    let this = must(call(Sys::getpid, []), "getpid");
    must(call(Sys::kill, [this, signal as u64]), "kill");
}

/// A page that the program has not mapped.
const HOLE: u64 = 0x60_0000;
static FAULT: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
static FAULTED: AtomicBool = AtomicBool::new(false);

extern "C" fn on_fault(signal: i32, info: &Siginfo, _context: *mut c_void) {
    let armed = AREA.handler.load(Ordering::Relaxed);
    let place = &raw const armed as u64;
    let values = [signal as u64, info._sifields[0], place, armed];
    for (known, value) in FAULT.iter().zip(values) {
        known.store(value, Ordering::Relaxed);
    }
    FAULTED.store(true, Ordering::Relaxed);
    // What the program does again is all right then.
    let args = [HOLE, 0x1000, 3, 0x32, u64::MAX, 0];
    expect(call(Sys::mmap, args), Ok(HOLE), "filling the hole");
    AREA.handler.store(fault_entry(), Ordering::Relaxed);
}

#[cfg(target_arch = "aarch64")]
fn fault_entry() -> u64 {
    // It returns to the vDSO, which makes the call.
    on_fault as *const () as u64
}

#[cfg(target_arch = "x86_64")]
fn fault_entry() -> u64 {
    extern "C" {
        fn translated_fault_entry();
    }
    translated_fault_entry as *const () as u64
}

// The frame starts with the address that a handler returns to, which is none.
#[cfg(target_arch = "x86_64")]
std::arch::global_asm!(
    ".global translated_fault_entry",
    "translated_fault_entry:",
    "sub rsp, 8",
    "call {on_fault}",
    "add rsp, 16",
    "mov eax, 15",
    "syscall",
    on_fault = sym on_fault,
);

pub fn faults(this: &Program) {
    const LEN: usize = 64 << 10;
    let stack = Box::leak(vec![0u8; LEN].into_boxed_slice()).as_ptr_range();
    let (start, end) = (stack.start as u64, stack.end as u64);
    AREA.stack.store(end & !15, Ordering::Relaxed);
    AREA.handler.store(fault_entry(), Ordering::Relaxed);
    AREA.share();
    set_action(sys::SIGSEGV, HANDLER, 0, 0);
    // The program's mask and handlers are not about its translator.
    set_mask(bit(sys::SIGSEGV));
    // SAFETY: the handler of the fault has a page there before this goes on.
    let value = unsafe { ((HOLE + 8) as *const u64).read_volatile() };
    expect(value, 0, "what is in the hole");
    expect(FAULTED.load(Ordering::Relaxed), true, "there was a fault");
    let [signo, address, place, armed] = FAULT.each_ref().map(|it| it.load(Ordering::Relaxed));
    expect(signo as i32, sys::SIGSEGV, "the signal of the fault");
    expect(address, HOLE + 8, "the address of the fault");
    expect((start..end).contains(&place), true, "the stack for faults");
    expect(armed, 0, "the kernel forgets the handler");
    expect(is_announced(), false, "a fault is no signal yet");
    set_mask(0);

    // The translator finds that the fault was the program's.
    let mut info = Siginfo {
        si_signo: sys::SIGSEGV,
        si_code: 1,
        ..Siginfo::zeroed()
    };
    info._sifields[0] = address;
    let (has_handler, delivery) = must(signal(Some(&info), this.sp), "raising the fault");
    expect(has_handler, true, "the program has a handler");
    expect(delivery.handler, HANDLER, "the handler");
    expect(delivery.info == info, true, "the siginfo");
    info.si_signo = sys::SIGUSR1;
    let refused = signal(Some(&info), this.sp).map(drop);
    expect(
        refused.map_err(|error| error.0),
        Err(EINVAL),
        "raising what is no fault",
    );
}

pub fn fault_without_handler() {
    AREA.share();
    // The program cannot catch what its translator does wrong.
    set_action(sys::SIGSEGV, HANDLER, 0, 0);
    // SAFETY: the fault ends the process.
    unsafe { (HOLE as *const u64).read_volatile() };
    fail("a fault without a handler");
}

pub fn raised(this: &Program) {
    AREA.share();
    let info = Siginfo {
        si_signo: sys::SIGSEGV,
        si_code: 1,
        ..Siginfo::zeroed()
    };
    let _ = signal(Some(&info), this.sp);
    fail("a fault of a program without a handler");
}

pub fn ended(this: &Program) {
    AREA.share();
    raise(sys::SIGTERM);
    expect(is_announced(), true, "the signal is announced");
    let _ = signal(None, this.sp);
    fail("a signal that ends a program without a handler");
}
