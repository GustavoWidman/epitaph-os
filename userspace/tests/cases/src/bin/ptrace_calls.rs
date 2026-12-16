//! What a tracer sees and changes at the system calls of its tracee: the
//! two stops, what `PTRACE_GET_SYSCALL_INFO` says of them, a call replaced,
//! skipped or given another result, calls the tracer makes up itself, and a
//! call that a signal interrupts.

use std::ffi::c_int;

use cases::identity::{expect, must};
use cases::raw::{self, call, Sys};
use cases::supervise::{pause, put_down, until};
use cases::{fail, sys, trace::*};

const X86_64: bool = cfg!(target_arch = "x86_64");
const ARCH: u32 = if X86_64 { 0xc000_003e } else { 0xc000_00b7 };

/// Lets the tracee go on to its next system call stop.
fn to_call(pid: Pid) {
    resume(SYSCALL, pid);
    expect_next(pid, Event::Syscall, "a system call stop");
}

/// Lets the tracee go on to where it makes the call `wanted`.
fn to_entry(pid: Pid, wanted: Sys) {
    loop {
        to_call(pid);
        let info = call_info(pid);
        if info.op == 1 && info.number() == wanted.number() as u64 {
            return;
        }
    }
}

fn both_sides() {
    let pid = traced(O_TRACESYSGOOD, || {
        let _ = call(Sys::close, [77, 2, 3, 4, 5, 6]);
        3
    });
    to_entry(pid, Sys::close);
    let (info, len) = (call_info(pid), call_info_size(pid));
    expect((info.op, info.arch, len), (1, ARCH, 80), "an entry");
    expect(
        info.data[1..7].to_vec(),
        vec![77, 2, 3, 4, 5, 6],
        "the arguments",
    );
    let registers = Registers::of(pid);
    expect(registers.number(), Sys::close.number(), "the number");
    expect(registers.argument(0), 77, "the first argument");
    expect(
        (info.pc, info.sp),
        (registers.pc(), registers.sp()),
        "where it is",
    );
    expect(message(pid), 1, "the message at an entry");
    let trap = must(siginfo(pid), "the siginfo");
    expect(
        (trap.signo, trap.code, trap.pid()),
        (SIGTRAP, SIGTRAP | 0x80, pid),
        "an entry",
    );
    if X86_64 {
        expect(
            registers.result() as i64,
            -i64::from(raw::ENOSYS),
            "rax at an entry",
        );
    } else {
        expect(registers.0[7], 0, "x7 at an entry");
    }

    to_call(pid);
    let info = call_info(pid);
    expect((info.op, call_info_size(pid)), (2, 33), "an exit");
    expect(
        (info.data[0] as i64, info.data[1] as u8),
        (-i64::from(raw::EBADF), 1),
        "the result",
    );
    expect(message(pid), 2, "the message at an exit");
    if !X86_64 {
        expect(Registers::of(pid).0[7], 1, "x7 at an exit");
    }
    // The last call has no other side.
    to_call(pid);
    expect(call_info(pid).op, 1, "exit_group");
    resume(SYSCALL, pid);
    expect_next(pid, Event::Exited(3), "the end");
}

/// Without `PTRACE_O_TRACESYSGOOD` the stops look like a `SIGTRAP`.
fn unmarked() {
    let pid = traced(0, pause);
    resume(SYSCALL, pid);
    expect_next(pid, Event::Signal(SIGTRAP), "a stop without a mark");
    expect(must(siginfo(pid), "siginfo").code, SIGTRAP, "its code");
    expect(call_info(pid).op, 0, "what PTRACE_GET_SYSCALL_INFO knows");
    put_down(pid);
}

/// A child that reports what `getppid` gave it, stopped before the call.
fn before_getppid(wanted: u64) -> Pid {
    let pid = traced(O_TRACESYSGOOD, move || {
        let got = call(Sys::getppid, []).unwrap_or_else(|errno| errno as u64);
        c_int::from(got == wanted)
    });
    to_entry(pid, Sys::getppid);
    pid
}

fn finish(pid: Pid, what: &str) {
    go_on(pid, 0);
    expect_next(pid, Event::Exited(1), what);
}

fn changed() {
    // Another call in its place.
    let pid = before_getppid(0);
    set_number(pid, Sys::getpid.number() as i32);
    to_call(pid);
    expect(
        Registers::of(pid).result() as Pid,
        pid,
        "what getpid returned",
    );
    let mut registers = Registers::of(pid);
    registers.set_result(0);
    registers.set(pid);
    finish(pid, "another result");

    // No call at all, with a result of the tracer's.
    let pid = before_getppid(4242);
    set_number(pid, -1);
    let mut registers = Registers::of(pid);
    registers.set_result(4242);
    registers.set(pid);
    to_call(pid);
    expect(call_info(pid).data[0], 4242, "the result of no call");
    finish(pid, "a call that the tracer skipped");

    // A call that does not exist.
    let pid = before_getppid(raw::ENOSYS as u64);
    set_number(pid, 99_999);
    finish(pid, "a call that does not exist");

    // With PTRACE_SET_SYSCALL_INFO.
    let pid = before_getppid(17);
    let mut info = call_info(pid);
    info.data[0] = Sys::close.number() as u64;
    info.data[1] = 99;
    match set_call_info(pid, &info) {
        Ok(_) => {
            expect(call_info(pid).data, info.data, "the call set");
            expect(Registers::of(pid).argument(0), 99, "the argument set");
            to_call(pid);
            let mut info = call_info(pid);
            expect(
                info.data[0] as i64,
                -i64::from(raw::EBADF),
                "what close returned",
            );
            info.data[0] = 17;
            info.data[1] = 0;
            must(set_call_info(pid, &info), "PTRACE_SET_SYSCALL_INFO");
            info.op = 1;
            expect(
                set_call_info(pid, &info),
                Err(raw::EINVAL),
                "another kind of stop",
            );
            finish(pid, "a result set");
        }
        // Linux has it from 6.16 on.
        Err(raw::EIO) => put_down(pid),
        Err(errno) => fail(format!("PTRACE_SET_SYSCALL_INFO failed with {errno}")),
    }
}

/// With `PTRACE_SYSEMU` the tracer makes the calls.
fn emulated() {
    let pid = traced(O_TRACESYSGOOD, || {
        let got = call(Sys::getppid, []);
        c_int::from(got == Ok(5))
    });
    let emulate = |request: u64, pid: Pid| {
        // One stop for each call, at its entry.
        resume(request, pid);
        expect_next(pid, Event::Syscall, "an emulated call");
        let info = call_info(pid);
        expect(info.op, 1, "the side of an emulated call");
        info.number()
    };
    // What comes before the call returns 0.
    let mut seen = 0;
    while emulate(SYSEMU, pid) != Sys::getppid.number() as u64 {
        seen += 1;
        expect(seen < 10, true, "a call to emulate");
        let mut registers = Registers::of(pid);
        registers.set_result(0);
        registers.set(pid);
    }
    let mut registers = Registers::of(pid);
    let pc = registers.pc();
    registers.set_result(5);
    registers.set(pid);
    resume(SYSEMU_SINGLESTEP, pid);
    expect_next(
        pid,
        Event::Signal(SIGTRAP),
        "a step behind an emulated call",
    );
    let registers = Registers::of(pid);
    expect(registers.result(), 5, "the result of an emulated call");
    expect(registers.pc() != pc || !X86_64, true, "the step");
    finish(pid, "what the tracer returned");
}

extern "C" fn handler(_: c_int) {}

/// A call that a signal interrupts shows its tracer how it restarts, and
/// does so when no handler runs.
fn interrupted() {
    let (read, write) = sys::pipe_pair();
    let pid = traced(O_TRACESYSGOOD, move || {
        sys::set_handler(SIGUSR2, handler as *const () as usize, sys::SA_RESTART);
        let mut byte = 0u8;
        // SAFETY: the buffer has room for the byte.
        let got = unsafe { sys::read(read, (&raw mut byte).cast(), 1) };
        c_int::from(got == 1 && byte == 9)
    });
    to_entry(pid, Sys::read);
    for (signal, deliver) in [(sys::SIGUSR1, 0), (SIGUSR2, SIGUSR2)] {
        resume(SYSCALL, pid);
        until("the tracee sleeps", || state_of(pid) == 'S');
        must(kill(pid, signal), "kill");
        expect_next(pid, Event::Syscall, "the end of an interrupted call");
        // ERESTARTSYS, which no program ever sees.
        expect(call_info(pid).data[0] as i64, -512, "the result");
        resume(SYSCALL, pid);
        expect_next(pid, Event::Signal(signal), "the signal");
        // aarch64 has gone back to the call already.
        let shown = if X86_64 { -512 } else { i64::from(read) };
        let result = Registers::of(pid).result() as i64;
        expect(result, shown, "the result at the signal");
        must(ptrace(SYSCALL, pid, 0, deliver as u64), "going on");
        expect_next(pid, Event::Syscall, "the next call");
        if deliver != 0 {
            // The handler returns first.
            expect(call_info(pid).op, 1, "rt_sigreturn");
            to_call(pid);
            to_call(pid);
        }
        let info = call_info(pid);
        expect(
            (info.op, info.number()),
            (1, Sys::read.number() as u64),
            "the call again",
        );
        expect(info.data[1], read as u64, "its first argument");
    }
    must(sys::write_all(write, &[9]).map_err(|_| 0), "write");
    finish(pid, "the call that restarted");
}

/// A sleep that was interrupted goes on through `restart_syscall`.
fn interrupted_sleep() {
    let pid = traced(O_TRACESYSGOOD, || {
        let time = [0u64, 200_000_000];
        c_int::from(call(Sys::nanosleep, [time.as_ptr() as u64, 0]) == Ok(0))
    });
    to_entry(pid, Sys::nanosleep);
    resume(SYSCALL, pid);
    until("the tracee sleeps", || state_of(pid) == 'S');
    must(kill(pid, sys::SIGUSR1), "kill");
    expect_next(pid, Event::Syscall, "the end of an interrupted sleep");
    // ERESTART_RESTARTBLOCK.
    expect(call_info(pid).data[0] as i64, -516, "the result");
    resume(SYSCALL, pid);
    expect_next(pid, Event::Signal(sys::SIGUSR1), "the signal");
    to_call(pid);
    expect(
        call_info(pid).number(),
        if X86_64 { 219 } else { 128 },
        "restart_syscall",
    );
    to_call(pid);
    expect(call_info(pid).data[0], 0, "the sleep");
    finish(pid, "the sleep");
}

/// A debugger that moved the program elsewhere has no call restarted there.
fn interrupted_and_moved() {
    let pid = traced(0, || {
        // SAFETY: plain libc call.
        unsafe { sys::pause() };
        0
    });
    extern "C" fn elsewhere() -> ! {
        // SAFETY: ends the process.
        unsafe { sys::_exit(21) }
    }
    go_on(pid, 0);
    until("the tracee sleeps", || state_of(pid) == 'S');
    must(kill(pid, sys::SIGUSR1), "kill");
    expect_next(pid, Event::Signal(sys::SIGUSR1), "the signal");
    let mut registers = Registers::of(pid);
    registers.set_pc(elsewhere as *const () as u64);
    if X86_64 {
        // As gdb does when it calls a function.
        registers.0[15] = u64::MAX;
        registers.0[19] = (registers.sp() & !15) - 8;
    }
    registers.set(pid);
    go_on(pid, 0);
    expect_next(pid, Event::Exited(21), "the code moved to");
}

/// `-ERESTARTSYS`.
const AGAIN: u64 = -512i64 as u64;

/// A result that asks for a restart means nothing without a signal.
fn again_without_a_signal() {
    let pid = before_getppid(512);
    to_call(pid);
    let mut registers = Registers::of(pid);
    registers.set_result(AGAIN);
    registers.set(pid);
    finish(pid, "a call that was over");
}

/// A call that restarts where no call can be: the program goes back from
/// there all the same, around the end of the addresses if need be.
fn again_from_anywhere() {
    const HIGH: u64 = 0xffff_8000_0000_1000;
    let size = if X86_64 { 2 } else { 4 };
    for pc in [0, 4, HIGH, u64::MAX - 3] {
        let pid = traced(O_TRACESYSGOOD, || loop {
            let _ = call(Sys::getppid, []);
        });
        to_entry(pid, Sys::getppid);
        to_call(pid);
        let mut registers = Registers::of(pid);
        registers.set_result(AGAIN);
        registers.set_pc(pc);
        registers.set(pid);
        // Nobody minds this one, but it is a signal.
        go_on(pid, SIGCONT);
        expect_next(pid, Event::Signal(SIGCONT), "the signal");
        go_on(pid, 0);
        expect_next(pid, Event::Signal(sys::SIGSEGV), "code that is not there");
        let want = pc.wrapping_sub(size);
        expect(Registers::of(pid).pc(), want, "where the program is");
        // It can be put back there.
        Registers::of(pid).set(pid);
        put_down(pid);
    }
}

fn main() {
    both_sides();
    unmarked();
    changed();
    emulated();
    interrupted();
    interrupted_sleep();
    interrupted_and_moved();
    again_without_a_signal();
    again_from_anywhere();
}
