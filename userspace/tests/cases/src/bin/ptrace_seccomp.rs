//! Filters and tracers: a filter that leaves a call to the tracer, which
//! lets it run, skips it or makes it another, the filters of a tracee as
//! its tracer reads them, and filters held off for a tracee.

use std::ffi::c_int;

use cases::filter::*;
use cases::identity::{expect, must};
use cases::raw::{self, call, Sys};
use cases::{fail, sys, trace::*};

const ENOENT: i32 = 2;

/// Stands for tracing, then installs `ops` and reports whether `getppid`
/// comes to `want`.
fn filtered(options: u64, ops: Vec<Op>, want: Result<u64, i32>) -> Pid {
    let pid = traced(options, move || {
        no_new_privs();
        must(add_filter(0, &ops), "a filter");
        c_int::from(call(Sys::getppid, []) != want)
    });
    go_on(pid, 0);
    pid
}

fn expect_trace(pid: Pid, data: u64) {
    expect_next(
        pid,
        Event::Event(EVENT_SECCOMP),
        "a call left to the tracer",
    );
    expect(message(pid), data, "the data of the filter");
    let registers = Registers::of(pid);
    expect(
        registers.number(),
        Sys::getppid.number(),
        "the number of the call",
    );
}

fn traces() {
    let ops = || only(Sys::getppid, TRACE | 0x123).to_vec();
    let own = own_tid() as u64;
    let end = |pid| {
        go_on(pid, 0);
        expect_next(pid, Event::Exited(0), "the result of the call");
    };

    let pid = filtered(O_TRACESECCOMP, ops(), Ok(own));
    expect_trace(pid, 0x123);
    let info = must(siginfo(pid), "siginfo");
    expect(
        (info.signo, info.code),
        (SIGTRAP, SIGTRAP | EVENT_SECCOMP << 8),
        "the event",
    );
    let info = call_info(pid);
    expect(
        (info.op, info.number()),
        (3, Sys::getppid.number() as u64),
        "",
    );
    end(pid);

    // Skipped, with a result of the tracer's choice.
    let pid = filtered(O_TRACESECCOMP, ops(), Ok(4321));
    expect_trace(pid, 0x123);
    set_number(pid, -1);
    let mut registers = Registers::of(pid);
    registers.set_result(4321);
    registers.set(pid);
    if cfg!(target_arch = "x86_64") {
        // The registers hold the number as well.
        set_number(pid, -1);
    }
    end(pid);

    // Another call in its place, which the filter allows.
    let pid = filtered(O_TRACESECCOMP, ops(), Err(raw::EBADF));
    expect_trace(pid, 0x123);
    let mut registers = Registers::of(pid);
    registers.set_argument(0, u64::from(u32::MAX));
    registers.set(pid);
    set_number(pid, Sys::close.number() as i32);
    end(pid);

    // Another that the filter does not.
    let judge = [
        load(NUMBER),
        skip_unless(Sys::getppid.number() as u32, 1),
        ret(TRACE),
        skip_unless(Sys::gettid.number() as u32, 1),
        ret(ERRNO | 77),
        ret(ALLOW),
    ];
    let pid = filtered(O_TRACESECCOMP, judge.to_vec(), Err(77));
    expect_trace(pid, 0);
    set_number(pid, Sys::gettid.number() as i32);
    end(pid);

    // A tracer that did not ask, and none at all.
    let pid = filtered(0, ops(), Err(raw::ENOSYS));
    expect_next(pid, Event::Exited(0), "a tracer that did not ask");
    let pid = sys::spawn(|| {
        no_new_privs();
        must(add_filter(0, &ops()), "a filter");
        c_int::from(call(Sys::getppid, []) != Err(raw::ENOSYS))
    });
    expect(sys::exit_code(sys::wait(pid)), Some(0), "no tracer");

    // A kill at the event.
    let pid = filtered(O_TRACESECCOMP, ops(), Ok(own));
    expect_trace(pid, 0x123);
    must(kill(pid, sys::SIGKILL), "kill");
    expect_next(pid, Event::Killed(sys::SIGKILL, false), "a kill");
}

/// Between the stops at both sides of the call comes that of the filter.
fn among_calls() {
    let ops = only(Sys::getppid, TRACE | 7).to_vec();
    let pid = filtered(O_TRACESECCOMP | O_TRACESYSGOOD, ops, Ok(own_tid() as u64));
    expect_trace(pid, 7);
    resume(SYSCALL, pid);
    expect_next(pid, Event::Syscall, "the end of the call");
    expect(call_info(pid).op, 2, "the side");
    // The next call, the exit of the process, is stopped at before filters.
    resume(SYSCALL, pid);
    expect_next(pid, Event::Syscall, "the next call");
    expect(call_info(pid).op, 1, "the side");
    go_on(pid, 0);
    expect_next(pid, Event::Exited(0), "the end");
}

/// `struct seccomp_metadata`.
#[repr(C)]
struct Metadata {
    index: u64,
    flags: u64,
}

fn filter_of(pid: Pid, index: u64, ops: Option<&mut [Op]>) -> Result<u64, i32> {
    let data = ops.map_or(0, |ops| ops.as_mut_ptr() as u64);
    ptrace(SECCOMP_GET_FILTER, pid, index, data)
}

/// A tracer reads the filters of a tracee, the oldest first.
fn filters_shown() {
    let first = only(Sys::getppid, ERRNO | 5);
    let second = [ret(ALLOW)];
    const FLAG_LOG: u64 = 2;
    let pid = traced(0, || {
        no_new_privs();
        raise(SIGUSR2);
        must(add_filter(FLAG_LOG, &first), "a filter");
        must(add_filter(0, &second), "a filter");
        raise(SIGUSR2);
        0
    });
    go_on(pid, 0);
    expect_next(pid, Event::Signal(SIGUSR2), "before the filters");
    expect(filter_of(pid, 0, None), Err(raw::EINVAL), "no filters");
    go_on(pid, 0);
    expect_next(pid, Event::Signal(SIGUSR2), "behind the filters");
    expect(filter_of(pid, 0, None), Ok(4), "the length of the oldest");
    expect(filter_of(pid, 1, None), Ok(1), "the length of the newest");
    expect(filter_of(pid, 2, None), Err(ENOENT), "one there is not");
    let mut ops = [Op::default(); 4];
    expect(filter_of(pid, 0, Some(&mut ops)), Ok(4), "the oldest");
    expect(std::hint::black_box(ops), first, "its instructions");
    let faults = ptrace(SECCOMP_GET_FILTER, pid, 0, 8);
    expect(faults, Err(raw::EFAULT), "a bad address");
    for (index, flags) in [(0, FLAG_LOG), (1, 0)] {
        let mut metadata = Metadata { index, flags: 9 };
        let at = &raw mut metadata as u64;
        expect(
            ptrace(SECCOMP_GET_METADATA, pid, 16, at),
            Ok(16),
            "the size of the metadata",
        );
        let flags_got = std::hint::black_box(&metadata).flags;
        expect(flags_got, flags, "the flags");
    }
    let mut metadata = Metadata { index: 2, flags: 0 };
    let at = &raw mut metadata as u64;
    expect(
        ptrace(SECCOMP_GET_METADATA, pid, 16, at),
        Err(ENOENT),
        "one there is not",
    );
    expect(
        ptrace(SECCOMP_GET_METADATA, pid, 4, at),
        Err(raw::EINVAL),
        "too little room",
    );
    must(kill(pid, sys::SIGKILL), "kill");
    expect_next(pid, Event::Killed(sys::SIGKILL, false), "its end");
}

/// The filters of a tracee rest while its tracer says so.
fn filters_suspended() {
    let pid = traced(O_SUSPEND_SECCOMP, || {
        no_new_privs();
        must(add_filter(0, &only(Sys::getppid, ERRNO | 5)), "a filter");
        let before = call(Sys::getppid, []);
        raise(SIGUSR2);
        let after = call(Sys::getppid, []);
        c_int::from(before.is_err() || after != Err(5))
    });
    go_on(pid, 0);
    expect_next(pid, Event::Signal(SIGUSR2), "a signal");
    must(ptrace(SETOPTIONS, pid, 0, 0), "PTRACE_SETOPTIONS");
    go_on(pid, 0);
    expect_next(pid, Event::Exited(0), "the results of the calls");
    // Not for a tracer that has filters itself.
    let pid = sys::spawn(|| {
        let pid = traced(0, || 0);
        no_new_privs();
        must(add_filter(0, &[ret(ALLOW)]), "a filter");
        let result = ptrace(SETOPTIONS, pid, 0, O_SUSPEND_SECCOMP);
        if result != Err(raw::EPERM) {
            fail(format!(
                "PTRACE_O_SUSPEND_SECCOMP under filters: {result:?}"
            ));
        }
        0
    });
    expect(sys::exit_code(sys::wait(pid)), Some(0), "a filtered tracer");
}

fn main() {
    traces();
    among_calls();
    filters_shown();
    filters_suspended();
}
