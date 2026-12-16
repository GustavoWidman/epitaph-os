//! What a tracer sees and changes of the signals of its tracee: each before
//! it arrives, the ones that wait, the mask, and the stops and continues of
//! job control, for a tracer that attached and for one that seized.

use std::ffi::c_int;
use std::sync::atomic::{AtomicI32, Ordering};

use cases::identity::{expect, must};
use cases::raw::{self, call, Sys};
use cases::supervise::{pause, put_down, sleeper, until};
use cases::{sys, trace::*};

const SIGRTMIN: c_int = 34;
const SIG_BLOCK: u64 = 0;

static SIGNAL: AtomicI32 = AtomicI32::new(0);
static CODE: AtomicI32 = AtomicI32::new(0);
static SENDER: AtomicI32 = AtomicI32::new(0);

extern "C" fn record(signal: c_int, info: *const sys::SigInfo, _: usize) {
    SIGNAL.store(signal, Ordering::Relaxed);
    // SAFETY: the kernel passes a siginfo that lives as long as the handler.
    let (code, pid) = unsafe { ((*info).code, (*info).pid) };
    CODE.store(code, Ordering::Relaxed);
    SENDER.store(pid, Ordering::Relaxed);
}

fn catch(signal: c_int) {
    let handler = record as *const () as usize;
    sys::set_handler(signal, handler, sys::SA_SIGINFO);
}

fn block(signals: &[c_int]) -> u64 {
    let mask: u64 = signals.iter().map(|signal| 1 << (signal - 1)).sum();
    let set = &raw const mask as u64;
    must(
        call(Sys::rt_sigprocmask, [SIG_BLOCK, set, 0, 8]),
        "blocking signals",
    );
    mask
}

/// The tracer sees a signal before its tracee does, and drops it, passes it
/// on, or makes another one of it.
fn deliveries() {
    let pid = traced(0, || {
        catch(sys::SIGUSR1);
        catch(SIGUSR2);
        let arrived = || SIGNAL.swap(0, Ordering::Relaxed);
        raise(sys::SIGUSR1);
        let dropped = arrived() == 0;
        raise(sys::SIGUSR1);
        let passed = arrived() == sys::SIGUSR1 && CODE.load(Ordering::Relaxed) == SI_TKILL;
        raise(sys::SIGUSR1);
        // SAFETY: plain libc call.
        let tracer = unsafe { sys::getppid() };
        let replaced = arrived() == SIGUSR2
            && CODE.load(Ordering::Relaxed) == sys::SI_USER
            && SENDER.load(Ordering::Relaxed) == tracer;
        raise(sys::SIGUSR1);
        let rewritten = arrived() == sys::SIGUSR1
            && CODE.load(Ordering::Relaxed) == -7
            && SENDER.load(Ordering::Relaxed) == 4321;
        c_int::from(dropped)
            | c_int::from(passed) << 1
            | c_int::from(replaced) << 2
            | c_int::from(rewritten) << 3
    });
    go_on(pid, 0);
    for n in 0..4 {
        expect_next(pid, Event::Signal(sys::SIGUSR1), "a delivery");
        let mut info = must(siginfo(pid), "the siginfo of a delivery");
        expect(
            (info.signo, info.code),
            (sys::SIGUSR1, SI_TKILL),
            "a delivery",
        );
        expect(info.pid(), pid, "who sent it");
        if n == 3 {
            info.code = -7;
            info.fields[0] = 4321;
            must(set_siginfo(pid, &info), "PTRACE_SETSIGINFO");
        }
        go_on(pid, [0, sys::SIGUSR1, SIGUSR2, sys::SIGUSR1][n]);
    }
    expect_next(pid, Event::Exited(0b1111), "what arrived");
}

/// A siginfo that is not of the signal a thread goes on with is made anew:
/// the tracer sent that signal.
fn siginfo_of_another_signal() {
    const WRONG: [c_int; 5] = [SIGUSR2, 0, 65, -1, c_int::MIN];
    let pid = traced(0, || {
        catch(sys::SIGUSR1);
        catch(SIGUSR2);
        // SAFETY: plain libc call.
        let tracer = unsafe { sys::getppid() };
        let right = WRONG.iter().all(|_| {
            raise(sys::SIGUSR1);
            SIGNAL.swap(0, Ordering::Relaxed) == sys::SIGUSR1
                && CODE.load(Ordering::Relaxed) == sys::SI_USER
                && SENDER.load(Ordering::Relaxed) == tracer
        });
        c_int::from(right)
    });
    go_on(pid, 0);
    for signal in WRONG {
        expect_next(pid, Event::Signal(sys::SIGUSR1), "a delivery");
        let mut info = must(siginfo(pid), "the siginfo of a delivery");
        info.signo = signal;
        must(set_siginfo(pid, &info), "PTRACE_SETSIGINFO");
        go_on(pid, sys::SIGUSR1);
    }
    expect_next(pid, Event::Exited(1), "what arrived");
}

/// A signal that the tracer has the thread block at its delivery waits.
fn blocked_at_its_delivery() {
    let pid = traced(0, || {
        catch(sys::SIGUSR1);
        raise(sys::SIGUSR1);
        let early = SIGNAL.load(Ordering::Relaxed);
        let mut waiting = 0u64;
        let _ = call(Sys::rt_sigpending, [&raw mut waiting as u64, 8]);
        let waits = std::hint::black_box(waiting) == 1 << (sys::SIGUSR1 - 1);
        c_int::from(early == 0 && waits)
    });
    go_on(pid, 0);
    expect_next(pid, Event::Signal(sys::SIGUSR1), "a delivery");
    let mask = 1u64 << (sys::SIGUSR1 - 1);
    let set = ptrace(SETSIGMASK, pid, 8, &raw const mask as u64);
    must(set, "PTRACE_SETSIGMASK");
    go_on(pid, sys::SIGUSR1);
    expect_next(pid, Event::Exited(1), "what arrived");
}

/// A signal that its tracee ignores is shown too, one it blocks is not.
fn ignored_and_blocked() {
    let pid = traced(0, || {
        sys::set_handler(sys::SIGUSR1, sys::SIG_IGN, 0);
        raise(sys::SIGUSR1);
        block(&[SIGUSR2]);
        raise(SIGUSR2);
        4
    });
    go_on(pid, 0);
    expect_next(pid, Event::Signal(sys::SIGUSR1), "an ignored signal");
    go_on(pid, sys::SIGUSR1);
    expect_next(pid, Event::Exited(4), "the end");
}

/// A tracer makes its tracee take a signal when it lets go of it.
fn detaches_with_a_signal() {
    let pid = traced(0, pause);
    must(ptrace(DETACH, pid, 0, sys::SIGUSR1 as u64), "PTRACE_DETACH");
    let status = sys::wait(pid);
    expect(
        sys::term_signal(status),
        Some(sys::SIGUSR1),
        "what ended it",
    );
}

fn waiting_signals(pid: Pid, off: u64, flags: u32, count: i32) -> Result<Vec<c_int>, i32> {
    let mut infos = [SigInfo::default(); 4];
    let args = [off, u64::from(flags) | (count as u32 as u64) << 32];
    let found = ptrace(
        PEEKSIGINFO,
        pid,
        args.as_ptr() as u64,
        infos.as_mut_ptr() as u64,
    )?;
    Ok(infos[..found as usize]
        .iter()
        .map(|info| info.signo)
        .collect())
}

/// The signals that wait, for the thread and for the process, and the mask
/// that holds them back.
fn pending_and_masks() {
    let pid = traced(0, || {
        block(&[sys::SIGUSR1, SIGUSR2, SIGRTMIN]);
        raise(SIGRTMIN);
        raise(sys::SIGUSR1);
        raise(SIGRTMIN);
        // SAFETY: plain libc calls.
        unsafe { sys::kill(sys::getpid(), SIGUSR2) };
        raise(SIGSTOP);
        6
    });
    go_on(pid, 0);
    expect_next(pid, Event::Signal(SIGSTOP), "a stop");
    let own = [SIGRTMIN, sys::SIGUSR1, SIGRTMIN];
    expect(
        waiting_signals(pid, 0, 0, 4),
        Ok(own.to_vec()),
        "the thread's",
    );
    expect(waiting_signals(pid, 1, 0, 1), Ok(own[1..2].to_vec()), "one");
    expect(waiting_signals(pid, 3, 0, 4), Ok(vec![]), "past the last");
    expect(
        waiting_signals(pid, 0, 1, 4),
        Ok(vec![SIGUSR2]),
        "the process's",
    );
    expect(
        waiting_signals(pid, 0, 2, 4),
        Err(raw::EINVAL),
        "a bad flag",
    );
    expect(
        waiting_signals(pid, 0, 0, -1),
        Err(raw::EINVAL),
        "a bad count",
    );
    let bad = ptrace(PEEKSIGINFO, pid, [0u64, 1 << 32].as_ptr() as u64, 8);
    expect(bad, Err(raw::EFAULT), "a bad address");

    let mut mask = 0u64;
    let place = &raw mut mask as u64;
    must(ptrace(GETSIGMASK, pid, 8, place), "PTRACE_GETSIGMASK");
    let blocked = [sys::SIGUSR1, SIGUSR2, SIGRTMIN].map(|signal| 1u64 << (signal - 1));
    expect(std::hint::black_box(mask), blocked.iter().sum(), "the mask");
    expect(
        ptrace(GETSIGMASK, pid, 4, place),
        Err(raw::EINVAL),
        "a bad size",
    );
    expect(
        ptrace(SETSIGMASK, pid, 16, place),
        Err(raw::EINVAL),
        "a bad size",
    );
    // SIGUSR1 comes now, and nothing blocks SIGSTOP.
    let new = blocked[1] | blocked[2] | 1 << (SIGSTOP - 1);
    let set = ptrace(SETSIGMASK, pid, 8, &raw const new as u64);
    must(set, "PTRACE_SETSIGMASK");
    must(ptrace(GETSIGMASK, pid, 8, place), "PTRACE_GETSIGMASK");
    expect(
        std::hint::black_box(mask),
        blocked[1] | blocked[2],
        "the new mask",
    );
    go_on(pid, 0);
    expect_next(pid, Event::Signal(sys::SIGUSR1), "the signal let through");
    go_on(pid, 0);
    expect_next(pid, Event::Exited(6), "the end");
}

/// The mask of a thread in `rt_sigsuspend` is the one it goes back to.
fn mask_of_a_suspended_thread() {
    let pid = traced(0, || {
        catch(sys::SIGUSR1);
        block(&[SIGUSR2]);
        let none = 0u64;
        let _ = call(Sys::rt_sigsuspend, [&raw const none as u64, 8]);
        0
    });
    go_on(pid, 0);
    until("the tracee sleeps", || state_of(pid) == 'S');
    must(kill(pid, sys::SIGUSR1), "kill");
    expect_next(pid, Event::Signal(sys::SIGUSR1), "the signal");
    let mut mask = 0u64;
    must(
        ptrace(GETSIGMASK, pid, 8, &raw mut mask as u64),
        "PTRACE_GETSIGMASK",
    );
    expect(std::hint::black_box(mask), 1 << (SIGUSR2 - 1), "the mask");
    go_on(pid, sys::SIGUSR1);
    expect_next(pid, Event::Exited(0), "the end");
}

/// A tracer that attached sees a stop of the process as a second stop by the
/// signal, with no siginfo, and has to let the thread go on itself.
fn group_stop_after_attach() {
    let pid = traced(0, || {
        raise(SIGSTOP);
        8
    });
    go_on(pid, 0);
    expect_next(pid, Event::Signal(SIGSTOP), "the delivery");
    expect(must(siginfo(pid), "siginfo").code, SI_TKILL, "the delivery");
    go_on(pid, SIGSTOP);
    expect_next(pid, Event::Signal(SIGSTOP), "the stop");
    expect(siginfo(pid), Err(raw::EINVAL), "the siginfo of a stop");
    expect(ptrace(LISTEN, pid, 0, 0), Err(raw::EIO), "PTRACE_LISTEN");
    expect(
        ptrace(INTERRUPT, pid, 0, 0),
        Err(raw::EIO),
        "PTRACE_INTERRUPT",
    );
    go_on(pid, 0);
    expect_next(pid, Event::Exited(8), "the end");
}

/// Attaching stops the thread with a `SIGSTOP` like any other.
fn attaches() {
    let pid = sleeper();
    until("the child sleeps", || state_of(pid) == 'S');
    must(ptrace(ATTACH, pid, 0, 0), "PTRACE_ATTACH");
    expect_next(pid, Event::Signal(SIGSTOP), "the stop of an attach");
    let info = must(siginfo(pid), "the siginfo");
    expect(
        (info.signo, info.code, info.pid()),
        (SIGSTOP, SI_KERNEL, 0),
        "an attach",
    );
    expect(state_of(pid), 't', "the state in /proc");
    must(ptrace(DETACH, pid, 0, 0), "PTRACE_DETACH");
    until("the child sleeps", || state_of(pid) == 'S');
    put_down(pid);
}

/// Attaching also stops process 1, which no `SIGSTOP` of a program does.
fn attaches_to_the_first_process() {
    must(ptrace(ATTACH, 1, 0, 0), "PTRACE_ATTACH");
    expect_next(1, Event::Signal(SIGSTOP), "the stop of an attach");
    must(ptrace(DETACH, 1, 0, 0), "PTRACE_DETACH");
    must(kill(1, SIGSTOP), "kill");
    until("process 1 goes on", || matches!(state_of(1), 'R' | 'S'));
}

/// Attaching to a process that already stands takes it over, and leaves it
/// as it was.
fn attaches_to_a_stopped_process() {
    let pid = sleeper();
    must(kill(pid, SIGSTOP), "kill");
    let (_, status) = must(wait_status(pid, WSTOPPED), "waiting for the stop");
    expect(Event::decode(status), Event::Signal(SIGSTOP), "the stop");
    must(ptrace(ATTACH, pid, 0, 0), "PTRACE_ATTACH");
    expect(state_of(pid), 't', "the state right after attaching");
    expect_next(pid, Event::Signal(SIGSTOP), "the stop of an attach");
    must(ptrace(DETACH, pid, 0, 0), "PTRACE_DETACH");
    until("the child stands", || state_of(pid) == 'T');
    must(kill(pid, SIGCONT), "kill");
    until("the child sleeps", || state_of(pid) == 'S');

    // The same for one that seizes, which is told of the stop.
    must(kill(pid, SIGSTOP), "kill");
    let (_, status) = must(wait_status(pid, WSTOPPED), "waiting for the stop");
    expect(Event::decode(status), Event::Signal(SIGSTOP), "the stop");
    must(ptrace(SEIZE, pid, 0, 0), "PTRACE_SEIZE");
    expect_next(pid, Event::Group(SIGSTOP), "the stop");
    must(ptrace(DETACH, pid, 0, 0), "PTRACE_DETACH");
    until("the child stands", || state_of(pid) == 'T');
    put_down(pid);
}

/// A tracer that seized stops the thread without a signal, and hears of
/// stops and continues of the process while the thread stays in them.
fn seizes() {
    let pid = sleeper();
    until("the child sleeps", || state_of(pid) == 'S');
    must(ptrace(SEIZE, pid, 0, O_TRACESYSGOOD), "PTRACE_SEIZE");
    expect(nothing_from(pid), true, "an attach that stops nothing");
    expect(
        ptrace(CONT, pid, 0, 0),
        Err(raw::ESRCH),
        "a thread that runs",
    );
    must(ptrace(INTERRUPT, pid, 0, 0), "PTRACE_INTERRUPT");
    expect_next(pid, Event::Event(EVENT_STOP), "an interrupt");
    let info = must(siginfo(pid), "the siginfo");
    expect(
        (info.signo, info.code),
        (SIGTRAP, SIGTRAP | EVENT_STOP << 8),
        "an interrupt",
    );
    expect(
        ptrace(LISTEN, pid, 0, 0),
        Ok(0),
        "listening at an interrupt",
    );
    expect(
        ptrace(CONT, pid, 0, 0),
        Err(raw::ESRCH),
        "a thread left listening",
    );
    must(ptrace(INTERRUPT, pid, 0, 0), "PTRACE_INTERRUPT");
    expect_next(
        pid,
        Event::Event(EVENT_STOP),
        "an interrupt while listening",
    );
    go_on(pid, 0);

    must(kill(pid, SIGSTOP), "kill");
    expect_next(pid, Event::Signal(SIGSTOP), "the delivery");
    go_on(pid, SIGSTOP);
    expect_next(pid, Event::Group(SIGSTOP), "the stop");
    let info = must(siginfo(pid), "the siginfo");
    expect(
        (info.signo, info.code),
        (SIGSTOP, SIGSTOP | EVENT_STOP << 8),
        "a stop",
    );
    must(ptrace(LISTEN, pid, 0, 0), "PTRACE_LISTEN");
    expect(nothing_from(pid), true, "a thread left listening");
    must(kill(pid, SIGCONT), "kill");
    // The continue comes as a trap, and then as a signal.
    expect_next(pid, Event::Event(EVENT_STOP), "a continue");
    go_on(pid, 0);
    expect_next(pid, Event::Signal(SIGCONT), "the signal of a continue");
    go_on(pid, 0);
    until("the child sleeps", || state_of(pid) == 'S');
    put_down(pid);
}

/// What `waitid` says of stops to a tracer and to a parent, and how
/// `WNOWAIT` leaves them to be told again.
fn waits() {
    let pid = traced(0, || {
        raise(sys::SIGUSR1);
        0
    });
    go_on(pid, 0);
    let wait = |options: c_int| {
        let mut info = SigInfo::default();
        let args = [
            1,
            pid as u64,
            &raw mut info as u64,
            options as u32 as u64,
            0,
        ];
        call(Sys::waitid, args).map(|_| std::hint::black_box(info))
    };
    for options in [WSTOPPED | WNOWAIT, WSTOPPED] {
        let info = must(wait(options), "waitid");
        expect((info.signo, info.code), (sys::SIGCHLD, 4), "CLD_TRAPPED");
        expect(
            (info.pid(), info.status()),
            (pid, sys::SIGUSR1),
            "who, and why",
        );
    }
    let none = must(wait(WSTOPPED | sys::WNOHANG), "waitid");
    expect(none.signo, 0, "a stop told once");
    // A stop is there for waitpid without WUNTRACED.
    go_on(pid, SIGSTOP);
    expect_next(pid, Event::Signal(SIGSTOP), "the stop");
    put_down(pid);
}

/// The tracee's stops reach its tracer as `SIGCHLD`, and nothing that the
/// mask of its tracee holds stays with the next program.
fn tells_with_a_signal() {
    catch(sys::SIGCHLD);
    let pid = traced(0, || {
        raise(sys::SIGUSR1);
        0
    });
    go_on(pid, 0);
    until("a SIGCHLD", || {
        SIGNAL.load(Ordering::Relaxed) == sys::SIGCHLD
    });
    until("a SIGCHLD of the trap", || {
        CODE.load(Ordering::Relaxed) == 4
    });
    expect(SENDER.load(Ordering::Relaxed), pid, "who it is about");
    sys::set_handler(sys::SIGCHLD, sys::SIG_DFL, 0);
    put_down(pid);
}

fn main() {
    deliveries();
    siginfo_of_another_signal();
    blocked_at_its_delivery();
    ignored_and_blocked();
    detaches_with_a_signal();
    pending_and_masks();
    mask_of_a_suspended_thread();
    group_stop_after_attach();
    attaches();
    attaches_to_the_first_process();
    attaches_to_a_stopped_process();
    seizes();
    waits();
    tells_with_a_signal();
}
