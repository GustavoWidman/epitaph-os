//! `rt_sigtimedwait` takes a blocked signal that does nothing otherwise,
//! because of its default action or because it is ignored, when it comes
//! during the wait: from another process to the process or to the thread,
//! and from a child that ends. One that is not blocked is dropped.

use std::thread;
use std::time::Duration;

use cases::identity::must;
use cases::ipc::until_asleep;
use cases::raw::{call, Sys};
use cases::signals::{block, take_any, take_within};
use cases::{fail, sys};

const SIGUSR2: i32 = 12;
const SIGURG: i32 = 23;
const SIGWINCH: i32 = 28;
const SIG_IGN: usize = 1;

const PATIENCE: Duration = Duration::from_secs(5);

fn send(pid: sys::Pid, signal: i32) {
    must(call(Sys::kill, [pid as u64, signal as u64]), "kill");
}

/// Whether a process that waits for `signal` takes it when `send` sends it
/// to the process, which is asleep by then, and not the `SIGUSR2` that
/// comes later.
fn takes(signal: i32, blocked: bool, send_it: impl FnOnce(sys::Pid)) -> bool {
    let waiter = sys::spawn(|| {
        if signal == sys::SIGUSR1 {
            sys::set_handler(signal, SIG_IGN, 0);
        }
        block(&[SIGUSR2]);
        if blocked {
            block(&[signal]);
        }
        match take_any(&[signal, SIGUSR2], PATIENCE) {
            Some(taken) if taken.signo == signal => 10,
            Some(_) => 11,
            None => fail("SIGUSR2 is lost"),
        }
    });
    until_asleep(waiter);
    send_it(waiter);
    thread::sleep(Duration::from_millis(10));
    send(waiter, SIGUSR2);
    match sys::exit_code(sys::wait(waiter)) {
        Some(10) => true,
        Some(11) => false,
        _ => fail(format!("the process that waits for signal {signal} failed")),
    }
}

fn main() {
    for signal in [sys::SIGCHLD, SIGURG, SIGWINCH, sys::SIGUSR1] {
        if !takes(signal, true, |pid| send(pid, signal)) {
            fail(format!("signal {signal}, sent to the process, is lost"));
        }
        let to_thread = |pid| {
            let args = [pid as u64, pid as u64, signal as u64];
            must(call(Sys::tgkill, args), "tgkill");
        };
        if !takes(signal, true, to_thread) {
            fail(format!("signal {signal}, sent to the thread, is lost"));
        }
        if takes(signal, false, |pid| send(pid, signal)) {
            fail(format!("signal {signal} is taken without being blocked"));
        }
    }

    block(&[sys::SIGCHLD]);
    let parent = std::process::id() as sys::Pid;
    let child = sys::spawn(|| {
        until_asleep(parent);
        0
    });
    if take_within(sys::SIGCHLD, PATIENCE).is_none() {
        fail("the end of a child is not told of");
    }
    sys::wait(child);
}
