//! The first process of a pid namespace is spared the SIGKILL and SIGSTOP of
//! the others in it, whatever sender their signals claim, and not those from
//! outside.

use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::time::Duration;

use cases::identity::{expect, isolated, must};
use cases::namespaces::{unshare, CLONE_NEWPID};
use cases::raw::{call, Sys};
use cases::supervise::{pidfd_open, poll};
use cases::{fail, sys};

const SIGKILL: i32 = 9;
const SIGSTOP: i32 = 19;
const SI_QUEUE: i32 = -1;
const WUNTRACED: i32 = 2;
const POLLIN: u32 = 1;

/// A `siginfo_t` of `signal` that says `pid` sent it.
fn claim(signal: i32, pid: i32) -> [i32; 32] {
    let mut info = [0; 32];
    info[0] = signal;
    info[2] = SI_QUEUE;
    info[4] = pid;
    info
}

/// Sends `pid`, which is a process of one thread, `signal` in each way that
/// lets the sender say who it is.
fn send(pid: i32, signal: i32, sender: i32) {
    let info = claim(signal, sender);
    let (id, number, info) = (pid as u64, signal as u64, info.as_ptr() as u64);
    let what = |call: &str| format!("{call} of signal {signal} from {sender}");
    let sent = call(Sys::rt_sigqueueinfo, [id, number, info]);
    expect(sent, Ok(0), &what("rt_sigqueueinfo"));
    let sent = call(Sys::rt_tgsigqueueinfo, [id, id, number, info]);
    expect(sent, Ok(0), &what("rt_tgsigqueueinfo"));
    let file = must(pidfd_open(pid, 0), "pidfd_open");
    let sent = call(Sys::pidfd_send_signal, [file as u64, number, info, 0]);
    expect(sent, Ok(0), &what("pidfd_send_signal"));
}

fn main() {
    isolated(|| {
        must(unshare(CLONE_NEWPID), "unshare");
        let (mut answers, answer) = must(io::pipe(), "pipe");
        let first = sys::spawn(|| {
            let inner = sys::spawn(|| {
                for signal in [SIGSTOP, SIGKILL] {
                    for sender in [0, 1, 2, 77] {
                        send(1, signal, sender);
                    }
                }
                0
            });
            expect(sys::wait(inner), 0, "how the sender ended");
            must((&answer).write_all(b"."), "an answer");
            loop {
                std::thread::sleep(Duration::from_secs(1));
            }
        });
        drop(answer);
        // One that was stopped keeps its end of the pipe open.
        let events = poll(answers.as_raw_fd(), POLLIN, Duration::from_secs(10));
        if events != POLLIN {
            fail(format!("the first process does not go on: {events:#x}"));
        }
        must(answers.read_exact(&mut [0]), "an answer");

        send_from_outside(first);
    });
}

/// SIGSTOP and SIGKILL reach it from outside, whoever they claim to be from.
fn send_from_outside(first: i32) {
    let mut status = 0;
    let info = claim(SIGSTOP, 1);
    let args = [first as u64, SIGSTOP as u64, info.as_ptr() as u64];
    expect(call(Sys::rt_sigqueueinfo, args), Ok(0), "SIGSTOP");
    // SAFETY: `status` is a place for the status.
    let changed = unsafe { sys::waitpid(first, &mut status, WUNTRACED) };
    expect((changed, status), (first, SIGSTOP << 8 | 0x7f), "a stop");
    let info = claim(SIGKILL, 1);
    let args = [first as u64, SIGKILL as u64, info.as_ptr() as u64];
    expect(call(Sys::rt_sigqueueinfo, args), Ok(0), "SIGKILL");
    expect(sys::wait(first), SIGKILL, "how the first process ended");
}
