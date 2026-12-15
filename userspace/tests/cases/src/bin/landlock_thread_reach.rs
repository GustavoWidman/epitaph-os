//! Landlock: a process reaches a thread of its own domain, though the first
//! thread of that thread's process took no limits.

use std::thread;

use cases::identity::{expect, must};
use cases::landlock::{limited, Rules, SIGNAL};
use cases::raw::{call, Sys, EPERM};
use cases::supervise::{pidfd_open, PIDFD_THREAD};
use cases::{fail, sys};

const PIDFD_SIGNAL_THREAD_GROUP: u64 = 2;

fn main() {
    // SAFETY: plain libc call.
    let process = unsafe { sys::getpid() } as u64;
    let confined = thread::spawn(move || {
        Rules::new(0, 0, SIGNAL).enforce();
        let thread = must(call(Sys::gettid, []), "gettid");
        limited("a child of the confined thread", || {
            let to = |thread| call(Sys::tgkill, [process, thread, 0]);
            expect(to(process), Err(EPERM), "tgkill of the first thread");
            let all = call(Sys::kill, [process, 0]);
            expect(all, Err(EPERM), "kill of the process");
            expect(to(thread), Ok(0), "tgkill of the confined thread");
            let pidfd = must(pidfd_open(thread as i32, PIDFD_THREAD), "a pidfd") as u64;
            let send = |flags| call(Sys::pidfd_send_signal, [pidfd, 0, 0, flags]);
            expect(send(0), Ok(0), "a signal through its pidfd");
            expect(
                send(PIDFD_SIGNAL_THREAD_GROUP),
                Ok(0),
                "one for its process through its pidfd",
            );
        });
    });
    if confined.join().is_err() {
        fail("the confined thread panicked");
    }
}
