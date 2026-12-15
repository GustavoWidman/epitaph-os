//! Landlock: a signal for one thread is judged by the limits of that thread.
//! A thread outside the domain of the sender is out of its reach, though the
//! first thread of its process is inside.

use std::sync::mpsc::channel;
use std::thread;

use cases::identity::{expect, must};
use cases::landlock::{limited, Rules, SIGNAL};
use cases::raw::{call, Sys, EPERM};
use cases::supervise::{pidfd_open, PIDFD_THREAD};
use cases::sys;

fn main() {
    // SAFETY: plain libc call.
    let me = unsafe { sys::getpid() };
    let (tell, told) = channel();
    let (end, ended) = channel::<()>();
    let free = thread::spawn(move || {
        let _ = tell.send(must(call(Sys::gettid, []), "gettid"));
        let _ = ended.recv();
    });
    let thread = told.recv().unwrap_or(0);
    Rules::new(0, 0, SIGNAL).enforce();
    limited("a child of the first thread", || {
        let process = me as u64;
        let to = |thread| call(Sys::tgkill, [process, thread, 0]);
        expect(to(process), Ok(0), "tgkill of the first thread");
        expect(call(Sys::kill, [process, 0]), Ok(0), "kill of the process");
        expect(to(thread), Err(EPERM), "tgkill of the free thread");
        let pidfd = must(pidfd_open(thread as i32, PIDFD_THREAD), "a pidfd") as u64;
        let sent = call(Sys::pidfd_send_signal, [pidfd, 0, 0, 0]);
        expect(sent, Err(EPERM), "a signal through its pidfd");
    });
    drop(end);
    let _ = free.join();
}
