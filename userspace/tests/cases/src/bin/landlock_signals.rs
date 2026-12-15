//! Landlock: a signal is judged by the limits of the thread that sends it and
//! of the thread it is for, whatever other threads of their processes took on
//! themselves.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::Ordering::SeqCst;
use std::sync::mpsc::channel;
use std::thread;
use std::time::Duration;

use cases::identity::{expect, must};
use cases::landlock::{limited, Rules, SIGNAL};
use cases::pty;
use cases::raw::{call, Sys, EPERM};
use cases::signals::{block, take_within};
use cases::supervise::{pidfd_open, shared, until, PIDFD_THREAD};
use cases::{fail, sys};

const PR_SET_PDEATHSIG: u64 = 1;
const PIDFD_SIGNAL_THREAD_GROUP: u64 = 2;
const SIGIO: i32 = 29;
const F_SETOWN: u64 = 8;
const FIOASYNC: u64 = 0x5452;

fn me() -> u64 {
    // SAFETY: plain libc call.
    unsafe { sys::getpid() as u64 }
}

fn my_thread() -> u64 {
    must(call(Sys::gettid, []), "gettid")
}

fn enforce() {
    Rules::new(0, 0, SIGNAL).enforce();
}

/// A thread without limits is out of reach, though the first thread of its
/// process is inside.
fn free_thread() {
    let process = me();
    let (tell, told) = channel();
    let (end, ended) = channel::<()>();
    let free = thread::spawn(move || {
        let _ = tell.send(my_thread());
        let _ = ended.recv();
    });
    let thread = told.recv().unwrap_or(0);
    enforce();
    limited("a child of the first thread", || {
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

/// A thread of the sender's domain is within reach, though the first thread
/// of its process took no limits.
fn confined_thread() {
    let process = me();
    let confined = thread::spawn(move || {
        enforce();
        let thread = my_thread();
        limited("a child of the confined thread", || {
            let to = |thread| call(Sys::tgkill, [process, thread, 0]);
            expect(to(process), Err(EPERM), "tgkill of the first thread");
            let all = call(Sys::kill, [process, 0]);
            expect(all, Err(EPERM), "kill of the process");
            expect(to(thread), Ok(0), "tgkill of the confined thread");
            let pidfd = must(pidfd_open(thread as i32, PIDFD_THREAD), "a pidfd") as u64;
            let send = |flags| call(Sys::pidfd_send_signal, [pidfd, 0, 0, flags]);
            expect(send(0), Ok(0), "a signal through its pidfd");
            let all = send(PIDFD_SIGNAL_THREAD_GROUP);
            expect(all, Ok(0), "one for its process through its pidfd");
        });
    });
    if confined.join().is_err() {
        fail("the confined thread panicked");
    }
}

/// A confined thread may have the signals of a file sent to its own process,
/// whose other threads took no limits.
fn owner() {
    block(&[SIGIO]);
    let process = me();
    let (read, write) = sys::pipe_pair();
    // SAFETY: the pipe is new and nothing else closes it.
    let read = unsafe { OwnedFd::from_raw_fd(read) };
    let fd = read.as_raw_fd();
    let asking = thread::spawn(move || {
        enforce();
        must(call(Sys::fcntl, [fd as u64, F_SETOWN, process]), "F_SETOWN");
        must(pty::set(fd, FIOASYNC, 1), "FIOASYNC");
    });
    if asking.join().is_err() {
        fail("the confined thread panicked");
    }
    must(sys::write_all(write, b"x").map_err(|_| 0), "write");
    let took = take_within(SIGIO, Duration::from_secs(5));
    expect(took.is_some(), true, "the signal for something to read");
}

const WAITS: usize = 0;
const DONE: usize = 1;
const TOOK: usize = 2;

/// Whether a child without limits hears of the end of its parent.
fn heard(confined: bool) -> bool {
    let notes = shared::<3>();
    // One that is withheld never comes.
    let patience = Duration::from_millis(if confined { 300 } else { 5000 });
    limited("a parent", || {
        sys::spawn(|| {
            block(&[sys::SIGUSR1]);
            let args = [PR_SET_PDEATHSIG, sys::SIGUSR1 as u64, 0, 0, 0];
            must(call(Sys::prctl, args), "prctl");
            notes[WAITS].store(1, SeqCst);
            let took = take_within(sys::SIGUSR1, patience);
            notes[TOOK].store(took.is_some().into(), SeqCst);
            notes[DONE].store(1, SeqCst);
            0
        });
        until("the child asks", || notes[WAITS].load(SeqCst) == 1);
        if confined {
            enforce();
        }
    });
    until("the child is done", || notes[DONE].load(SeqCst) == 1);
    notes[TOOK].load(SeqCst) == 1
}

fn main() {
    limited("a free thread beside a confined one", free_thread);
    limited("a confined thread beside a free one", confined_thread);
    limited("the owner of a file", owner);
    expect(heard(false), true, "the end of a free parent");
    expect(heard(true), false, "the end of a confined parent");
}
