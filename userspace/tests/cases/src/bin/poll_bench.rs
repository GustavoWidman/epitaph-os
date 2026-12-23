//! What a `poll` of 1, 10 and 1000 event counters costs that finds none
//! ready, and one that finds the last, and what a call costs that names a
//! thread by its number, with 50 other processes of ten threads each. Each
//! prints one line `bench <name> <value> ns` to /dev/console, where it lands
//! in the boot's log on any kernel. The numbers are not judged: the test
//! passes whenever it runs to the end.

use std::fs::File;
use std::io::{self, PipeWriter, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::sync::mpsc;
use std::thread;

use cases::bench::{self, least_micros_per};
use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use cases::sys;

const POLLIN: i16 = 1;
const PROCESSES: usize = 50;
const THREADS: usize = 10;

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

fn main() {
    let mut report = bench::report();
    let mut report = |name: &str, micros: f64| report(name, micros * 1e3, "ns");
    for count in [1, 10, 1000] {
        let (idle, ready) = poll(count);
        report(&format!("poll_{count}_idle"), idle);
        report(&format!("poll_{count}_ready"), ready);
    }
    find(&mut report);
}

/// Microseconds for a `poll` of `count` counters at 0, and for one with the
/// last at 1.
fn poll(count: usize) -> (f64, f64) {
    let counters: Vec<File> = (0..count)
        .map(|_| {
            let fd = must(call(Sys::eventfd2, [0, 0]), "eventfd2");
            // SAFETY: a new descriptor, which nothing else closes.
            unsafe { File::from_raw_fd(fd as i32) }
        })
        .collect();
    let mut fds: Vec<PollFd> = counters
        .iter()
        .map(|counter| PollFd {
            fd: counter.as_raw_fd(),
            events: POLLIN,
            revents: 0,
        })
        .collect();
    let fds = fds.as_mut_ptr() as u64;
    let at_once = [0u64; 2];
    let timeout = at_once.as_ptr() as u64;
    let rounds = 20_000 / count as u32 + 100;
    let time = |ready: u64| {
        least_micros_per(rounds, || {
            let found = call(Sys::ppoll, [fds, count as u64, timeout, 0, 0]);
            expect(found, Ok(ready), "ppoll");
        })
    };
    let idle = time(0);
    must(
        (&counters[count - 1]).write_all(&1u64.to_ne_bytes()),
        "write",
    );
    (idle, time(1))
}

/// Times `sched_getscheduler` of the calling thread, of another one of its
/// process, and of the first and the last thread of one of the others.
fn find(report: &mut impl FnMut(&str, f64)) {
    let (mut told, tell) = must(io::pipe(), "pipe");
    let others: Vec<i32> = (0..PROCESSES)
        .map(|_| sys::spawn(|| other(&tell)))
        .collect();
    // Each child tells its number and that of its last thread.
    let mut middle = [0; 2];
    for of in 0..PROCESSES {
        let numbers = [(); 2].map(|()| {
            let mut number = [0; 8];
            must(told.read_exact(&mut number), "read");
            u64::from_ne_bytes(number)
        });
        if of == PROCESSES / 2 {
            middle = numbers;
        }
    }
    let own = parked_thread();
    for (name, number) in [
        ("find_self", thread_number()),
        ("find_own_thread", own),
        ("find_process", middle[0]),
        ("find_other_thread", middle[1]),
    ] {
        let micros = least_micros_per(5000, || {
            must(call(Sys::sched_getscheduler, [number]), "getscheduler");
        });
        report(name, micros);
        let micros = least_micros_per(5000, || {
            must(call(Sys::kill, [number, 0]), "kill");
        });
        report(&format!("{name}_kill"), micros);
    }
    for child in others {
        // SAFETY: a plain call.
        unsafe { sys::kill(child, sys::SIGKILL) };
        sys::wait(child);
    }
}

/// Starts threads, tells the numbers of the first and the last, and waits to
/// be killed.
fn other(mut tell: &PipeWriter) -> i32 {
    let threads: Vec<_> = (1..THREADS).map(|_| parked_thread()).collect();
    let mut numbers = thread_number().to_ne_bytes().to_vec();
    let last = threads.last().copied();
    numbers.extend(last.unwrap_or(0).to_ne_bytes());
    must(tell.write_all(&numbers), "write");
    loop {
        thread::park();
    }
}

/// The number of a new thread that waits until its process ends.
fn parked_thread() -> u64 {
    let (send, number) = mpsc::channel();
    thread::spawn(move || {
        let _ = send.send(thread_number());
        loop {
            thread::park();
        }
    });
    must(number.recv(), "a thread")
}

fn thread_number() -> u64 {
    must(call(Sys::gettid, []), "gettid")
}
