//! `PR_SET_PDEATHSIG`: whoever takes the signal has a new parent by then, a
//! process that takes orphans or the first one of the pid namespace. Whoever
//! collects the old parent finds that the signal was sent. One that asks while
//! its parent ends gets the signal or sees the new parent.

use std::fs;
use std::hint;
use std::sync::atomic::Ordering;
use std::time::Duration;

use cases::cpu;
use cases::fail;
use cases::identity::{expect, must};
use cases::namespaces::{unshare, CLONE_NEWPID};
use cases::raw::*;
use cases::signals;
use cases::supervise::{close, shared, until};
use cases::sys::{self, Pid, SIGTERM, SIGUSR1, SI_USER};

const PR_SET_PDEATHSIG: u64 = 1;
const PR_SET_CHILD_SUBREAPER: u64 = 36;
/// How long one waits for a signal before it counts as lost.
const LONG: Duration = Duration::from_secs(10);

fn main() {
    let child = sys::spawn(|| {
        let args = [PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0];
        must(call(Sys::prctl, args), "PR_SET_CHILD_SUBREAPER");
        parent_of_orphans();
        is_sent_by_the_end();
        0
    });
    let what = "with a process that takes orphans";
    expect(sys::exit_code(sys::wait(child)), Some(0), what);
    let child = sys::spawn(|| {
        must(unshare(CLONE_NEWPID), "unshare");
        let first = sys::spawn(|| {
            parent_of_orphans();
            0
        });
        sys::exit_code(sys::wait(first)).unwrap_or(1)
    });
    let what = "with the first process of a namespace";
    expect(sys::exit_code(sys::wait(child)), Some(0), what);
}

fn parent_of_orphans() {
    signals::block(&[SIGTERM]);
    let own = own_pid();
    let cpus = cpu::usable();
    let (here, there) = (cpus[0], cpus[1 % cpus.len()]);
    cpu::pin(here);
    for round in 0..50 {
        takes_it(own, there);
        asks_late(own, there, round * 200);
    }
}

/// The number of the caller in its own namespace.
fn own_pid() -> Pid {
    must(call(Sys::getpid, []), "getpid") as Pid
}

fn parent() -> Pid {
    must(call(Sys::getppid, []), "getppid") as Pid
}

fn ask() {
    let args = [PR_SET_PDEATHSIG, SIGTERM as u64, 0, 0, 0];
    must(call(Sys::prctl, args), "PR_SET_PDEATHSIG");
}

/// What an orphan ends with.
const FINE: i32 = 0;
const NO_SIGNAL: i32 = 1;
const OLD_PARENT: i32 = 2;
const WRONG_PARENT: i32 = 3;
const WRONG_SENDER: i32 = 4;

/// Waits for all of them before it fails, as they would lose their parent
/// otherwise.
fn reap_orphans(count: usize) {
    let mut ends = [0; 5];
    for _ in 0..count {
        let mut status = 0;
        // SAFETY: `status` is a valid out pointer.
        let pid = unsafe { sys::waitpid(-1, &mut status, 0) };
        expect(pid > 0, true, "an orphan to wait for");
        match sys::exit_code(status) {
            Some(code @ FINE..=WRONG_SENDER) => ends[code as usize] += 1,
            other => fail(format!("an orphan ended with {other:?}")),
        }
    }
    let what = "orphans that were fine, had no signal, the old parent, \
                a wrong one and a wrong sender";
    expect(ends, [count, 0, 0, 0, 0], what);
}

/// Orphans on another CPU take the signal while the others get theirs.
fn takes_it(own: Pid, there: usize) {
    const ORPHANS: usize = 24;
    let [ready] = shared::<1>();
    let middle = sys::spawn(|| {
        let middle = own_pid();
        for _ in 0..ORPHANS {
            sys::spawn(|| {
                cpu::pin(there);
                ask();
                ready.fetch_add(1, Ordering::Relaxed);
                let taken = signals::take_within(SIGTERM, LONG);
                let parent = parent();
                match taken {
                    None => NO_SIGNAL,
                    Some(_) if parent == middle => OLD_PARENT,
                    Some(_) if parent != own => WRONG_PARENT,
                    Some(it) if (it.code, it.first) != (SI_USER, middle) => WRONG_SENDER,
                    Some(_) => FINE,
                }
            });
        }
        until("all to ask", || {
            ready.load(Ordering::Relaxed) == ORPHANS as u64
        });
        0
    });
    expect(sys::exit_code(sys::wait(middle)), Some(0), "the old parent");
    reap_orphans(ORPHANS);
}

/// An orphan asks for the signal while its parent ends, `delay` turns after
/// that has closed its files.
fn asks_late(own: Pid, there: usize, delay: u32) {
    /// Their signals make the end of their parent take longer.
    const OTHERS: usize = 24;
    let [ready] = shared::<1>();
    let (closed, held) = sys::pipe_pair();
    let middle = sys::spawn(|| {
        let middle = own_pid();
        sys::spawn(|| {
            close(held);
            cpu::pin(there);
            must(call(Sys::fcntl, [closed as u64, 4, 0o4000]), "O_NONBLOCK");
            ready.fetch_add(1, Ordering::Relaxed);
            let mut byte = 0u8;
            let args = [closed as u64, &raw mut byte as u64, 1];
            while call(Sys::read, args) == Err(EAGAIN) {}
            for turn in 0..delay {
                hint::black_box(turn);
            }
            ask();
            if parent() == middle && signals::take_within(SIGTERM, LONG).is_none() {
                return NO_SIGNAL;
            }
            match parent() {
                it if it == own => FINE,
                it if it == middle => OLD_PARENT,
                _ => WRONG_PARENT,
            }
        });
        for _ in 0..OTHERS {
            sys::spawn(|| {
                close(held);
                ask();
                ready.fetch_add(1, Ordering::Relaxed);
                signals::take(SIGTERM);
                0
            });
        }
        until("all to run", || {
            ready.load(Ordering::Relaxed) == OTHERS as u64 + 1
        });
        0
    });
    close(held);
    expect(sys::exit_code(sys::wait(middle)), Some(0), "the old parent");
    reap_orphans(OTHERS + 1);
    close(closed);
}

/// The signals are there once the old parent is collected.
fn is_sent_by_the_end() {
    const ORPHANS: usize = 300;
    let pids = shared::<ORPHANS>();
    let middle = sys::spawn(|| {
        for pid in pids {
            sys::spawn(|| {
                signals::block(&[SIGUSR1]);
                ask();
                pid.store(own_pid() as u64, Ordering::Relaxed);
                signals::take(SIGUSR1);
                0
            });
        }
        until("all to ask", || {
            pids.iter().all(|pid| pid.load(Ordering::Relaxed) != 0)
        });
        0
    });
    expect(sys::exit_code(sys::wait(middle)), Some(0), "the old parent");
    // The last one gets its signal last.
    for pid in pids.iter().rev() {
        let pid = pid.load(Ordering::Relaxed);
        let status = must(fs::read_to_string(format!("/proc/{pid}/status")), "status");
        let pending = status
            .lines()
            .find_map(|line| line.strip_prefix("ShdPnd:\t"));
        let pending = pending.and_then(|text| u64::from_str_radix(text, 16).ok());
        let what = "the signals of an orphan whose old parent is collected";
        expect(pending, Some(1 << (SIGTERM - 1)), what);
    }
    for pid in pids {
        let args = [pid.load(Ordering::Relaxed), SIGUSR1 as u64];
        must(call(Sys::kill, args), "kill");
    }
    reap_orphans(ORPHANS);
}
