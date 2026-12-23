// standalone: Executes itself through /proc/self/exe.
//! `PR_SET_CHILD_SUBREAPER`: the children of a process that ends go to the
//! nearest one above it that asked for them, whether they still run or have
//! ended, and every process is reaped once.

use std::ffi::c_int;
use std::hint;
use std::sync::atomic::Ordering;

use cases::groups::{spawn_in, Group};
use cases::identity::{expect, must};
use cases::raw::*;
use cases::supervise::*;
use cases::sys::{self, Pid, SIGCHLD, SIG_DFL, SIG_IGN};

const ECHILD: i32 = 10;
const WNOHANG: c_int = 1;
const PR_SET_CHILD_SUBREAPER: u64 = 36;
const PR_GET_CHILD_SUBREAPER: u64 = 37;

fn main() {
    if std::env::args().nth(1).is_some() {
        expect(takes_orphans(), 1, "the flag after execve");
        return;
    }
    flag();
    running_orphan();
    ended_orphan();
    parent_before_orphans();
    unheard_orphan();
    orphans_that_end_together();
    further_up();
    handed_on();
}

fn take_orphans(takes: bool) {
    let args = [PR_SET_CHILD_SUBREAPER, u64::from(takes), 0, 0, 0];
    must(call(Sys::prctl, args), "PR_SET_CHILD_SUBREAPER");
}

fn takes_orphans() -> c_int {
    let mut takes: c_int = -1;
    let args = [PR_GET_CHILD_SUBREAPER, &raw mut takes as u64, 0, 0, 0];
    must(call(Sys::prctl, args), "PR_GET_CHILD_SUBREAPER");
    takes
}

fn parent() -> Pid {
    must(call(Sys::getppid, []), "getppid") as Pid
}

/// Reaps any child: its id and its exit code, or the error.
fn reap(options: c_int) -> Result<(Pid, Option<c_int>), i32> {
    let mut status = 0;
    // SAFETY: `status` is a valid out pointer.
    match unsafe { sys::waitpid(-1, &mut status, options) } {
        -1 => Err(sys::errno()),
        pid => Ok((pid, sys::exit_code(status))),
    }
}

/// Runs `test` in a child that takes orphans.
fn subreaper(what: &str, test: impl FnOnce()) {
    let child = sys::spawn(|| {
        take_orphans(true);
        test();
        0
    });
    expect(sys::exit_code(sys::wait(child)), Some(0), what);
}

/// A child of the caller that makes a child running `orphan` and ends with
/// 1 once `ready` says so.
fn leaves(orphan: impl FnOnce() -> c_int, ready: impl FnOnce(Pid)) -> Pid {
    sys::spawn(|| {
        let orphan = sys::spawn(orphan);
        ready(orphan);
        1
    })
}

/// Waits until the child `pid` of the caller has ended, and leaves it.
fn until_ended(pid: Pid) {
    const P_PID: u64 = 1;
    const WNOWAIT: u64 = 0x100_0000;
    let args = [P_PID, pid as u64, 0, WEXITED | WNOWAIT, 0];
    must(call(Sys::waitid, args), "waitid with WNOWAIT");
}

/// `fork` leaves the flag behind, and `execve` keeps it.
fn flag() {
    expect(takes_orphans(), 0, "the flag at first");
    subreaper("the child with the flag", || {
        expect(takes_orphans(), 1, "the flag once set");
        let child = sys::spawn(takes_orphans);
        expect(sys::exit_code(sys::wait(child)), Some(0), "after a fork");
        let child = sys::spawn(|| {
            take_orphans(true);
            let (program, word) = (text("/proc/self/exe"), text("again"));
            let argv = [at(&program), at(&word), 0];
            let envp = [0u64];
            let args = [at(&program), argv.as_ptr() as u64, envp.as_ptr() as u64];
            must(call(Sys::execve, args), "execve") as c_int
        });
        expect(sys::exit_code(sys::wait(child)), Some(0), "after execve");
        take_orphans(false);
        expect(takes_orphans(), 0, "the flag once cleared");
    });
}

/// An orphan that still runs gets a new parent, which reaps it like its own
/// children, even one that told nobody of its end.
fn running_orphan() {
    subreaper("the parent of a running orphan", || {
        let own = std::process::id() as Pid;
        let middle = sys::spawn(move || {
            let middle = std::process::id() as Pid;
            let silent = CloneArgs::default();
            let orphan = clone3(&silent, move || {
                until("a new parent", || parent() != middle);
                expect(parent(), own, "the new parent");
                7
            });
            must(orphan, "a child without an exit signal");
            1
        });
        let first = must(reap(0), "the first wait");
        expect(first, (middle, Some(1)), "the one that ended first");
        let second = must(reap(0), "the second wait");
        expect(second.1, Some(7), "the exit code of the orphan");
        expect(reap(0), Err(ECHILD), "a wait without children");
    });
}

/// An orphan nobody reaped goes to the new parent as it is.
fn ended_orphan() {
    subreaper("the parent of an ended orphan", || {
        let middle = leaves(|| 7, until_ended);
        let mut ended = [must(reap(0), "a wait"), must(reap(0), "a wait")];
        ended.sort_by_key(|(_, code)| *code);
        expect(ended[0], (middle, Some(1)), "the child");
        expect(ended[1].1, Some(7), "the orphan");
        expect(reap(0), Err(ECHILD), "a wait without children");
    });
}

/// One that ends is there to reap before its orphans are, whether they ended
/// earlier or do so once they have a new parent.
fn parent_before_orphans() {
    const RUNNING: usize = 3;
    const ENDED: usize = 97;
    subreaper("the parent of many orphans", || {
        let [ready] = shared::<1>();
        for round in 0..5 {
            ready.store(0, Ordering::Relaxed);
            let middle = sys::spawn(|| {
                let middle = std::process::id() as Pid;
                for _ in 0..RUNNING {
                    sys::spawn(|| {
                        ready.fetch_add(1, Ordering::Relaxed);
                        while parent() == middle {
                            hint::spin_loop();
                        }
                        0
                    });
                }
                let ended: Vec<Pid> = (0..ENDED).map(|_| sys::spawn(|| 0)).collect();
                ended.into_iter().for_each(until_ended);
                until("all to run", || {
                    ready.load(Ordering::Relaxed) == RUNNING as u64
                });
                1
            });
            let first = must(reap(0), "the first wait");
            let what = format!("the first to reap in round {round}");
            expect(first, (middle, Some(1)), &what);
            for _ in 0..RUNNING + ENDED {
                expect(must(reap(0), "a wait").1, Some(0), "an orphan");
            }
            expect(reap(0), Err(ECHILD), "a wait without children");
        }
    });
}

/// One that ignores `SIGCHLD` has nothing to reap, not even an orphan that
/// ended before it came.
fn unheard_orphan() {
    subreaper("one that ignores SIGCHLD", || {
        let [orphan] = shared::<1>();
        sys::set_handler(SIGCHLD, SIG_IGN, 0);
        // The wait runs into the end of either at any point of it.
        for _ in 0..100 {
            leaves(
                || {
                    sys::set_handler(SIGCHLD, SIG_DFL, 0);
                    7
                },
                |pid| {
                    orphan.store(pid as u64, Ordering::Relaxed);
                },
            );
            expect(reap(0), Err(ECHILD), "a wait for children that end alone");
            let pid = orphan.load(Ordering::Relaxed);
            // Linux lets the wait go on before it gives up the id.
            until("the orphan to be gone", || {
                call(Sys::kill, [pid, 0]) == Err(ESRCH)
            });
        }
    });
}

/// Neither has it when orphans end while they are handed over, which takes
/// longer with others that ended before.
fn orphans_that_end_together() {
    const RUNNING: u64 = 3;
    const ENDED: usize = 16;
    subreaper("one that ignores SIGCHLD of many", || {
        let [ready, go] = shared::<2>();
        sys::set_handler(SIGCHLD, SIG_IGN, 0);
        for round in 0..40 {
            ready.store(0, Ordering::Relaxed);
            go.store(0, Ordering::Relaxed);
            sys::spawn(|| {
                sys::set_handler(SIGCHLD, SIG_DFL, 0);
                for _ in 0..RUNNING {
                    sys::spawn(|| {
                        ready.fetch_add(1, Ordering::Relaxed);
                        while go.load(Ordering::Relaxed) == 0 {
                            hint::spin_loop();
                        }
                        // The end comes at another point of each round.
                        for turn in 0..round % 8 * 2000 {
                            hint::black_box(turn);
                        }
                        0
                    });
                }
                let ended: Vec<Pid> = (0..ENDED).map(|_| sys::spawn(|| 0)).collect();
                ended.into_iter().for_each(until_ended);
                until("all to run", || ready.load(Ordering::Relaxed) == RUNNING);
                go.store(1, Ordering::Relaxed);
                0
            });
            until("no child to be left", || reap(WNOHANG) == Err(ECHILD));
        }
    });
}

/// The orphans of one that takes orphans go to the next one above it.
fn further_up() {
    subreaper("the upper one", || {
        let own = std::process::id() as Pid;
        let lower = sys::spawn(move || {
            take_orphans(true);
            let lower = std::process::id() as Pid;
            sys::spawn(move || {
                until("the lower one to end", || parent() != lower);
                expect(parent(), own, "the parent after that");
                sys::spawn(|| 7);
                5
            });
            1
        });
        expect(must(reap(0), "a wait"), (lower, Some(1)), "the lower one");
        let mut codes = [must(reap(0), "a wait").1, must(reap(0), "a wait").1];
        codes.sort();
        expect(codes, [Some(5), Some(7)], "what it left");
        expect(reap(0), Err(ECHILD), "a wait without children");
    });
}

/// Parents and their children end at the same time, some of them ignoring
/// `SIGCHLD`, and their group counts each of them out once.
fn handed_on() {
    let group = Group::new("handed-on", "+pids");
    subreaper("the one that takes all of them", || {
        for round in 0..300 {
            spawn_in(&group, move || {
                if round % 2 == 0 {
                    sys::set_handler(SIGCHLD, SIG_IGN, 0);
                }
                for _ in 0..4 {
                    sys::spawn(move || {
                        sys::spawn(|| 0);
                        0
                    });
                }
                0
            });
            while reap(WNOHANG).is_ok_and(|(pid, _)| pid > 0) {}
        }
        while reap(0).is_ok() {}
        // Linux lets the wait go on before a child that ended alone gives up
        // its place in the group.
        until("the group to be empty", || {
            group.number("pids.current", "") == 0
        });
    });
}
