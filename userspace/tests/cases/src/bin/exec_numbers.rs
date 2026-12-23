// standalone: Executes itself through /proc/self/exe.
//! The number of a process names it all the time, for calls about processes
//! and for those about threads, while second threads run its next programs
//! and take the number of the first one each time.

use std::io::{BufRead, BufReader};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use cases::identity::{expect, must};
use cases::raw::{call, Sys, ESRCH};
use cases::supervise::end_with_parent;
use cases::{fail, sys};

/// How many programs the process runs one after the other.
const PROGRAMS: u32 = 150;
/// The other threads that have to end each time.
const OTHERS: usize = 6;
const SELF: &str = "/proc/self/exe";

fn main() {
    let left = std::env::args().nth(1).and_then(|left| left.parse().ok());
    match left {
        Some(left) => run_next(left),
        None => look(),
    }
}

/// Runs the program again from a second thread, and in the end says so and
/// waits to be killed.
fn run_next(left: u32) {
    end_with_parent();
    let own = u64::from(std::process::id());
    expect(call(Sys::gettid, []), Ok(own), "the number after execve");
    if left == 0 {
        println!("done");
    } else {
        for _ in 1..OTHERS {
            thread::spawn(wait);
        }
        thread::spawn(move || {
            let old = must(call(Sys::gettid, []), "gettid");
            // The next one checks that nothing has the number of this thread.
            let error = Command::new(SELF)
                .args([(left - 1).to_string(), old.to_string()])
                .exec();
            fail(format!("execve: {error}"));
        });
    }
    if let Some(old) = std::env::args().nth(2).and_then(|old| old.parse().ok()) {
        expect(call(Sys::tkill, [old, 0]), Err(ESRCH), "the old number");
    }
    wait();
}

fn wait() {
    loop {
        thread::park();
    }
}

fn look() {
    let mut command = Command::new(SELF);
    command.arg(PROGRAMS.to_string()).stdout(Stdio::piped());
    let mut child = must(command.spawn(), "the first program");
    let pid = u64::from(child.id());
    let is_over = AtomicBool::new(false);
    thread::scope(|scope| {
        for (name, sys, args) in [
            ("sched_getscheduler", Sys::sched_getscheduler, [pid, 0, 0]),
            ("tgkill", Sys::tgkill, [pid, pid, 0]),
            ("kill", Sys::kill, [pid, 0, 0]),
            ("getpriority", Sys::getpriority, [0, pid, 0]),
        ] {
            let is_over = &is_over;
            scope.spawn(move || {
                let mut missed = 0;
                let mut looks = 0;
                while !is_over.load(Ordering::Relaxed) {
                    looks += 1;
                    missed += u32::from(call(sys, args).is_err());
                }
                expect(missed, 0, &format!("misses of {looks} {name}"));
            });
        }
        let out = child.stdout.take().unwrap_or_else(|| fail("no pipe"));
        let mut line = String::new();
        must(BufReader::new(out).read_line(&mut line), "read");
        is_over.store(true, Ordering::Relaxed);
        expect(line.trim(), "done", "the last program");
    });
    // SAFETY: a plain call.
    unsafe { sys::kill(child.id() as i32, sys::SIGKILL) };
    must(child.wait(), "wait");
}
