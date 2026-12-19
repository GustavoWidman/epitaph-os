//! `RLIMIT_SIGPENDING`: how many real-time signals may wait for the processes
//! of a user, and what becomes of those past that.

use std::fs;
use std::time::Duration;

use cases::identity::{become_user, expect, isolated, must};
use cases::raw::{call, Sys, EAGAIN};
use cases::signals::{block, pending, take, take_within};
use cases::supervise::WEXITED;
use cases::sys;

const RLIMIT_SIGPENDING: u64 = 11;
const SI_USER: i32 = 0;
const SI_TKILL: i32 = -6;
/// Real-time signals that no C library keeps for itself.
const FIRST: i32 = 40;
const SECOND: i32 = 41;
const MOST: u64 = 3;
const USER: u32 = 2003;

fn limit(most: u64) {
    let limits = [most, most];
    let args = [0, RLIMIT_SIGPENDING, limits.as_ptr() as u64, 0];
    must(call(Sys::prlimit64, args), "prlimit64");
}

/// What `/proc/self/status` says waits, and may.
fn queue() -> String {
    let status = must(fs::read_to_string("/proc/self/status"), "status");
    let line = status.lines().find_map(|line| line.strip_prefix("SigQ:"));
    line.expect("a line for the queue").trim().to_string()
}

fn main() {
    isolated(|| {
        become_user(USER, USER, &[]);
        limit(MOST);
        block(&[FIRST, SECOND, sys::SIGUSR1]);
        // SAFETY: a plain libc call.
        let me = unsafe { sys::getpid() } as u64;
        let to_thread = |signal: i32| call(Sys::tgkill, [me, me, signal as u64]).map(|_| ());
        let to_process = |signal: i32| call(Sys::kill, [me, signal as u64]).map(|_| ());

        expect(queue(), "0/3".into(), "an empty queue");
        for _ in 0..MOST {
            expect(to_thread(FIRST), Ok(()), "a signal that fits");
        }
        expect(queue(), "3/3".into(), "a full queue");
        expect(to_thread(FIRST), Err(EAGAIN), "one too many");
        expect(to_thread(SECOND), Err(EAGAIN), "one of another number");
        expect(pending(SECOND), false, "what was refused");

        // That of `kill` comes all the same, once, and does not say from whom.
        expect(to_process(SECOND), Ok(()), "kill past the limit");
        expect(to_process(SECOND), Ok(()), "kill once more");
        let taken = take(SECOND);
        let sender = (taken.code, taken.first, taken.second);
        expect(sender, (SI_USER, 0, 0), "a sender nobody knows");
        let none = Duration::ZERO;
        expect(take_within(SECOND, none), None, "the second one");

        // Standard signals come whatever the limit.
        expect(to_process(sys::SIGUSR1), Ok(()), "a standard signal");
        expect(take(sys::SIGUSR1).signo, sys::SIGUSR1, "which comes");

        // Another process of the user has nothing left either, and one that
        // ends leaves its part to the others.
        let child = sys::spawn(|| {
            // SAFETY: a plain libc call.
            let me = unsafe { sys::getpid() } as u64;
            let sent = call(Sys::tgkill, [me, me, SECOND as u64]);
            expect(sent, Err(EAGAIN), "a child's signal");
            0
        });
        expect(sys::exit_code(sys::wait(child)), Some(0), "the child");
        for _ in 0..MOST {
            let taken = take(FIRST);
            let sender = (taken.code, taken.first as u64, taken.second as u32);
            expect(sender, (SI_TKILL, me, USER), "who sent it");
        }
        expect(queue(), "0/3".into(), "the queue at the end");
        let child = sys::spawn(|| {
            // SAFETY: a plain libc call.
            let me = unsafe { sys::getpid() } as u64;
            for _ in 0..MOST {
                must(call(Sys::tgkill, [me, me, FIRST as u64]), "tgkill");
            }
            expect(queue(), "3/3".into(), "a child's queue");
            0
        });
        expect(sys::exit_code(sys::wait(child)), Some(0), "the child");
        expect(queue(), "0/3".into(), "the queue once it is gone");

        // A zombie has given back its thread's signals. Those sent to the
        // whole process still count until the parent reaps it.
        let child = sys::spawn(|| {
            let pid = u64::from(std::process::id());
            must(call(Sys::tgkill, [pid, pid, FIRST as u64]), "tgkill");
            must(call(Sys::kill, [pid, SECOND as u64]), "kill");
            expect(queue(), "2/3".into(), "both queues");
            0
        });
        const P_PID: u64 = 1;
        const WNOWAIT: u64 = 0x0100_0000;
        let args = [P_PID, child as u64, 0, WEXITED | WNOWAIT, 0];
        must(call(Sys::waitid, args), "waitid with WNOWAIT");
        expect(queue(), "1/3".into(), "the zombie's shared queue");
        expect(sys::exit_code(sys::wait(child)), Some(0), "the zombie");
        expect(queue(), "0/3".into(), "the shared queue after wait");
    });
}
