//! Who is in a process group: every process that entered it, whether it runs,
//! is stopped or has ended, until it moves on or is reaped. `kill`,
//! `getpriority` and `F_SETOWN` find the group as long as it has one.

use cases::identity::{expect, must};
use cases::raw::{call, Sys, ESRCH};
use cases::supervise::{pause, put_down};
use cases::sys;
use cases::trace::{SIGCONT, SIGSTOP};

const PRIO_PROCESS: u64 = 0;
const PRIO_PGRP: u64 = 1;
const F_SETOWN: u64 = 8;
const WNOHANG: u64 = 1;
const WUNTRACED: u64 = 2;
const WCONTINUED: u64 = 8;
const WNOWAIT: u64 = 0x0100_0000;
const WEXITED: u64 = 4;
const P_PID: u64 = 1;
/// What a wait finds after a `SIGSTOP` and after a `SIGCONT`.
const STOPPED: i32 = 0x137f;
const CONTINUED: i32 = 0xffff;

fn main() {
    let first = member(0);
    let second = member(first);
    let third = member(first);
    // One that no call here is about.
    let other = member(0);

    exists(first, true, "with three members");
    expect(
        call(Sys::setpriority, [PRIO_PROCESS, third as u64, 7]),
        Ok(0),
        "setpriority",
    );
    expect(least_nice(first), Ok(20), "the least nice of the group");
    must(
        call(Sys::setpriority, [PRIO_PGRP, first as u64, 9]),
        "setpriority",
    );
    for process in [first, second, third] {
        let nice = call(Sys::getpriority, [PRIO_PROCESS, process as u64]);
        expect(nice, Ok(20 - 9), "a member of the group");
    }
    expect(least_nice(other), Ok(20), "another group");

    signal(first, SIGSTOP);
    for process in [first, second, third] {
        expect(wait(process, WUNTRACED), STOPPED, "a stopped member");
    }
    exists(first, true, "stopped");
    signal(first, SIGCONT);
    for process in [first, second, third] {
        expect(wait(process, WCONTINUED), CONTINUED, "a member goes on");
    }
    expect(try_wait(other), Ok(0), "another group stays as it was");

    // The first ends, and is there until it is reaped.
    must(
        call(Sys::kill, [first as u64, sys::SIGKILL as u64]),
        "kill the first",
    );
    must(
        call(Sys::waitid, [P_PID, first as u64, 0, WEXITED | WNOWAIT, 0]),
        "waitid",
    );
    // The others move on, one to a group of its own and one to that.
    must(enter(second, 0), "a group of its own");
    must(enter(third, second), "another group");
    exists(first, true, "with one that has ended");
    exists(second, true, "with two");
    sys::wait(first);
    exists(first, false, "without a member");

    // A group stays when its first member leaves it.
    must(enter(second, other), "the group of the other one");
    exists(second, true, "without its leader");
    put_down(third);
    exists(second, false, "left by all");
    signal(other, sys::SIGKILL);
    for process in [second, other] {
        expect(sys::wait(process), sys::SIGKILL, "a signal to a group");
    }
    exists(other, false, "whose members were reaped");
}

/// A new child in group `group`, or in one of its own for 0.
fn member(group: sys::Pid) -> sys::Pid {
    let child = sys::spawn(pause);
    must(enter(child, group), "setpgid");
    child
}

fn enter(process: sys::Pid, group: sys::Pid) -> Result<u64, i32> {
    call(Sys::setpgid, [process as u64, group as u64])
}

fn signal(group: sys::Pid, signal: i32) {
    must(call(Sys::kill, [-group as u64, signal as u64]), "kill");
}

fn least_nice(group: sys::Pid) -> Result<u64, i32> {
    call(Sys::getpriority, [PRIO_PGRP, group as u64])
}

/// Checks whether each call that looks for `group` finds it.
fn exists(group: sys::Pid, exists: bool, what: &str) {
    let found = |result: Result<u64, i32>| result.map(drop);
    let want = if exists { Ok(()) } else { Err(ESRCH) };
    let killed = found(call(Sys::kill, [-group as u64, 0]));
    expect(killed, want, &format!("kill of a group {what}"));
    // A process that has ended has no thread to be nice.
    if !exists {
        expect(least_nice(group), Err(ESRCH), "getpriority of no group");
    }
    // Linux takes a number that names a process for a group without members.
    if !exists && call(Sys::kill, [group as u64, 0]).is_ok() {
        return;
    }
    let (end, _other) = must(std::io::pipe(), "pipe");
    let fd = std::os::fd::AsRawFd::as_raw_fd(&end) as u64;
    let owned = found(call(Sys::fcntl, [fd, F_SETOWN, -group as u64]));
    expect(owned, want, &format!("F_SETOWN to a group {what}"));
}

/// Waits for what `options` names of `process`, and returns its status.
fn wait(process: sys::Pid, options: u64) -> i32 {
    let mut status = 0i32;
    let at = &raw mut status as u64;
    must(call(Sys::wait4, [process as u64, at, options, 0]), "wait4");
    status
}

fn try_wait(process: sys::Pid) -> Result<u64, i32> {
    let options = WNOHANG | WUNTRACED | WCONTINUED;
    call(Sys::wait4, [process as u64, 0, options, 0])
}
