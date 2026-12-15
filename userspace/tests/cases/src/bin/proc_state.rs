//! The state of a process in `/proc/<pid>/stat` and `status`: running,
//! sleeping and stopped.

use std::fs;

use cases::fail;
use cases::identity::{expect, must};
use cases::ipc::until;
use cases::raw::{call, Sys};
use cases::sys::{self, SIGKILL};

const SIGSTOP: i32 = 19;

/// The letters `stat` and `status` show.
fn state(pid: &str) -> (char, char) {
    let read = |name: &str| {
        let path = format!("/proc/{pid}/{name}");
        fs::read_to_string(&path).unwrap_or_else(|err| fail(format!("{path}: {err}")))
    };
    let (stat, status) = (read("stat"), read("status"));
    let after_name = stat
        .rsplit(") ")
        .next()
        .and_then(|rest| rest.chars().next());
    let line = status.lines().find_map(|line| line.strip_prefix("State:"));
    let letter = line.and_then(|line| line.trim().chars().next());
    (after_name.unwrap_or('?'), letter.unwrap_or('?'))
}

fn main() {
    expect(state("self"), ('R', 'R'), "the reader");
    let child = sys::spawn(|| {
        // SAFETY: the call takes nothing.
        unsafe { sys::pause() };
        0
    });
    let pid = child.to_string();
    let send = |signal: i32| must(call(Sys::kill, [child as u64, signal as u64]), "kill");
    until("a child going to sleep", || state(&pid) == ('S', 'S'));
    send(SIGSTOP);
    until("a child stopping", || state(&pid) == ('T', 'T'));
    send(SIGKILL);
    sys::wait(child);

    let child = sys::spawn(|| loop {
        std::hint::spin_loop();
    });
    let pid = child.to_string();
    for _ in 0..10 {
        expect(state(&pid), ('R', 'R'), "a child that never sleeps");
    }
    must(call(Sys::kill, [child as u64, SIGKILL as u64]), "kill");
    sys::wait(child);
}
