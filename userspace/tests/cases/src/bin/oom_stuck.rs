// standalone: Executes a copy of itself.
//! A process that ends but does not go away keeps nobody from the memory
//! that others need: one that its tracer holds at its exit, and one whose
//! core dump goes to a program that waits for memory itself.

use std::ffi::c_int;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use cases::corefile::{end_by, get, set, PATTERN, SIGABRT};
use cases::groups::{spawn_in, touch, Group};
use cases::identity::{expect, install};
use cases::supervise::{end_with_parent, pause, until};
use cases::trace::{
    expect_next, go_on, kill, traced, wait_status, Event, EVENT_EXIT, O_TRACEEXIT, WALL,
};
use cases::turns::is_epitaph;
use cases::{fail, sys};

const M: u64 = 1 << 20;
const PROGRAM: &str = "/tmp/oom-stuck-program";
const DONE: &str = "/tmp/oom-stuck.done";
/// How long the kernel may take to find that a process does not go. Linux
/// gives one it ended three seconds.
const LONGEST: Duration = Duration::from_secs(12);

/// The status that `child` ends with in time.
fn ends(child: sys::Pid, what: &str) -> c_int {
    let start = Instant::now();
    while start.elapsed() < LONGEST {
        match wait_status(child, sys::WNOHANG) {
            Ok((0, _)) => std::thread::sleep(Duration::from_millis(5)),
            Ok((_, status)) => return status,
            Err(errno) => fail(format!("{what}: wait4 failed with {errno}")),
        }
    }
    fail(format!("{what}: not within {LONGEST:?}"))
}

/// A child in `group` with `bytes` of memory, killed and held where its
/// tracer, the caller, gets to look at it once more.
fn held(group: &Group, bytes: u64) -> sys::Pid {
    let child = traced(O_TRACEEXIT, move || {
        touch(bytes);
        cases::trace::raise(sys::SIGUSR1);
        pause()
    });
    group.set("cgroup.procs", child);
    go_on(child, 0);
    expect_next(child, Event::Signal(sys::SIGUSR1), "the memory is there");
    kill(child, sys::SIGKILL).unwrap_or_else(|errno| fail(format!("kill: {errno}")));
    expect_next(child, Event::Event(EVENT_EXIT), "the exit");
    child
}

fn let_go(child: sys::Pid) {
    go_on(child, 0);
    expect_next(child, Event::Killed(sys::SIGKILL, false), "the end");
}

/// A child in `group` that uses `bytes` and exits.
fn user(group: &Group, bytes: u64) -> sys::Pid {
    spawn_in(group, move || {
        end_with_parent();
        touch(bytes);
        0
    })
}

/// The one that goes past the limit ends, whoever is held.
fn small_one_held() {
    let group = Group::new("held", "+memory");
    group.set("memory.max", 16 * M);
    let children = [(); 3].map(|()| held(&group, M));
    let large = user(&group, 32 * M);
    let status = ends(large, "a process past the limit beside ones held");
    expect(sys::term_signal(status), Some(9), "one past the limit");
    let kills = group.number("memory.events", "oom_kill ");
    expect(kills > 0, true, "oom_kill");
    children.into_iter().for_each(let_go);
}

/// The one held has the most memory. Linux takes that away; without, another
/// has to end.
fn large_one_held() {
    let group = Group::new("held", "+memory");
    group.set("memory.max", 16 * M);
    let child = held(&group, 10 * M);
    let other = user(&group, 9 * M);
    let status = ends(other, "a process beside a large one held");
    let went_on = sys::exit_code(status) == Some(0) || sys::term_signal(status) == Some(9);
    expect(went_on, true, "the process beside");
    let_go(child);
}

/// The program that a core dump goes to needs memory of the group that the
/// process which dumps core is in.
fn hungry_reader() {
    let group = Group::new("reader", "+memory");
    group.set("memory.max", 16 * M);
    set(PATTERN, &format!("|{PROGRAM} {}", group.at("cgroup.procs")));
    let child = spawn_in(&group, || {
        end_with_parent();
        touch(12 * M);
        end_by(SIGABRT)
    });
    let status = ends(child, "a process that dumps core");
    expect(sys::term_signal(status), Some(9), "the larger of the two");
    // Linux may go on to the program while the memory of the other is on its
    // way back.
    let killed_too = || !is_epitaph() && group.number("memory.events", "oom_kill ") > 1;
    until("the program has its memory", || {
        Path::new(DONE).exists() || killed_too()
    });
    until("the program is gone", || group.processes().is_empty());
}

/// What `core_pattern` runs: uses memory in the group `procs` is of before it
/// reads anything.
fn program(procs: &str) {
    fs::write(procs, "0").expect("a place in the group");
    touch(8 * M);
    fs::write(DONE, "").expect("a file");
}

fn main() {
    if let Some(procs) = std::env::args().nth(1) {
        return program(&procs);
    }
    small_one_held();
    large_one_held();
    let pattern = get(PATTERN);
    let _ = fs::remove_file(DONE);
    install(PROGRAM, 0, 0, 0o755);
    hungry_reader();
    set(PATTERN, &pattern);
    for path in [PROGRAM, DONE] {
        let _ = fs::remove_file(path);
    }
    // None of those that were held is left.
    expect(wait_status(-1, WALL), Err(sys::ECHILD), "the children");
}
