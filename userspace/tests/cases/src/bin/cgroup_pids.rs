//! `cgroup.kill` and the `pids` controller: a limit refuses what is one too
//! many, a count is given back once, and a kill leaves nothing of a group
//! that forks as fast as it can.

use std::sync::atomic::Ordering;

use cases::groups::{spawn_in, Group};
use cases::identity::{expect, must};
use cases::raw::*;
use cases::supervise::*;
use cases::{fail, sys};

const ERANGE: i32 = 34;

fn main() {
    values();
    refusals();
    counting();
    storm();
    kill_reaches_below();
}

fn try_fork(child: impl FnOnce() -> i32) -> Result<sys::Pid, i32> {
    clone3(&CloneArgs::fork(), child)
}

fn values() {
    let group = Group::new("values", "+pids");
    for (text, want) in [
        ("0", Ok("0\n")),
        ("12", Ok("12\n")),
        ("0x10", Ok("16\n")),
        ("4194304", Ok("4194304\n")),
        ("max", Ok("max\n")),
        ("-1", Err(EINVAL)),
        ("4194305", Err(EINVAL)),
        ("x", Err(EINVAL)),
        ("\n", Err(EINVAL)),
    ] {
        let what = format!("pids.max after writing {text:?}");
        let written = group.write("pids.max", text);
        expect(written, want.map(|_| ()), &what);
        if let Ok(shown) = want {
            expect(group.read("pids.max").as_str(), shown, &what);
        }
    }
    expect(
        group.write("pids.current", "1"),
        Err(EINVAL),
        "pids.current",
    );
    for file in ["cgroup.kill", "cgroup.freeze"] {
        expect(group.write(file, "2"), Err(ERANGE), file);
        expect(group.write(file, "x"), Err(EINVAL), file);
    }
    expect(group.write("cgroup.kill", "0"), Err(ERANGE), "cgroup.kill");
}

/// The limit of a group and of the one above it, for processes and
/// threads.
fn refusals() {
    let above = Group::new("refusals", "+pids");
    above.set("cgroup.subtree_control", "+pids");
    let group = above.below("inner");
    group.set("pids.max", 3);
    let child = spawn_in(&group, || {
        let first = must(try_fork(pause), "the first fork");
        let thread = std::thread::Builder::new().spawn(|| loop {
            std::thread::park();
        });
        if thread.is_err() {
            fail("the first thread was refused");
        }
        for _ in 0..2 {
            let refused = try_fork(|| 0);
            expect(refused, Err(EAGAIN), "a fork past the limit");
        }
        let refused = std::thread::Builder::new().spawn(|| ());
        let errno = refused.err().and_then(|err| err.raw_os_error());
        expect(errno, Some(EAGAIN), "a thread past the limit");
        put_down(first);
        let again = must(try_fork(|| 0), "a fork after one was reaped");
        sys::wait(again);
        0
    });
    expect(sys::wait(child), 0, "the child under a limit of its group");
    expect(group.number("pids.events", "max "), 3, "refusals");
    expect(group.number("pids.events.local", "max "), 3, "its own");
    expect(above.number("pids.events", "max "), 3, "refusals above");
    expect(above.number("pids.events.local", "max "), 0, "its own");
    expect(group.number("pids.peak", ""), 3, "the peak");

    group.set("pids.max", "max");
    above.set("pids.max", 1);
    let child = spawn_in(&group, || match try_fork(|| 0) {
        Err(EAGAIN) => 0,
        _ => 1,
    });
    expect(sys::wait(child), 0, "the child under a limit from above");
    expect(
        group.number("pids.events", "max "),
        3,
        "refusals below that",
    );
    expect(above.number("pids.events.local", "max "), 1, "its own");
    until("both to be empty", || above.number("pids.current", "") == 0);
}

/// Moving in asks no limit, and what ended counts until it is reaped.
fn counting() {
    let group = Group::new("counting", "+pids");
    let current = || group.number("pids.current", "");
    group.set("pids.max", 0);
    let child = spawn_in(&group, || match try_fork(|| 0) {
        Err(EAGAIN) => 0,
        _ => 1,
    });
    expect(current() <= 1, true, "one process");
    group.until_event("populated", 0);
    expect(current(), 1, "a zombie");
    expect(sys::wait(child), 0, "the child in a full group");
    expect(current(), 0, "nothing");

    // The thread that calls `execve` takes the place of the first, which
    // has ended.
    group.set("pids.max", "max");
    let child = spawn_in(&group, || {
        std::thread::spawn(|| {
            std::thread::sleep(std::time::Duration::from_millis(5));
            let (program, time) = (text("/bin/sleep"), text("1000"));
            let argv = [at(&program), at(&time), 0];
            let envp = [0u64];
            let args = [at(&program), argv.as_ptr() as u64, envp.as_ptr() as u64];
            let _ = call(Sys::execve, args);
            std::process::exit(1);
        });
        let _ = call(Sys::exit, [0]);
        1
    });
    until("the execve", || {
        std::fs::read_to_string(format!("/proc/{child}/comm")).is_ok_and(|comm| comm == "sleep\n")
    });
    expect(current(), 1, "a process whose other thread became it");
    Group::root().set("cgroup.procs", child);
    expect(current(), 0, "after it left");
    put_down(child);
}

/// Every process forks without end, and one kill ends them all.
fn storm() {
    let group = Group::new("storm", "+pids");
    let [forks] = shared::<1>();
    let full = 60;
    group.set("pids.max", full);
    let child = spawn_in(&group, || loop {
        // The child goes on with the loop, and so forks too. The one refused
        // waits: Linux frees what it made for a fork it refuses only later,
        // and forks without a pause use up its memory first.
        match call(Sys::clone, [sys::SIGCHLD as u64]) {
            Ok(0) => {
                forks.fetch_add(1, Ordering::Relaxed);
            }
            Ok(_) => {}
            Err(_) => std::thread::sleep(std::time::Duration::from_micros(100)),
        }
    });
    until("a full group", || group.number("pids.events", "max ") > 0);
    expect(
        group.number("pids.peak", "") <= full,
        true,
        "the limit held",
    );
    group.set("cgroup.kill", 1);
    group.until_event("populated", 0);
    expect(group.processes(), vec![], "what a kill left");
    sys::wait(child);
    let before = forks.load(Ordering::Relaxed);
    expect(stands(forks), true, &format!("no fork after {before}"));
}

fn kill_reaches_below() {
    let group = Group::new("kill", "");
    let (inner, beside) = (group.below("inner"), Group::new("beside", ""));
    let children = [&group, &inner, &beside].map(|group| spawn_in(group, pause));
    group.set("cgroup.kill", 1);
    for child in &children[..2] {
        let signal = sys::term_signal(sys::wait(*child));
        expect(signal, Some(sys::SIGKILL), "a process in the killed group");
    }
    expect(beside.processes(), vec![children[2]], "one beside it");
    put_down(children[2]);
    // It kills what is there, not what comes.
    let child = spawn_in(&inner, || 3);
    expect(
        sys::exit_code(sys::wait(child)),
        Some(3),
        "one that came later",
    );
}
