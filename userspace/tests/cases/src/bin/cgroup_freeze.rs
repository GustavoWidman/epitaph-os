//! `cgroup.freeze`: what a frozen process still does, which is to die, and
//! what it does after the thaw, which is all that came meanwhile.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use cases::groups::{spawn_in, Group};
use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use cases::supervise::*;
use cases::{fail, sys};

const FREEZE: &str = "cgroup.freeze";
const SIGSTOP: i32 = 19;
const SIGCONT: i32 = 18;
const CLONE_VFORK: u64 = 0x4000;
const WUNTRACED: i32 = 2;

fn main() {
    running();
    waiting();
    dying();
    moving();
    nested();
    others_at_rest();
    all_the_time();
}

fn freeze(group: &Group) {
    group.set(FREEZE, 1);
    group.until_event("frozen", 1);
}

fn kill(pid: sys::Pid, signal: i32) {
    must(call(Sys::kill, [pid as u64, signal as u64]), "kill");
}

static TAKEN: AtomicU64 = AtomicU64::new(0);

extern "C" fn take(_signal: i32) {
    TAKEN.fetch_add(1, Ordering::Relaxed);
}

/// Two threads in user mode stop, and go on; a signal waits for that.
fn running() {
    let [one, other, taken] = shared::<3>();
    let group = Group::new("running", "");
    let child = spawn_in(&group, || {
        sys::set_handler(sys::SIGUSR1, take as *const () as usize, 0);
        std::thread::spawn(|| count(other));
        loop {
            one.fetch_add(1, Ordering::Relaxed);
            taken.store(TAKEN.load(Ordering::Relaxed), Ordering::Relaxed);
        }
    });
    until_counted("the first thread", one);
    until_counted("the second thread", other);
    freeze(&group);
    expect(
        stands(one) && stands(other),
        true,
        "a frozen process stands",
    );
    expect(group.read(FREEZE).as_str(), "1\n", "cgroup.freeze");
    let events = group.read("cgroup.events");
    expect(events.as_str(), "populated 1\nfrozen 1\n", "cgroup.events");
    kill(child, sys::SIGUSR1);
    expect(stands(one), true, "a frozen process with a signal stands");
    group.set(FREEZE, 0);
    group.until_event("frozen", 0);
    until_counted("the first thread after the thaw", one);
    until_counted("the second thread after the thaw", other);
    until("the signal", || taken.load(Ordering::Relaxed) == 1);
    put_down(child);
}

/// A read that sleeps goes on as if nothing had been.
fn waiting() {
    let [woke] = shared::<1>();
    let group = Group::new("waiting", "");
    let (read, write) = sys::pipe_pair();
    let child = spawn_in(&group, || {
        let mut byte = [0u8];
        // SAFETY: a plain read into a buffer of that size.
        let got = unsafe { sys::read(read, byte.as_mut_ptr().cast(), 1) };
        woke.store(1, Ordering::Relaxed);
        i32::from(got != 1 || byte[0] != b'x')
    });
    until("the child asleep", || {
        let stat = std::fs::read_to_string(format!("/proc/{child}/stat"));
        stat.is_ok_and(|stat| stat.contains(") S "))
    });
    freeze(&group);
    must(sys::write_all(write, b"x").map_err(|_| 0), "write");
    expect(stands(woke), true, "a frozen reader stands");
    expect(woke.load(Ordering::Relaxed), 0, "a frozen reader read");
    group.set(FREEZE, 0);
    expect(sys::wait(child), 0, "the read after the thaw");
    close(read);
    close(write);
}

/// A signal that ends a process ends a frozen one, and `cgroup.kill` does.
fn dying() {
    let group = Group::new("dying", "");
    let [one, other] = shared::<2>();
    let start = || {
        let child = spawn_in(&group, || {
            std::thread::spawn(|| count(other));
            count(one)
        });
        // A thread that starts another blocks every signal meanwhile.
        until_counted("the first thread", one);
        until_counted("the second thread", other);
        child
    };
    for signal in [sys::SIGTERM, sys::SIGKILL] {
        let child = start();
        freeze(&group);
        kill(child, signal);
        let status = sys::wait(child);
        expect(
            sys::term_signal(status),
            Some(signal),
            "a killed frozen process",
        );
        group.set(FREEZE, 0);
    }
    let child = start();
    freeze(&group);
    group.set("cgroup.kill", 1);
    let status = sys::wait(child);
    expect(sys::term_signal(status), Some(sys::SIGKILL), "cgroup.kill");
    group.until_event("populated", 0);
    expect(
        group.number("cgroup.events", "frozen "),
        1,
        "an empty frozen group",
    );
}

/// Who enters a frozen group freezes, and who leaves thaws.
fn moving() {
    let [counter] = shared::<1>();
    let group = Group::new("moving", "");
    group.set(FREEZE, 1);
    let child = sys::spawn(|| count(counter));
    until_counted("a child outside", counter);
    group.set("cgroup.procs", child);
    group.until_event("frozen", 1);
    expect(stands(counter), true, "who entered stands");
    Group::root().set("cgroup.procs", child);
    until_counted("who left", counter);
    put_down(child);

    // A child that starts there does not run either.
    let [counter] = shared::<1>();
    let directory = group.open();
    let args = CloneArgs {
        flags: CLONE_INTO_CGROUP,
        cgroup: std::os::fd::AsRawFd::as_raw_fd(&directory) as u64,
        ..CloneArgs::fork()
    };
    let child = must(clone3(&args, || count(counter)), "clone3");
    group.until_event("frozen", 1);
    expect(
        counter.load(Ordering::Relaxed),
        0,
        "what a frozen child counted",
    );
    group.set(FREEZE, 0);
    until_counted("the child after the thaw", counter);
    put_down(child);
}

/// A group is frozen when one above it says so, whatever it says itself.
fn nested() {
    let [counter] = shared::<1>();
    let group = Group::new("nested", "");
    let (a, b) = (group.below("a"), group.below("b"));
    let child = spawn_in(&a, || count(counter));
    until_counted("the child", counter);
    freeze(&group);
    for group in [&a, &b] {
        group.until_event("frozen", 1);
        expect(
            group.read(FREEZE).as_str(),
            "0\n",
            "what a group below says",
        );
    }
    a.set(FREEZE, 1);
    group.set(FREEZE, 0);
    b.until_event("frozen", 0);
    expect(stands(counter), true, "the child of a frozen group");
    expect(
        a.number("cgroup.events", "frozen "),
        1,
        "the one that stays frozen",
    );
    expect(
        group.number("cgroup.events", "frozen "),
        0,
        "the one above it",
    );
    a.set(FREEZE, 0);
    until_counted("the child after both thaws", counter);
    put_down(child);
}

/// A stopped process and one that waits for its `vfork` child run no more
/// than a frozen one.
fn others_at_rest() {
    let [counter] = shared::<1>();
    let group = Group::new("at-rest", "");
    let child = spawn_in(&group, || count(counter));
    until_counted("the child", counter);
    kill(child, SIGSTOP);
    let mut status = 0i32;
    // SAFETY: `status` outlives the call.
    let waited = unsafe { sys::waitpid(child, &mut status, WUNTRACED) };
    expect(
        (waited, status & 0xff),
        (child, 0x7f),
        "waiting for the stop",
    );
    freeze(&group);
    kill(child, SIGCONT);
    group.until_event("frozen", 1);
    expect(stands(counter), true, "a continued frozen process stands");
    group.set(FREEZE, 0);
    until_counted("a continued process after the thaw", counter);
    put_down(child);

    let child = spawn_in(&group, || {
        match call(Sys::clone, [CLONE_VFORK | sys::SIGCHLD as u64]) {
            Ok(0) => count(counter),
            Ok(_) => 0,
            Err(errno) => fail(format!("vfork failed with error {errno}")),
        }
    });
    until_counted("the vfork child", counter);
    expect(group.processes().len(), 2, "processes");
    freeze(&group);
    expect(stands(counter), true, "a frozen vfork child stands");
    group.set(FREEZE, 0);
    until_counted("the vfork child after the thaw", counter);
    group.set("cgroup.kill", 1);
    sys::wait(child);
}

/// A group whose processes are frozen, one of which is stopped as well, says so
/// at any time until the thaw.
fn all_the_time() {
    const WHILE: Duration = Duration::from_millis(500);
    let [one, other] = shared::<2>();
    let group = Group::new("all-the-time", "");
    let children = [one, other].map(|counter| spawn_in(&group, move || count(counter)));
    until_counted("the first child", one);
    until_counted("the second child", other);
    kill(children[1], SIGSTOP);
    freeze(&group);
    let end = Instant::now() + WHILE;
    while Instant::now() < end {
        let events = group.read("cgroup.events");
        if !events.contains("frozen 1") {
            fail(format!("a frozen group says {events:?}"));
        }
    }
    group.set("cgroup.kill", 1);
    for child in children {
        sys::wait(child);
    }
}
