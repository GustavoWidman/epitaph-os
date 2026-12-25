//! Groups given to an ordinary user: who owns a group's files decides what
//! becomes of it, and a process moves only between groups whose nearest
//! common one the mover may write to.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{chown, MetadataExt};

use cases::groups::{spawn_in, Group};
use cases::identity::{become_user, expect, isolated};
use cases::raw::*;
use cases::supervise::*;
use cases::turns::is_epitaph;
use cases::{fail, sys};

const USER: u32 = 1000;

fn main() {
    let first = Group::new("delegated", "+pids");
    let second = Group::new("delegated-too", "+pids");
    for group in [&first, &second] {
        for file in [
            "",
            "cgroup.procs",
            "cgroup.threads",
            "cgroup.subtree_control",
        ] {
            chown(group.at(file), Some(USER), Some(USER)).unwrap_or_else(|err| fail(err));
        }
    }
    let inside = spawn_in(&first, pause);
    let outside = sleeper();
    let opened = fs::OpenOptions::new()
        .write(true)
        .open(first.at("cgroup.procs"))
        .unwrap_or_else(|err| fail(err));
    isolated(|| {
        become_user(USER, USER, &[]);
        manage(&first, &second, inside, outside);
    });
    expect(second.processes(), vec![], "processes in the second group");

    // Who opened the file is who writes to it.
    isolated(|| {
        become_user(USER, USER, &[]);
        let what = "a move through a file root opened";
        // Linux removes a group whose last process is still on its way out, and
        // the one above takes nobody in until that process is gone.
        let may_be_busy = !is_epitaph();
        until(what, || {
            let written = (&opened).write_all(format!("{outside}").as_bytes());
            let error = written.err().and_then(|err| err.raw_os_error());
            if may_be_busy && error == Some(EBUSY) {
                return false;
            }
            expect(error, None, what);
            true
        });
    });
    expect(first.processes(), vec![outside], "who that moved");
    put_down(inside);
    put_down(outside);
}

/// What the user does with the groups it was given, `first` and `second`.
fn manage(first: &Group, second: &Group, inside: sys::Pid, outside: sys::Pid) {
    let (a, b) = (first.below("a"), first.below("b"));
    let owner = |group: &Group, file: &str| {
        let metadata = fs::metadata(group.at(file)).unwrap_or_else(|err| fail(err));
        (metadata.uid(), metadata.gid())
    };
    for file in ["", "cgroup.procs", "cgroup.freeze"] {
        expect(owner(&a, file), (USER, USER), "the owner of a user's group");
    }
    // What says how much the user gets is not for the user to change.
    expect(first.write("pids.max", 5), Err(EACCES), "pids.max");
    expect(
        first.write("cgroup.freeze", 1),
        Err(EACCES),
        "cgroup.freeze",
    );
    expect(first.write("cgroup.kill", 1), Err(EACCES), "cgroup.kill");

    // Within its group it moves what it likes, whoever's process that is.
    a.set("cgroup.procs", inside);
    b.set("cgroup.procs", inside);
    expect(b.processes(), vec![inside], "who the user moved");
    first.set("cgroup.subtree_control", "+pids");
    expect(
        owner(&a, "pids.max"),
        (USER, USER),
        "the owner of pids.max below",
    );
    b.set("pids.max", 7);

    // Nothing leaves or enters, not even the user's own process, nor does
    // one go from one of its groups to the other.
    let own = std::process::id() as i32;
    expect(
        a.write("cgroup.procs", outside),
        Err(EACCES),
        "bringing one in",
    );
    expect(a.write("cgroup.procs", own), Err(EACCES), "entering");
    expect(
        second.write("cgroup.procs", inside),
        Err(EACCES),
        "moving across",
    );
    let root = Group::root();
    expect(
        root.write("cgroup.procs", inside),
        Err(EACCES),
        "letting one out",
    );
    expect(
        a.write("cgroup.procs", 4_000_000),
        Err(ESRCH),
        "moving nobody",
    );
    let made = fs::create_dir(root.at("mine")).err();
    let errno = made.and_then(|err| err.raw_os_error());
    expect(errno, Some(EACCES), "a group in the root");

    // A fork goes by the same rule.
    let directory = a.open();
    let args = CloneArgs {
        flags: CLONE_INTO_CGROUP,
        cgroup: std::os::fd::AsRawFd::as_raw_fd(&directory) as u64,
        ..CloneArgs::fork()
    };
    expect(clone3(&args, || 0), Err(EACCES), "a fork from outside");
}
