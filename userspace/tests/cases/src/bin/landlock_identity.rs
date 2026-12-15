//! Landlock: a domain outlives a change of user, a user namespace and another
//! thread's `execve`.

use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::mpsc::channel;
use std::thread;

use cases::identity::{become_user, expect, must};
use cases::landlock::{errno, limited, path, read, restrict, tree, Rules, READ_FILE, SIGNAL};
use cases::namespaces::mount;
use cases::raw::{call, Sys, EACCES, EPERM};
use cases::supervise::{close, pause, put_down, shared, until};
use cases::{fail, sys};

const CLONE_NEWNS: u64 = 0x2_0000;
const CLONE_NEWUSER: u64 = 0x1000_0000;
const F_SETFD: u64 = 2;
const FD_CLOEXEC: u64 = 1;
const PROGRAM: &str = "/bin/busybox";

fn files() {
    expect(read("open/file"), Ok(9), "a file with a rule");
    expect(read("shut/file"), Err(EACCES), "a file without");
}

fn namespace() {
    become_user(1000, 1000, &[]);
    let rules = Rules::files(READ_FILE).beneath("open", READ_FILE);
    let early = restrict(rules.0.as_raw_fd(), 0);
    expect(
        early,
        Err(EPERM),
        "limits of a user who may gain privileges",
    );
    must(call(Sys::unshare, [CLONE_NEWUSER | CLONE_NEWNS]), "unshare");
    let root = restrict(rules.0.as_raw_fd(), 0);
    expect(root, Ok(0), "limits of the root of a namespace");
    files();
    let mounted = mount("tmpfs", &path("open"), "tmpfs", 0);
    expect(mounted, Err(EPERM), "a mount in the namespace");
}

/// What a process in the domain of one thread gets from `kill` and from the
/// name of the program, once the other thread or that one has run another:
/// the process goes on as the thread that called `execve`.
fn another_program(caller_confined: bool) -> [u64; 2] {
    let notes = shared::<3>();
    let process = sys::spawn(|| {
        // SAFETY: plain libc call.
        let process = unsafe { sys::getpid() };
        let (read, write) = sys::pipe_pair();
        let close_on_exec = [write as u64, F_SETFD, FD_CLOEXEC];
        must(call(Sys::fcntl, close_on_exec), "F_SETFD");
        let confine = move || {
            Rules::new(0, 0, SIGNAL).enforce();
            sys::spawn(|| {
                close(write);
                // The last writer goes when the program begins.
                let _ = sys::read_to_end(read);
                let code = |result: Result<(), i32>| result.err().unwrap_or(0) as u64;
                let killed = call(Sys::kill, [process as u64, 0]).map(|_| ());
                let name = fs::read_link(format!("/proc/{process}/exe")).map(|_| ());
                notes[0].store(code(killed), SeqCst);
                notes[1].store(code(errno(name)), SeqCst);
                notes[2].store(1, SeqCst);
                0
            });
        };
        let run = || -> i32 {
            let err = Command::new(PROGRAM).args(["sleep", "60"]).exec();
            fail(format!("{PROGRAM}: {err}"))
        };
        if caller_confined {
            thread::spawn(move || {
                confine();
                run()
            });
        } else {
            // A thread has the limits that its maker had.
            let (tell, told) = channel::<()>();
            thread::spawn(move || {
                let _ = told.recv();
                run()
            });
            confine();
            let _ = tell.send(());
        }
        pause()
    });
    until("the program ran", || notes[2].load(SeqCst) == 1);
    put_down(process);
    [notes[0].load(SeqCst), notes[1].load(SeqCst)]
}

fn main() {
    tree(&["open/file", "shut/file"]);
    limited("another user", || {
        Rules::files(READ_FILE).beneath("open", READ_FILE).enforce();
        become_user(1000, 1000, &[]);
        files();
    });
    limited("a user namespace", namespace);
    let confined = another_program(true);
    expect(confined, [0, 0], "a program that a confined thread ran");
    let free = another_program(false);
    let refused = [EPERM as u64, EACCES as u64];
    expect(free, refused, "a program that a free thread ran");
}
