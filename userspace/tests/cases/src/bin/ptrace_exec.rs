// standalone: Executes a copy of itself.
//! What `execve` means for who may hold a thread: a program with privileges
//! of its own keeps none under a tracer without them, whichever side asked
//! for the tracing, and nobody gets to hold it or to see its memory by being
//! early. A thread that `execve` ends makes no call it stood before.

use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use cases::filter::{add_filter, no_new_privs, only, TRACE};
use cases::identity::{become_user, cap, capset, expect, install, must, CAP_CHOWN};
use cases::raw::{self, at, call, text, Sys};
use cases::supervise::{self, close, end_with_parent, pause, put_down, until};
use cases::{fail, sys, trace::*};

const PROGRAM: &str = "/tmp/ptrace-exec-setuid";
const USER: u32 = 1000;
const PR_SET_DUMPABLE: u64 = 4;
const AT_NULL: u64 = 0;
const AT_SECURE: u64 = 23;

/// Runs `path`, this program again, which then sleeps.
fn run(path: &str) -> i32 {
    let (program, argument) = (text(path), text("sleep"));
    let argv = [at(&program), at(&argument), 0];
    let envp = [0u64];
    let args = [at(&program), argv.as_ptr() as u64, envp.as_ptr() as u64];
    call(Sys::execve, args).unwrap_err()
}

fn become_dumpable_user() {
    become_user(USER, USER, &[]);
    must(call(Sys::prctl, [PR_SET_DUMPABLE, 1]), "PR_SET_DUMPABLE");
}

fn effective_user(pid: Pid) -> Option<u32> {
    status_field(pid, "Uid")?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

/// A tracer with every privilege does not lend them to a tracee that asked to
/// be traced: that could have anyone for its parent.
fn offered_to_a_privileged_tracer() {
    let pid = sys::spawn(|| {
        end_with_parent();
        become_user(USER, USER, &[]);
        must(ptrace(TRACEME, 0, 0, 0), "PTRACE_TRACEME");
        run(PROGRAM)
    });
    expect_next(pid, Event::Signal(SIGTRAP), "the new program");
    expect(
        effective_user(pid),
        Some(USER),
        "a tracee that offered itself",
    );
    put_down(pid);
}

/// Root that gave up capabilities does not get them back for a program under a
/// tracer that has no more than that.
fn held_by_a_lesser_root() {
    let tracer = sys::spawn(|| {
        let kept = cap(CAP_CHOWN);
        must(capset(kept, kept, 0), "capset");
        let pid = sys::spawn(|| {
            end_with_parent();
            must(ptrace(TRACEME, 0, 0, 0), "PTRACE_TRACEME");
            run("/proc/self/exe")
        });
        expect_next(pid, Event::Signal(SIGTRAP), "the new program");
        let sets = ["CapPrm", "CapEff"].map(|name| status_field(pid, name));
        let wanted = Some(format!("{kept:016x}"));
        expect(sets, [wanted.clone(), wanted], "a program of a lesser root");
        put_down(pid);
        0
    });
    expect(sys::exit_code(sys::wait(tracer)), Some(0), "the tracer");
}

/// A thread that is in `execve` of such a program is not anybody's to take
/// until that runs. Another thread, which the call has to wait for, holds it
/// there.
fn attached_meanwhile() {
    let tracer = sys::spawn(|| {
        become_dumpable_user();
        let pid = sys::spawn(|| {
            end_with_parent();
            thread::spawn(pause);
            until("a tracer holds the other thread", || {
                threads_of(own_tid()).iter().any(|&tid| tracer_of(tid) != 0)
            });
            run(PROGRAM)
        });
        until("the other thread runs", || threads_of(pid).len() == 2);
        let other = threads_of(pid).into_iter().find(|&tid| tid != pid);
        let other = other.expect("there are two");
        must(ptrace(SEIZE, other, 0, O_TRACEEXIT), "PTRACE_SEIZE");
        expect_next(other, Event::Event(EVENT_EXIT), "the other thread's end");
        let late = thread::spawn(move || ptrace(SEIZE, pid, 0, 0));
        thread::sleep(Duration::from_millis(50));
        go_on(other, 0);
        expect_next(other, Event::Exited(0), "the other thread's end");
        let late = late.join().expect("the attaching thread");
        expect(late, Err(raw::EPERM), "attaching in the midst of execve");
        until("the program runs", || effective_user(pid) == Some(0));
        expect(tracer_of(pid), 0, "the tracer of the program");
        let _ = kill(pid, sys::SIGKILL);
        0
    });
    expect(sys::exit_code(sys::wait(tracer)), Some(0), "the tracer");
}

fn threads_of(pid: Pid) -> Vec<Pid> {
    let entries = fs::read_dir(format!("/proc/{pid}/task"));
    let names = entries.into_iter().flatten().flatten();
    names
        .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
        .collect()
}

/// Whether the caller may read the auxiliary vector of `pid`, and that is of a
/// program with privileges.
fn shows_privileges(pid: Pid) -> Option<bool> {
    let bytes = fs::read(format!("/proc/{pid}/auxv")).ok()?;
    let words: Vec<u64> = bytes
        .as_chunks()
        .0
        .iter()
        .map(|word| u64::from_ne_bytes(*word))
        .collect();
    let mut pairs = words.as_chunks().0.iter();
    let [kind, value] = pairs.find(|[kind, _]| [AT_SECURE, AT_NULL].contains(kind))?;
    Some(*kind == AT_SECURE && *value != 0)
}

/// Where a process keeps a word to itself, and the word.
const PLACE: u64 = 0x1000_0000;
const WORD: u64 = 0x0005_ec2e_7000_0001;

fn reads_word(pid: Pid) -> Option<u64> {
    let mut word = 0u64;
    let local = [&raw mut word as u64, 8];
    let remote = [PLACE, 8];
    let (local, remote) = (local.as_ptr() as u64, remote.as_ptr() as u64);
    let read = call(Sys::process_vm_readv, [pid as u64, local, 1, remote, 1, 0]);
    read.ok().map(|_| std::hint::black_box(word))
}

/// Whoever may look into a process does not see the memory of a program with
/// privileges that it turns into at that moment.
fn looked_into_meanwhile() {
    let watched: &'static [AtomicU64; 1] = supervise::shared();
    let watcher = sys::spawn(|| {
        end_with_parent();
        become_dumpable_user();
        let watch = || loop {
            let pid = watched[0].load(Ordering::Relaxed) as Pid;
            if pid < 0 {
                return 0;
            }
            if pid > 0 && shows_privileges(pid) == Some(true) {
                return 1;
            }
            if pid > 0 && reads_word(pid) == Some(WORD) {
                return 2;
            }
        };
        let other = thread::spawn(watch);
        watch() | other.join().expect("the other thread")
    });
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(300) {
        let pid = sys::spawn(|| {
            become_user(USER, USER, &[]);
            must(call(Sys::prctl, [PR_SET_DUMPABLE, 0]), "PR_SET_DUMPABLE");
            // PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS
            let place = [PLACE, 4096, 3, 0x32, u64::MAX, 0];
            must(call(Sys::mmap, place), "mmap");
            // SAFETY: the page was just mapped.
            unsafe { (PLACE as *mut u64).write_volatile(WORD) };
            watched[0].store(own_tid() as u64, Ordering::Relaxed);
            run("/proc/self/exe")
        });
        until("the program runs", || {
            fs::read_to_string(format!("/proc/{pid}/cmdline"))
                .is_ok_and(|line| line.ends_with("sleep\0"))
        });
        put_down(pid);
        let pid = sys::spawn(|| {
            become_dumpable_user();
            watched[0].store(own_tid() as u64, Ordering::Relaxed);
            run(PROGRAM)
        });
        until("the program runs", || effective_user(pid) == Some(0));
        put_down(pid);
    }
    watched[0].store(u64::MAX, Ordering::Relaxed);
    let seen = sys::exit_code(sys::wait(watcher));
    expect(seen, Some(0), "the memory of a program with privileges");
}

fn is_write(pid: Pid) -> bool {
    let info = call_info(pid);
    info.op == 1 && info.number() as i64 == Sys::write.number()
}

/// Another thread runs a new program while one stands before a call, which
/// the tracer then leaves to its end.
fn calls_of_replaced_threads() {
    for by_filter in [false, true] {
        let (read, write) = sys::pipe_pair();
        let options = O_TRACESYSGOOD | O_TRACECLONE | O_TRACESECCOMP | O_TRACEEXEC;
        let pid = traced(options, move || {
            no_new_privs();
            thread::spawn(move || {
                if by_filter {
                    must(add_filter(0, &only(Sys::write, TRACE)), "a filter");
                }
                let _ = call(Sys::write, [write as u64, at(&text("x")), 1]);
            });
            raise(sys::SIGUSR1);
            run("/proc/self/exe")
        });
        go_on(pid, 0);
        expect_next(pid, Event::Event(EVENT_CLONE), "a new thread");
        let other = message(pid) as Pid;
        go_on(pid, 0);
        expect_next(pid, Event::Signal(sys::SIGUSR1), "the first thread");
        expect_next(other, Event::Signal(SIGSTOP), "the new thread");
        let request = if by_filter { CONT } else { SYSCALL };
        loop {
            must(ptrace(request, other, 0, 0), "going on");
            match next(other) {
                Event::Event(EVENT_SECCOMP) => break,
                Event::Syscall if is_write(other) => break,
                Event::Syscall => {}
                event => fail(format!("{event:?} before the call")),
            }
        }
        go_on(pid, 0);
        expect_next(other, Event::Exited(0), "the replaced thread");
        expect_next(pid, Event::Event(EVENT_EXEC), "the new program");
        let written = supervise::ready(read, supervise::POLLIN);
        expect(written, 0, "what the replaced thread wrote");
        put_down(pid);
        close(read);
        close(write);
    }
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("sleep") {
        pause();
    }
    install(PROGRAM, 0, 0, 0o4755);
    offered_to_a_privileged_tracer();
    held_by_a_lesser_root();
    attached_meanwhile();
    calls_of_replaced_threads();
    looked_into_meanwhile();
}
