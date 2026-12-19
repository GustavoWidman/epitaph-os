//! What `/proc` shows of a process to those that watch it: each thread in
//! the task directory with its own name, state and counters, the call that
//! a thread sleeps in, the children, the limits and the rest of what a
//! debugger reads.

use std::ffi::{c_int, c_ulong};
use std::fs;
use std::sync::atomic::{AtomicI32, Ordering};
use std::thread;
use std::time::Duration;

use cases::identity::{expect, must};
use cases::raw::{self, call, Sys};
use cases::supervise::{close, pause, put_down, sleeper, until};
use cases::{fail, sys, trace::*};

const PF_FORKNOEXEC: u32 = 0x40;
const PF_RANDOMIZE: u32 = 0x0040_0000;

fn read(path: &str) -> String {
    match fs::read(path) {
        Ok(data) => String::from_utf8_lossy(&data).into_owned(),
        Err(err) => fail(format!("{path}: {err}")),
    }
}

fn list(path: &str) -> Vec<Pid> {
    let entries = fs::read_dir(path).unwrap_or_else(|err| fail(format!("{path}: {err}")));
    let mut tids: Vec<_> = entries
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
        .collect();
    tids.sort();
    tids
}

/// Field `n` of a `stat` line, as the manual counts them from 1.
fn stat(path: &str, n: usize) -> String {
    let line = read(path);
    let Some((head, tail)) = line.rsplit_once(") ") else {
        fail(format!("{path} holds {line:?}"));
    };
    match n {
        1 | 2 => head.to_owned(),
        _ => tail.split(' ').nth(n - 3).unwrap_or("").trim().to_owned(),
    }
}

/// A thread with a name, which waits until it is told to go.
fn named(name: &'static str, go: &'static AtomicI32) -> (thread::JoinHandle<()>, Pid) {
    static TID: AtomicI32 = AtomicI32::new(0);
    TID.store(0, Ordering::SeqCst);
    let builder = thread::Builder::new().name(name.to_owned());
    let handle = builder.spawn(move || {
        TID.store(own_tid(), Ordering::SeqCst);
        while go.load(Ordering::SeqCst) == 0 {
            thread::sleep(Duration::from_millis(1));
        }
    });
    let handle = handle.unwrap_or_else(|err| fail(format!("a thread: {err}")));
    until("the thread starts", || TID.load(Ordering::SeqCst) != 0);
    (handle, TID.load(Ordering::SeqCst))
}

/// Field 22 counts ticks of the boot clock at the creation of the task.
fn ticks() -> u64 {
    const CLOCK_BOOTTIME: i32 = 7;
    const USER_HZ: u64 = 100;
    cases::cputime::clock(CLOCK_BOOTTIME).as_nanos() as u64 / (1_000_000_000 / USER_HZ)
}

fn started(pid: Pid) -> u64 {
    const STARTTIME: usize = 22;
    must(
        stat(&format!("/proc/{pid}/stat"), STARTTIME).parse(),
        "start time",
    )
}

fn threads() {
    static GO: AtomicI32 = AtomicI32::new(0);
    let pid = own_tid();
    expect(list("/proc/self/task"), vec![pid], "one thread");
    let leader = started(pid);
    until("another tick", || ticks() > leader);
    let before = ticks();
    let (first, one) = named("one", &GO);
    assert!((before..=ticks()).contains(&started(one)));
    expect(started(pid), leader, "the first thread's start");
    let (second, two) = named("two", &GO);
    let mut all = vec![pid, one, two];
    all.sort();
    expect(list("/proc/self/task"), all.clone(), "three threads");
    for (tid, name) in [(one, "one"), (two, "two"), (pid, "proc_tasks")] {
        let task = format!("/proc/{pid}/task/{tid}");
        expect(read(&format!("{task}/comm")), format!("{name}\n"), "comm");
        let head = format!("{tid} ({name}");
        expect(stat(&format!("{task}/stat"), 1), head, "stat");
        let flags = task_flags(&format!("{task}/stat"));
        assert_eq!(flags & PF_FORKNOEXEC != 0, tid != pid);
        assert_ne!(flags & PF_RANDOMIZE, 0);
        let status = read(&format!("{task}/status"));
        for line in [
            format!("Name:\t{name}"),
            format!("Tgid:\t{pid}"),
            format!("Pid:\t{tid}"),
            "Threads:\t3".to_owned(),
            "TracerPid:\t0".to_owned(),
        ] {
            if !status.lines().any(|other| other == line) {
                fail(format!("no {line:?} in {status}"));
            }
        }
        // A thread can be looked up as a process, though none is listed.
        let comm = read(&format!("/proc/{tid}/comm"));
        expect(comm, format!("{name}\n"), "comm by the thread id alone");
        expect(list(&format!("/proc/{tid}/task")), all.clone(), "its task");
    }
    expect(list("/proc").contains(&one), false, "a thread in /proc");
    expect(stat("/proc/self/stat", 20), "3".to_owned(), "num_threads");
    let other = format!("/proc/self/task/{}", sleepers_child());
    expect(
        fs::metadata(other).is_err(),
        true,
        "no thread of this process",
    );

    // A process may name its threads.
    let comm = format!("/proc/self/task/{one}/comm");
    must(fs::write(&comm, "another").map_err(|_| 0), "writing comm");
    expect(read(&comm), "another\n".to_owned(), "a new name");

    GO.store(1, Ordering::SeqCst);
    let _ = (first.join(), second.join());
    until("the threads are gone", || list("/proc/self/task") == [pid]);
}

/// The pid of a process that is gone.
fn sleepers_child() -> Pid {
    let pid = sleeper();
    put_down(pid);
    pid
}

fn states() {
    let before = ticks();
    let pid = sleeper();
    let flags = task_flags(&format!("/proc/{pid}/stat"));
    assert_ne!(flags & PF_FORKNOEXEC, 0);
    assert_ne!(flags & PF_RANDOMIZE, 0);
    let start = started(pid);
    assert!((before..=ticks()).contains(&start));
    let state = || stat(&format!("/proc/{pid}/stat"), 3);
    until("it sleeps", || state() == "S");
    must(kill(pid, SIGSTOP), "kill");
    until("it stops", || state() == "T");
    expect(
        status_field(pid, "State"),
        Some("T (stopped)".to_owned()),
        "the state",
    );
    must(ptrace(SEIZE, pid, 0, 0), "PTRACE_SEIZE");
    until("it stands", || state() == "t");
    expect(
        status_field(pid, "State"),
        Some("t (tracing stop)".to_owned()),
        "the state",
    );
    expect(tracer_of(pid), own_tid(), "TracerPid");
    must(kill(pid, sys::SIGKILL), "kill");
    until("it ends", || state() == "Z");
    expect(
        status_field(pid, "State"),
        Some("Z (zombie)".to_owned()),
        "the state",
    );
    expect(started(pid), start, "the zombie's start");
    expect_next(pid, Event::Killed(sys::SIGKILL, false), "its end");
}

/// The first thread may end before others, which go on.
fn first_thread_gone() {
    let pid = sys::spawn(|| {
        cases::supervise::end_with_parent();
        thread::spawn(pause);
        let _ = call(Sys::exit, [0]);
        0
    });
    until("the first thread ends", || state_of(pid) == 'Z');
    let tids = list(&format!("/proc/{pid}/task"));
    expect(tids.len(), 2, "its threads");
    for tid in tids {
        let want = if tid == pid { "Z" } else { "S" };
        let path = format!("/proc/{pid}/task/{tid}/stat");
        until("the threads sleep", || stat(&path, 3) == want);
    }
    put_down(pid);
}

/// The call that a thread sleeps in, with its arguments.
fn calls() {
    let (read_end, write_end) = sys::pipe_pair();
    let pid = sys::spawn(|| {
        cases::supervise::end_with_parent();
        let mut byte = [0u8; 3];
        // SAFETY: the buffer has room for the bytes.
        unsafe { sys::read(read_end, byte.as_mut_ptr().cast(), 3) };
        pause()
    });
    let shown = || read(&format!("/proc/{pid}/syscall"));
    until("it reads", || {
        shown().starts_with(&format!("{} ", Sys::read.number()))
    });
    let line = shown();
    let fields: Vec<_> = line.split_whitespace().collect();
    expect(fields.len(), 9, "fields");
    expect(fields[1], &*format!("{read_end:#x}"), "the descriptor");
    expect(fields[3], "0x3", "the length");
    expect(
        read(&format!("/proc/{pid}/wchan")).is_empty(),
        false,
        "wchan",
    );
    must(ptrace(SEIZE, pid, 0, 0), "PTRACE_SEIZE");
    must(ptrace(INTERRUPT, pid, 0, 0), "PTRACE_INTERRUPT");
    expect_next(pid, Event::Event(EVENT_STOP), "an interrupt");
    let registers = Registers::of(pid);
    let line = shown();
    let fields: Vec<_> = line.split_whitespace().collect();
    let last = (fields[fields.len() - 2], fields[fields.len() - 1]);
    let want = (
        format!("{:#x}", registers.sp()),
        format!("{:#x}", registers.pc()),
    );
    expect(last, (&*want.0, &*want.1), "the stack and the program");
    put_down(pid);
    let own = format!("{} ", Sys::read.number());
    let shown = read("/proc/self/syscall");
    expect(shown.starts_with(&own), true, "the call that reads this");
    close(read_end);
    close(write_end);
}

fn children() {
    let own = own_tid();
    let path = format!("/proc/{own}/task/{own}/children");
    expect(read(&path), String::new(), "no children");
    let (one, two) = (sleeper(), sleeper());
    expect(read(&path), format!("{one} {two} "), "two children");
    let by_thread = thread::spawn(|| {
        let child = sleeper();
        let tid = own_tid();
        let shown = read(&format!("/proc/self/task/{tid}/children"));
        (child, shown)
    });
    let Ok((child, shown)) = by_thread.join() else {
        fail("the thread failed");
    };
    expect(shown, format!("{child} "), "the child of a thread");
    for pid in [one, two, child] {
        put_down(pid);
    }
}

extern "C" {
    fn getauxval(kind: c_ulong) -> c_ulong;
}

/// The vector that the kernel passed to the program.
fn auxiliary() {
    let data = fs::read("/proc/self/auxv").unwrap_or_default();
    let words: Vec<_> = data
        .as_chunks()
        .0
        .iter()
        .map(|word| u64::from_ne_bytes(*word))
        .collect();
    let find = |kind: u64| {
        let mut pairs = words.as_chunks::<2>().0.iter();
        pairs.find(|pair| pair[0] == kind).map(|pair| pair[1])
    };
    // AT_PHDR, AT_PAGESZ, AT_ENTRY, AT_RANDOM and AT_SYSINFO_EHDR.
    for kind in [3, 6, 9, 25, 33] {
        // SAFETY: plain libc call.
        let value = unsafe { getauxval(kind) };
        expect(find(kind), Some(value), "an entry of auxv");
    }
    expect(find(0), Some(0), "the end of auxv");
}

fn limits() {
    let pid = sys::spawn(|| {
        let limit = [1234u64, 5678];
        let args = [0, 7, limit.as_ptr() as u64, 0];
        must(call(Sys::prlimit64, args), "prlimit64");
        pause()
    });
    until("it sleeps", || state_of(pid) == 'S');
    let shown = read(&format!("/proc/{pid}/limits"));
    let mut lines = shown.lines();
    expect(
        lines.next().map(str::trim_end),
        Some("Limit                     Soft Limit           Hard Limit           Units"),
        "the heading",
    );
    expect(
        lines
            .find(|line| line.starts_with("Max open files"))
            .map(str::trim_end),
        Some("Max open files            1234                 5678                 files"),
        "the limit of open files",
    );
    put_down(pid);
}

fn personality() {
    expect(read("/proc/self/personality"), "00000000\n".to_owned(), "");
    let pid = sys::spawn(|| {
        // ADDR_NO_RANDOMIZE, which debuggers set.
        must(call(Sys::personality, [0x0004_0000]), "personality");
        let shown = read("/proc/self/personality");
        c_int::from(shown != "00040000\n" || call(Sys::personality, [u64::MAX]) != Ok(0x0004_0000))
    });
    expect(sys::exit_code(sys::wait(pid)), Some(0), "a personality");
}

/// What the process read and wrote, by all its threads.
fn counters() {
    let counter = |path: &str, name: &str| -> u64 {
        let text = read(path);
        let line = text.lines().find_map(|line| line.strip_prefix(name));
        let value = line.and_then(|line| line.strip_prefix(": ")?.parse().ok());
        value.unwrap_or_else(|| fail(format!("no {name} in {text}")))
    };
    let (read_end, write_end) = sys::pipe_pair();
    let names = ["wchar", "syscw"];
    let before = names.map(|name| counter("/proc/self/io", name));
    let transfer = move || {
        let mut data = [0u8; 100];
        for _ in 0..3 {
            let _ = sys::write_all(write_end, &data);
            // SAFETY: the buffer has room for the bytes.
            unsafe { sys::read(read_end, data.as_mut_ptr().cast(), 100) };
        }
    };
    transfer();
    let _ = thread::spawn(transfer).join();
    let after = names.map(|name| counter("/proc/self/io", name));
    expect(after[0] - before[0], 600, "bytes written");
    expect(after[1] - before[1], 6, "calls that wrote");
    expect(counter("/proc/self/io", "rchar") >= 600, true, "bytes read");
    let own = format!("/proc/self/task/{}/io", own_tid());
    let theirs = counter("/proc/self/io", "wchar") - counter(&own, "wchar");
    expect(theirs >= 300, true, "bytes written by the other thread");
    close(read_end);
    close(write_end);
}

/// Others see only what they could trace.
fn private() {
    let pid = sleeper();
    for file in ["syscall", "auxv", "io", "personality", "mem"] {
        let path = format!("/proc/{pid}/{file}");
        expect(fs::read(&path).is_ok() || file == "mem", true, &path);
        let child = sys::spawn(|| {
            cases::identity::become_user(1000, 1000, &[]);
            let refused = fs::read(&path).map_err(|err| err.raw_os_error());
            let allowed = [Err(Some(raw::EACCES)), Err(Some(raw::EPERM))];
            c_int::from(!allowed.contains(&refused.map(drop)))
        });
        expect(sys::exit_code(sys::wait(child)), Some(0), &path);
    }
    put_down(pid);
}

fn main() {
    threads();
    states();
    first_thread_gone();
    calls();
    children();
    auxiliary();
    limits();
    personality();
    counters();
    private();
}
