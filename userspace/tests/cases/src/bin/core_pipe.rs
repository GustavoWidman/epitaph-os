// standalone: Executes a copy of itself.
//! Core dumps that go to a program, as `core_pattern` with a `|` asks for:
//! what the program is, what it gets, and how the process waits for it.

use std::ffi::c_int;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use cases::corefile::*;
use cases::identity::{expect, install, must};
use cases::memory::{Region, MAP_PRIVATE};
use cases::raw::{call, Sys};
use cases::supervise::until;
use cases::trace::{kill, raise, state_of, status_field, task_flags};
use cases::{fail, sys};

const PF_DUMPCORE: u32 = 0x200;
const PIPE_LIMIT: &str = "/proc/sys/kernel/core_pipe_limit";
const PROGRAM: &str = "/tmp/core-pipe-program";
const CORE: &str = "/tmp/core-pipe.core";
const FACTS: &str = "/tmp/core-pipe.facts";
const DONE: &str = "/tmp/core-pipe.done";
const GO: &str = "/tmp/core-pipe.go";
/// More than a pipe holds.
const PAGES: usize = 100;

fn there(path: &str) -> bool {
    Path::new(path).exists()
}

/// Puts a file there in one go.
fn leave(path: &str, data: &[u8]) {
    let draft = format!("{path}.draft");
    fs::write(&draft, data).unwrap();
    fs::rename(draft, path).unwrap();
}

fn clean() {
    for path in [CORE, FACTS, DONE, GO] {
        let _ = fs::remove_file(path);
    }
}

/// What the program does that `core_pattern` names.
fn program(task: &str, arguments: &[String]) {
    let wait_for_go = || {
        let start = Instant::now();
        while !there(GO) && start.elapsed() < Duration::from_secs(5) {
            thread::sleep(Duration::from_millis(1));
        }
    };
    match task {
        "collect" => {
            let pid: i32 = arguments[0].parse().unwrap();
            let mut core = Vec::new();
            std::io::stdin().read_to_end(&mut core).unwrap();
            let link = |path: String| fs::read_link(path).map(|path| path.display().to_string());
            let limits = fs::read_to_string("/proc/self/limits").unwrap();
            let limit = limits.lines().find(|line| line.starts_with("Max core"));
            let environment: Vec<_> = std::env::vars()
                .map(|(name, value)| format!("{name}={value}"))
                .collect();
            let facts = [
                arguments.join("|"),
                environment.join(" "),
                link("/proc/self/cwd".to_owned()).unwrap(),
                status_field(sys_pid(), "Uid").unwrap().replace('\t', " "),
                status_field(sys_pid(), "PPid").unwrap(),
                limit.unwrap().split_whitespace().nth(4).unwrap().to_owned(),
                fs::read_dir("/proc/self/fd").unwrap().count().to_string(),
                // None of these is there once the process is gone.
                link(format!("/proc/{pid}/exe")).unwrap_or_default(),
                status_field(pid, "CoreDumping").unwrap_or_default(),
            ];
            leave(CORE, &core);
            leave(FACTS, facts.join("\n").as_bytes());
            thread::sleep(Duration::from_millis(30));
            leave(DONE, b"");
        }
        "identity" => {
            let pid = &arguments[0];
            let tid = &arguments[1];
            // Follow the same path as systemd-coredumpd when it receives
            // the dump on a socket rather than getting %I in argv.
            let mut writers = Vec::new();
            for task in fs::read_dir(format!("/proc/{pid}/task")).unwrap() {
                let dir = task.unwrap().path();
                if task_flags(dir.join("stat").to_str().unwrap()) & PF_DUMPCORE != 0 {
                    writers.push(dir.file_name().unwrap().to_str().unwrap().to_owned());
                }
            }
            assert_eq!(writers, std::slice::from_ref(tid));
            const PIDFD_THREAD: u64 = 0x80;
            cases::supervise::pidfd_open(tid.parse().unwrap(), PIDFD_THREAD).unwrap();
            let mut core = Vec::new();
            std::io::stdin().read_to_end(&mut core).unwrap();
            let core = CoreFile::parse(core);
            assert_eq!(core.note(NT_PRSTATUS).tid().to_string(), *tid);
            leave(FACTS, arguments.join("|").as_bytes());
        }
        "threads" => {
            let (pid, tid) = (&arguments[0], &arguments[1]);
            assert_ne!(pid, tid);
            let dumping =
                |id: &str| task_flags(&format!("/proc/{pid}/task/{id}/stat")) & PF_DUMPCORE != 0;
            leave(FACTS, &[dumping(pid) as u8, dumping(tid) as u8]);
            std::io::copy(&mut std::io::stdin(), &mut std::io::sink()).unwrap();
        }
        "pidfd" => {
            assert_eq!(arguments[0], "3");
            let mut info = [0u64; 11];
            for size in [72u64, 80, 88] {
                info[0] = 16;
                let cmd = 0xc000_ff0b | (size << 16);
                call(Sys::ioctl, [3, cmd, info.as_mut_ptr() as u64]).unwrap();
                assert_eq!(info[0], if size < 80 { 87 } else { 215 });
                assert_eq!(info[2] as u32, arguments[1].parse::<u32>().unwrap());
                assert_eq!(info[8], 5 | ((SIGABRT as u64) << 32));
                assert_eq!(info[9], 0); // kill sends SI_USER.
            }
            std::io::copy(&mut std::io::stdin(), &mut std::io::sink()).unwrap();
            leave(DONE, b"pidfd");
        }
        "ignore" => {}
        "hold" => {
            leave(FACTS, b"");
            wait_for_go();
        }
        "wait" => {
            std::io::copy(&mut std::io::stdin(), &mut std::io::sink()).unwrap();
            leave(FACTS, b"");
            wait_for_go();
        }
        _ => leave(DONE, b"what is this?"),
    }
}

fn sys_pid() -> sys::Pid {
    // SAFETY: plain libc call.
    unsafe { sys::getpid() }
}

fn abort() -> sys::Pid {
    sys::spawn(|| {
        // The limit is about files.
        limit(0);
        let memory = Region::anonymous(PAGES, MAP_PRIVATE);
        memory.number();
        end_by(SIGABRT)
    })
}

fn name_self(name: &str) {
    const PR_SET_NAME: u64 = 15;
    let name = cases::raw::text(name);
    must(
        call(Sys::prctl, [PR_SET_NAME, cases::raw::at(&name)]),
        "PR_SET_NAME",
    );
}

/// What the program finds, and that the process is there for it to look into
/// if there is a limit.
fn collects(limit: u32) {
    clean();
    set(PIPE_LIMIT, &limit.to_string());
    set(PATTERN, &format!("|{PROGRAM} collect %p  %s,%u %e %c %%"));
    let pid = sys::spawn(|| {
        cases::corefile::limit(0);
        name_self("two words");
        let memory = Region::anonymous(PAGES, MAP_PRIVATE);
        memory.number();
        end_by(SIGABRT)
    });
    expect(sys::wait(pid), SIGABRT | DUMPED, "a core dump to a program");
    if limit != 0 {
        expect(there(DONE), true, "the program is done when the process is");
    }
    until("the program ends", || there(DONE));
    let facts = fs::read_to_string(FACTS).unwrap();
    let facts: Vec<_> = facts.lines().collect();
    let own = fs::read_link("/proc/self/exe").unwrap();
    let arguments = format!("{pid}|6,0|two words|0|%");
    let want = [
        arguments.as_str(),
        // No environment.
        "",
        "/",
        "0 0 0 0",
        "0",
        "1",
        // Standard input, the two that Rust opens if there are none, and the
        // directory being read.
        "4",
    ];
    for (index, want) in want.iter().enumerate() {
        if index == 4 {
            // On Linux a thread of the kernel starts it, whose pid is not 0.
            continue;
        }
        expect(&facts[index], want, &format!("fact {index} of {facts:?}"));
    }
    if limit != 0 {
        expect(
            facts[7..].to_vec(),
            vec![own.to_str().unwrap(), "1"],
            "the process",
        );
    }
    let core = CoreFile::open(CORE);
    expect(
        core.note(NT_PRSTATUS).tid(),
        pid,
        "the process in the core dump",
    );
    let last = core
        .segments
        .iter()
        .map(|segment| segment.offset + segment.in_file)
        .max();
    expect(
        core.data.len() as u64,
        last.unwrap(),
        "the size of the core dump",
    );
}

/// What becomes of a process whose core dump nobody takes.
fn refused() {
    clean();
    set(PATTERN, "|/tmp/no-such-program %p");
    expect(sys::wait(abort()), SIGABRT, "with no such program");
    set(PATTERN, "|");
    expect(sys::wait(abort()), SIGABRT, "with no program");
    set(PATTERN, &format!("|{PROGRAM} ignore"));
    expect(
        sys::wait(abort()),
        SIGABRT | DUMPED,
        "with one that does not read",
    );
    set(PATTERN, &format!("|{PROGRAM} collect %p"));
    let pid = sys::spawn(|| {
        limit(1);
        end_by(SIGABRT)
    });
    expect(
        sys::wait(pid),
        SIGABRT,
        "with the limit that such programs have",
    );
}

/// Waits for the end of `pid`, which must come without help.
fn ends(pid: sys::Pid, what: &str) -> c_int {
    let mut status = 0;
    // SAFETY: the status is a local.
    until(what, || unsafe {
        sys::waitpid(pid, &raw mut status, sys::WNOHANG) == pid
    });
    status
}

/// One program at a time, and `SIGKILL` for a process that waits for it.
fn limited() {
    set(PIPE_LIMIT, "1");
    for task in ["hold", "wait"] {
        clean();
        set(PATTERN, &format!("|{PROGRAM} {task}"));
        let first = abort();
        until("the program runs", || there(FACTS));
        expect(ends(abort(), "the second"), SIGABRT, "one over the limit");
        // Other signals do nothing to it.
        must(kill(first, sys::SIGTERM), "SIGTERM");
        must(kill(first, sys::SIGSEGV), "SIGSEGV");
        thread::sleep(Duration::from_millis(20));
        let mut status = 0;
        // SAFETY: the status is a local.
        let gone = unsafe { sys::waitpid(first, &raw mut status, sys::WNOHANG) };
        expect(gone, 0, "the process that dumps core ends");
        must(kill(first, sys::SIGKILL), "SIGKILL");
        let status = ends(first, "the first");
        expect(status, sys::SIGKILL, "a core dump cut short");
        leave(GO, b"");
        // The place is free again.
        clean();
    }
    set(PATTERN, &format!("|{PROGRAM} ignore"));
    until("the place is free", || {
        sys::wait(abort()) == SIGABRT | DUMPED
    });
}

/// Compare the helper arguments with the IDs recorded by the task
/// itself, both for a leader and for a worker of the same process.
fn identity(worker: bool) {
    clean();
    set(
        PATTERN,
        &format!("|{PROGRAM} identity %P %I %p %i %u %g %s %c %d %F %e host=%h %t"),
    );
    let before = std::time::SystemTime::now();
    let pid = sys::spawn(|| {
        limit(0);
        let crash = || {
            name_self("dump-writer");
            let tid = call(Sys::gettid, []).unwrap();
            leave(DONE, tid.to_string().as_bytes());
            raise(SIGABRT);
        };
        if worker {
            thread::spawn(crash).join().unwrap();
        } else {
            crash();
        }
        1
    });
    assert_eq!(sys::wait(pid), SIGABRT | DUMPED);
    let tid: i32 = get(DONE).parse().unwrap();
    assert_eq!(tid != pid, worker);
    let host = get("/proc/sys/kernel/hostname");
    let facts = get(FACTS);
    let (fields, stamp) = facts.rsplit_once('|').unwrap();
    assert_eq!(
        fields,
        format!("{pid}|{tid}|{pid}|{tid}|0|0|6|0|1|3|dump-writer|host={host}")
    );
    let seconds =
        |t: std::time::SystemTime| t.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    assert!(
        (seconds(before)..=seconds(std::time::SystemTime::now())).contains(&stamp.parse().unwrap())
    );
}

fn main() {
    let arguments: Vec<_> = std::env::args().collect();
    if arguments.len() > 1 {
        return program(&arguments[1], &arguments[2..]);
    }
    let pattern = get(PATTERN);
    let limit = get(PIPE_LIMIT);
    install(PROGRAM, 0, 0, 0o755);
    clean();
    set(PIPE_LIMIT, "1");
    set(PATTERN, &format!("|{PROGRAM} pidfd %F %P"));
    let pid = abort();
    until("the dump ends", || state_of(pid) == 'Z');
    assert_ne!(task_flags(&format!("/proc/{pid}/stat")) & PF_DUMPCORE, 0);
    assert_eq!(sys::wait(pid), SIGABRT | DUMPED);
    assert_eq!(fs::read(DONE).unwrap(), b"pidfd");
    set(PATTERN, &format!("|{PROGRAM} threads %P %I"));
    let pid = sys::spawn(|| {
        thread::spawn(|| raise(SIGABRT)).join().unwrap();
        1
    });
    assert_eq!(sys::wait(pid), SIGABRT | DUMPED);
    expect(fs::read(FACTS).unwrap(), vec![0, 1], "PF_DUMPCORE");
    identity(false);
    identity(true);
    collects(0);
    collects(4);
    refused();
    limited();
    if there(DONE) {
        fail(format!("a program ran for {:?}", fs::read_to_string(DONE)));
    }
    set(PATTERN, &pattern);
    set(PIPE_LIMIT, &limit);
    clean();
    let _ = fs::remove_file(PROGRAM);
}
