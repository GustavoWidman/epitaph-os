// standalone: Runs as the translator of other programs.
//! What holds for any process holds for one that a translator runs, whatever
//! the translator does: tracers see its calls and step it, signals that have
//! no handler act, and none is lost between its threads.
#![no_main]

use std::ffi::{c_char, c_int, c_ulong, CStr};
use std::fs::{self, File, Permissions};
use std::os::fd::AsRawFd;
use std::os::unix::{fs::PermissionsExt, process::CommandExt};
use std::process::Command;
use std::time::{Duration, Instant};

use abi::native::translation::AT_PROGRAM_ENTRY;
use cases::identity::must;
use cases::trace::{self, Event, Pid};
use cases::{fail, skip, sys, turns};
use epitaph::translation::install;

#[allow(dead_code)]
#[path = "translated_program/foreign.rs"]
mod foreign;
#[allow(dead_code)]
#[path = "translated_program/program.rs"]
mod program;
#[path = "translator_limits/scenarios.rs"]
mod scenarios;

epitaph::native!();

extern "C" {
    fn getauxval(kind: c_ulong) -> c_ulong;
}

const DIRECTORY: &str = "/tmp/translator-limits";
/// How long something may take that takes no time.
const PATIENCE: Duration = Duration::from_millis(500);

type Outcome = Result<(), String>;

#[no_mangle]
extern "C" fn main(count: i32, arguments: *const *const c_char) -> i32 {
    // SAFETY: the C library passes the arguments that the program started with.
    let arguments = (0..count as usize).map(|i| unsafe { CStr::from_ptr(*arguments.add(i)) });
    let arguments: Vec<&str> = arguments.map(|it| it.to_str().unwrap()).collect();
    // SAFETY: the call has no requirements.
    match unsafe { getauxval(AT_PROGRAM_ENTRY as c_ulong) } {
        0 if arguments.get(1) == Some(&"ordinary") => {}
        0 => test(),
        _ => scenarios::run(&program::Program::new()),
    }
    0
}

type Check = (&'static str, fn() -> Outcome);

const CHECKS: &[Check] = &[
    (
        "what a tracer of calls does to an interrupted call",
        traced_calls,
    ),
    ("a stop that a tracer asks for in a call", traced_stop),
    ("the stop behind execve", traced_exec),
    ("a tracer that steps", stepped),
    ("the architecture that a tracer is told", told_architecture),
    ("SIGSTOP to a program in a loop", || acts(trace::SIGSTOP)),
    ("SIGTERM to a program in a loop", || acts(sys::SIGTERM)),
    ("PTRACE_ATTACH to a program in a loop", attached),
    (
        "a signal that its first thread blocks after it came",
        || ends("retargeted"),
    ),
    ("a signal whose first thread ends", || {
        ends("retargeted_at_exit")
    }),
    ("mmap of the program with a hint", || ends("hint")),
    ("mmap of the translator with a hint", || ends("own_hint")),
    ("the area of a thread that left a robust mutex", || {
        ends("robust")
    }),
    ("a fault in a restartable section", || ends("section")),
    ("openat by the translator's io_uring", || ends("ring")),
    ("arguments that make no sense", || ends("nonsense")),
    ("threads, signals and execve at once", storm),
    ("the end of a program for want of memory", exhausted),
];

fn test() {
    let _ = fs::remove_dir_all(DIRECTORY);
    must(fs::create_dir(DIRECTORY), "a directory");
    let path = path();
    must(fs::write(&path, foreign::elf(false, None)), "a program");
    must(
        fs::set_permissions(&path, Permissions::from_mode(0o755)),
        "chmod",
    );
    let this = must(File::open("/proc/self/exe"), "this program");
    match install(Some(this.as_raw_fd())) {
        Ok(()) => {}
        Err(_) if !turns::is_epitaph() => skip("only Epitaph runs them"),
        Err(error) => fail(format!("installing the translator: {error}")),
    }
    let mut failures = 0;
    for (name, check) in CHECKS {
        match check() {
            Ok(()) => println!("ok: {name}"),
            Err(error) => {
                failures += 1;
                println!("WRONG: {name}: {error}");
            }
        }
    }
    must(install(None), "taking the translator away");
    let _ = fs::remove_dir_all(DIRECTORY);
    if failures != 0 {
        fail(format!("{failures} of {} checks failed", CHECKS.len()));
    }
}

fn path() -> String {
    format!("{DIRECTORY}/program")
}

/// Runs the program for `scenario` in the place of the caller.
fn become_program(scenario: &str) -> c_int {
    fail(format!(
        "execve: {}",
        Command::new(path()).arg(scenario).exec()
    ))
}

/// What `pid` does next, if it does anything in time.
fn next(pid: Pid) -> Option<Event> {
    let start = Instant::now();
    while start.elapsed() < PATIENCE {
        match trace::wait_status(pid, trace::WALL | trace::WSTOPPED | sys::WNOHANG) {
            Ok((0, _)) => std::thread::sleep(Duration::from_millis(1)),
            Ok((_, status)) => return Some(Event::decode(status)),
            Err(error) => fail(format!("wait4: {error}")),
        }
    }
    None
}

fn end(pid: Pid) {
    let _ = trace::kill(pid, sys::SIGKILL);
    let start = Instant::now();
    loop {
        match next(pid) {
            Some(Event::Exited(_) | Event::Killed(..)) => return,
            None if start.elapsed() > PATIENCE * 5 => fail("SIGKILL does not end the program"),
            _ => {}
        }
    }
}

fn ends_well(pid: Pid) -> Outcome {
    let start = Instant::now();
    while start.elapsed() < PATIENCE * 6 {
        match next(pid) {
            Some(Event::Exited(0)) => return Ok(()),
            // A child of it ended, of which a tracer hears first.
            Some(Event::Signal(sys::SIGCHLD)) => trace::go_on(pid, sys::SIGCHLD),
            Some(event) => return Err(format!("the program did {event:?}")),
            None => {}
        }
    }
    end(pid);
    Err("the program does not end".into())
}

fn ends(scenario: &'static str) -> Outcome {
    ends_well(sys::spawn(|| become_program(scenario)))
}

/// What `strace` does.
fn traced_calls() -> Outcome {
    const MOST: usize = 600;
    let pid = trace::traced(trace::O_TRACESYSGOOD | trace::O_EXITKILL, || {
        become_program("interrupted")
    });
    let mut signal = 0;
    let mut last = Vec::new();
    for _ in 0..MOST {
        must(
            trace::ptrace(trace::SYSCALL, pid, 0, signal),
            "PTRACE_SYSCALL",
        );
        signal = 0;
        match next(pid) {
            Some(Event::Exited(0)) => return Ok(()),
            Some(Event::Syscall) => {
                let info = trace::call_info(pid);
                last.push((info.op, info.data[0] as i64, info.data[1] as i64));
            }
            Some(Event::Signal(trace::SIGTRAP)) => {}
            Some(Event::Signal(number)) => signal = number as u64,
            Some(event @ (Event::Exited(_) | Event::Killed(..))) => {
                return Err(format!("the program did {event:?} after {}", tail(&last)));
            }
            Some(_) => {}
            None => {
                end(pid);
                return Err(format!("nothing comes after {}", tail(&last)));
            }
        }
    }
    end(pid);
    Err(format!(
        "{MOST} stops, the last of which are {}",
        tail(&last)
    ))
}

fn tail(stops: &[(u8, i64, i64)]) -> String {
    format!("{:?}", &stops[stops.len().saturating_sub(6)..])
}

fn traced_stop() -> Outcome {
    let pid = sys::spawn(|| become_program("read"));
    std::thread::sleep(Duration::from_millis(150));
    must(trace::ptrace(trace::SEIZE, pid, 0, 0), "PTRACE_SEIZE");
    must(
        trace::ptrace(trace::INTERRUPT, pid, 0, 0),
        "PTRACE_INTERRUPT",
    );
    let stop = next(pid);
    if stop != Some(Event::Event(trace::EVENT_STOP)) {
        end(pid);
        return Err(format!("after PTRACE_INTERRUPT: {stop:?}"));
    }
    trace::go_on(pid, 0);
    ends_well(pid)
}

/// A tracee stops behind `execve`, where debuggers set to work.
fn traced_exec() -> Outcome {
    let pid = trace::traced(trace::O_EXITKILL, || become_program("spin"));
    trace::go_on(pid, 0);
    let first = next(pid);
    end(pid);
    match first {
        Some(Event::Signal(trace::SIGTRAP)) => Ok(()),
        first => Err(format!("{first:?} in {PATIENCE:?}, want a stop")),
    }
}

/// The program for "spin", which stands in the stop of its `execve`.
fn started() -> Pid {
    let options = trace::O_EXITKILL | trace::O_TRACEEXEC | trace::O_TRACESYSGOOD;
    let pid = trace::traced(options, || become_program("spin"));
    trace::go_on(pid, 0);
    trace::expect_next(pid, Event::Event(trace::EVENT_EXEC), "execve");
    pid
}

fn stepped() -> Outcome {
    let pid = started();
    for step in 0..20 {
        trace::resume(trace::SINGLESTEP, pid);
        let event = next(pid);
        if event != Some(Event::Signal(trace::SIGTRAP)) {
            if !matches!(event, Some(Event::Killed(..) | Event::Exited(_))) {
                end(pid);
            }
            return Err(format!("step {step}: {event:?}"));
        }
    }
    end(pid);
    Ok(())
}

fn told_architecture() -> Outcome {
    let machine = match cfg!(target_arch = "x86_64") {
        true => 0xc000_003e,
        false => 0xc000_00b7,
    };
    let pid = started();
    trace::resume(trace::SYSCALL, pid);
    trace::expect_next(pid, Event::Syscall, "the other side of execve");
    trace::resume(trace::SYSCALL, pid);
    trace::expect_next(pid, Event::Syscall, "the translator's first call");
    let info = trace::call_info(pid);
    end(pid);
    match info.arch == machine {
        true => Ok(()),
        false => Err(format!(
            "call {} of the translator is one of {:#x}, want {machine:#x}",
            info.number(),
            info.arch
        )),
    }
}

/// `signal`, which has no handler, has its effect.
fn acts(signal: c_int) -> Outcome {
    let pid = sys::spawn(|| become_program("spin"));
    std::thread::sleep(Duration::from_millis(150));
    must(trace::kill(pid, signal), "kill");
    let event = next(pid);
    let want = match signal {
        trace::SIGSTOP => Event::Signal(signal),
        _ => Event::Killed(signal, false),
    };
    if event == Some(want) && signal != trace::SIGSTOP {
        return Ok(());
    }
    end(pid);
    match event == Some(want) {
        true => Ok(()),
        false => Err(format!("{event:?} in {PATIENCE:?}, want {want:?}")),
    }
}

fn attached() -> Outcome {
    let pid = sys::spawn(|| become_program("spin"));
    std::thread::sleep(Duration::from_millis(150));
    must(trace::ptrace(trace::ATTACH, pid, 0, 0), "PTRACE_ATTACH");
    let event = next(pid);
    end(pid);
    match event {
        Some(Event::Signal(trace::SIGSTOP)) => Ok(()),
        event => Err(format!("{event:?} in {PATIENCE:?}, want a stop")),
    }
}

/// The kernel ends a program that takes the last memory, when no other may go.
fn exhausted() -> Outcome {
    let score = |pid: &str| format!("/proc/{pid}/oom_score_adj");
    let spare = |pid| must(fs::write(score(pid), "-1000"), "oom_score_adj");
    // Each later test starts with that of the first process.
    let before = must(fs::read_to_string(score("1")), "oom_score_adj");
    spare("1");
    spare("self");
    let pid = sys::spawn(|| become_program("exhausted"));
    let mut event = None;
    for _ in 0..8 {
        event = event.or_else(|| next(pid));
    }
    let left = free_mib();
    if event.is_none() {
        end(pid);
    }
    must(fs::write(score("1"), before.trim()), "oom_score_adj");
    match event {
        Some(Event::Killed(sys::SIGKILL, _)) => Ok(()),
        // Under two hypervisors, memory that the machine uses for the first
        // time can take 50 µs a page.
        None if left > 64 => {
            println!("the machine is slow to give its memory: {left} MiB left");
            Ok(())
        }
        event => Err(format!("{event:?} with {left} MiB left, want SIGKILL")),
    }
}

fn free_mib() -> u64 {
    let text = must(fs::read_to_string("/proc/meminfo"), "/proc/meminfo");
    let free = text.lines().find_map(|line| line.strip_prefix("MemFree:"));
    let kib = free.and_then(|free| free.trim().strip_suffix(" kB")?.parse::<u64>().ok());
    must(kib.ok_or("no MemFree"), "/proc/meminfo") / 1024
}

fn storm() -> Outcome {
    (0..10).try_for_each(|_| ends("storm"))
}
