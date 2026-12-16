// standalone: Executes a copy of itself.
//! Tracers and tracees that do whatever comes to their mind, all at once:
//! the kernel outlives them, every one of them ends by `SIGKILL`, and nothing
//! of them stays behind.
//!
//! The seed is on the console. `STORM_SEED` and `STORM_SECONDS` in the
//! program choose another and how long this goes on.

use std::ffi::c_int;
use std::fs::{self, Permissions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

use cases::filter::{add_filter, no_new_privs, only, ERRNO, TRACE};
use cases::identity::{become_user, install, must};
use cases::raw::{at, call, text, Sys};
use cases::supervise::{close, shared};
use cases::{corefile, fail, sys, trace::*};

/// 0 takes one from the kernel.
const STORM_SEED: u64 = 0;
const STORM_SECONDS: u64 = 1;

const USER: u32 = 1000;
const PROGRAM: &str = "/tmp/ptrace-storm";
const COLLECTOR: &str = "/tmp/ptrace-storm-collect";
const DIR: &str = "/tmp/ptrace-storm-cores";
/// What the tracers call themselves.
const TRACER: &str = "storm-tracer";
const SCOPE: &str = "/proc/sys/kernel/yama/ptrace_scope";
const CORE_PIPE_LIMIT: &str = "/proc/sys/kernel/core_pipe_limit";
/// How many processes and threads a family makes in a round, before those
/// of the programs it starts.
const BIRTHS: u64 = 60;

/// How often things happened, all rounds together.
struct Tally(&'static [AtomicU64; 6]);

impl Tally {
    const NAMES: [&str; 6] = [
        "born",
        "attached",
        "stops",
        "changes",
        "detached",
        "new programs",
    ];
    const BORN: usize = 0;
    const ATTACHED: usize = 1;
    const STOPS: usize = 2;
    const CHANGES: usize = 3;
    const DETACHED: usize = 4;
    const PROGRAMS: usize = 5;
}

static TALLY: OnceLock<Tally> = OnceLock::new();

fn note(what: usize) {
    if let Some(tally) = TALLY.get() {
        tally.0[what].fetch_add(1, Ordering::Relaxed);
    }
}

/// Writes `text` to the console, where it is found even if the kernel dies.
fn say(text: &str) {
    if let Ok(mut console) = fs::File::options().write(true).open("/dev/console") {
        let _ = writeln!(console, "ptrace_storm: {text}");
    }
}

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, end: u64) -> u64 {
        (self.next() >> 16) % end
    }

    fn one_in(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }

    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len() as u64) as usize]
    }

    /// Another one, for another thread.
    fn split(&mut self) -> Random {
        Random(self.next() | 1)
    }

    /// A value that a register might have, or had better not.
    fn word(&mut self) -> u64 {
        match self.below(7) {
            0 => 0,
            1 => u64::MAX - self.below(4096),
            2 => 1 << self.below(64),
            3 => 0xffff_8000_0000_0000 | self.next() >> 24,
            4 => 0x7fff_ffff_f000 + self.below(0x2000),
            5 => self.below(4096),
            _ => self.next(),
        }
    }
}

extern "C" fn handle(_: c_int) {}

/// Starts the program anew, with a share of the births that are left: if
/// each had as many as the one before it, there would be more and more of
/// them, and on a slow machine faster than they are put down.
fn live_anew(random: &mut Random, births: &AtomicU64) {
    let left = BIRTHS.saturating_sub(births.load(Ordering::Relaxed)) / 4;
    run(PROGRAM, &format!("live {} {left}", random.next()));
}

fn nap(random: &mut Random) {
    thread::sleep(Duration::from_micros(random.below(2000)));
}

fn run(program: &str, argument: &str) {
    note(Tally::PROGRAMS);
    let (program, argument) = (text(program), text(argument));
    let argv = [at(&program), at(&argument), 0];
    let envp = [0u64];
    let args = [at(&program), argv.as_ptr() as u64, envp.as_ptr() as u64];
    let _ = call(Sys::execve, args);
}

/// What every process and thread here calls itself by way of its user.
fn crowd() -> Vec<Pid> {
    let entries = fs::read_dir("/proc").into_iter().flatten().flatten();
    entries
        .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
        .filter(|&pid| {
            status_field(pid, "Uid").is_some_and(|uids| uids.starts_with(&USER.to_string()))
        })
        .collect()
}

fn threads_of(pid: Pid) -> Vec<Pid> {
    let entries = fs::read_dir(format!("/proc/{pid}/task"));
    let entries = entries.into_iter().flatten().flatten();
    entries
        .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
        .collect()
}

/// A process that forks, makes threads, runs programs, takes signals, stops,
/// dumps core and ends, as long as there are `births` left.
fn live(mut random: Random, births: &'static AtomicU64) -> c_int {
    for signal in [sys::SIGUSR1, SIGTSTP] {
        let flags = random.pick(&[0, sys::SA_RESTART]);
        sys::set_handler(signal, handle as *const () as usize, flags);
    }
    loop {
        let born = || {
            let born = births.fetch_add(1, Ordering::Relaxed) < BIRTHS;
            if born {
                note(Tally::BORN);
            }
            born
        };
        match random.below(24) {
            0 | 1 if born() => {
                let next = random.split();
                // SAFETY: the child uses nothing that another thread may hold.
                match unsafe { sys::fork() } {
                    0 => {
                        let status = match random.below(4) {
                            0 => 0,
                            _ => live(next, births),
                        };
                        // SAFETY: ends the child as `sys::spawn` does.
                        unsafe { sys::_exit(status) }
                    }
                    -1 => {}
                    pid if random.one_in(2) => {
                        let _ = wait_status(pid, 0);
                    }
                    _ => {}
                }
            }
            2 | 3 if born() => {
                let next = random.split();
                let made = thread::Builder::new()
                    .stack_size(64 << 10)
                    .spawn(move || live(next, births));
                if let Ok(thread) = made {
                    if random.one_in(3) {
                        let _ = thread.join();
                    }
                }
            }
            4 if born() => {
                const CLONE_VFORK: u64 = 0x4000;
                let flags = CLONE_VFORK | sys::SIGCHLD as u64;
                if call(Sys::clone, [flags, 0, 0, 0, 0]) == Ok(0) {
                    live_anew(&mut random, births);
                    // SAFETY: as above.
                    unsafe { sys::_exit(1) }
                }
            }
            5 if born() => {
                live_anew(&mut random, births);
            }
            6 => {
                let signals = [sys::SIGUSR1, SIGSTOP, SIGTSTP, SIGCONT, SIGTRAP, 40];
                let _ = send(own_tid(), random.pick(&signals));
            }
            7 => {
                let signals = [sys::SIGUSR1, SIGSTOP, SIGCONT, SIGCONT, SIGCONT, 0];
                // SAFETY: plain libc call.
                let parent = unsafe { sys::getppid() };
                if parent > 1 {
                    let _ = kill(parent, random.pick(&signals));
                }
            }
            8 | 9 => nap(&mut random),
            10 => {
                let place = call(Sys::mmap, [0, 1 << 20, 3, 0x22, u64::MAX, 0]);
                if let Ok(place) = place {
                    // SAFETY: the memory was just mapped.
                    unsafe { (place as *mut u64).write_volatile(1) };
                    if random.one_in(2) {
                        let _ = call(Sys::munmap, [place, 1 << 20]);
                    }
                }
            }
            11 => {
                let (read, write) = sys::pipe_pair();
                let mut byte = [0u8; 4];
                let _ = sys::write_all(write, b"pipe");
                // SAFETY: the buffer has room.
                unsafe { sys::read(read, byte.as_mut_ptr().cast(), 4) };
                close(read);
                close(write);
            }
            12 if random.one_in(4) => {
                no_new_privs();
                let action = random.pick(&[TRACE | 5, ERRNO | 7]);
                let _ = add_filter(0, &only(Sys::getppid, action));
            }
            13 if random.one_in(6) => {
                let _ = send(own_tid(), random.pick(&[corefile::SIGABRT, sys::SIGSEGV]));
            }
            14 if random.one_in(6) => {
                // SAFETY: ends the process with whatever its threads do.
                unsafe { sys::_exit(3) }
            }
            15 if random.one_in(4) => return 0,
            16 => {
                let _ = wait_status(-1, sys::WNOHANG | WALL);
            }
            17 => {
                let _ = fs::read("/proc/self/status");
            }
            18 if random.one_in(2) => {
                let _ = ptrace(TRACEME, 0, 0, 0);
            }
            _ => {
                for _ in 0..random.below(50) {
                    let _ = call(Sys::getppid, []);
                }
            }
        }
    }
}

/// Whom the tracers of a round trace. Those that trace each other in a ring
/// and stop at their ends wait for each other for good, on Linux too, and
/// even `SIGKILL` ends none. So each round does without one or the other.
#[derive(Clone, Copy, PartialEq)]
enum Prey {
    /// Other tracers as well, but none stops at its end.
    Everyone,
    NoTracers,
}

fn options(random: &mut Random, prey: Prey) -> u64 {
    let at_exit = match prey {
        Prey::Everyone => 0,
        Prey::NoTracers => O_TRACEEXIT,
    };
    let all = O_TRACESYSGOOD
        | O_TRACEFORK
        | O_TRACEVFORK
        | O_TRACECLONE
        | O_TRACEEXEC
        | O_TRACEVFORKDONE
        | at_exit
        | O_TRACESECCOMP
        | O_EXITKILL;
    match random.below(4) {
        0 => 0,
        1 => all,
        _ => random.next() & all,
    }
}

/// Does something to `tid`, which may stand, run or be gone.
fn meddle(random: &mut Random, prey: Prey, tid: Pid, place: &mut [u64; 128]) {
    let data = place.as_mut_ptr() as u64;
    note(Tally::CHANGES);
    match random.below(16) {
        0 | 1 => {
            let mut bytes = [0u8; Registers::COUNT * 8];
            if get_set(tid, NT_PRSTATUS, &mut bytes).is_ok() {
                for _ in 0..random.below(3) {
                    let index = random.below(Registers::COUNT as u64) as usize * 8;
                    bytes[index..index + 8].copy_from_slice(&random.word().to_ne_bytes());
                }
                let len = match random.below(4) {
                    0 => random.below(bytes.len() as u64 / 8) as usize * 8,
                    _ => bytes.len(),
                };
                let _ = set_set(tid, NT_PRSTATUS, &bytes[..len]);
            }
        }
        2 => {
            let sets = [
                NT_PRFPREG,
                NT_X86_XSTATE,
                NT_ARM_TLS,
                NT_ARM_SYSTEM_CALL,
                0x405,
            ];
            let note = random.pick(&sets);
            let mut bytes = vec![0u8; 8192];
            if let Ok(len) = get_set(tid, note, &mut bytes) {
                if len >= 8 {
                    let index = random.below(len as u64 / 8) as usize * 8;
                    bytes[index..index + 8].copy_from_slice(&random.word().to_ne_bytes());
                }
                let _ = set_set(tid, note, &bytes[..len]);
            }
        }
        3 => {
            let _ = ptrace(SETOPTIONS, tid, 0, options(random, prey));
        }
        4 => {
            let _ = ptrace(GETSIGINFO, tid, 0, data);
            if random.one_in(2) {
                let info = place.as_mut_ptr().cast::<i32>();
                // SAFETY: the siginfo is at the start of the buffer.
                unsafe {
                    info.add(random.below(32) as usize)
                        .write(random.word() as i32)
                };
            }
            let _ = ptrace(SETSIGINFO, tid, 0, data);
        }
        5 => {
            let _ = ptrace(SETSIGMASK, tid, 8, data);
        }
        6 => {
            let _ = ptrace(PEEKDATA, tid, random.word(), data);
            let _ = ptrace(POKEDATA, tid, random.word(), random.word());
        }
        7 => {
            let _ = ptrace(GET_SYSCALL_INFO, tid, 128, data);
            if random.one_in(3) {
                let _ = ptrace(SET_SYSCALL_INFO, tid, 128, data);
            }
        }
        8 => {
            // Another call than the one it is about to make.
            let calls = [
                Sys::getppid,
                Sys::gettid,
                Sys::execve,
                Sys::clone,
                Sys::exit,
                Sys::exit_group,
                Sys::rt_sigreturn,
                Sys::munmap,
                Sys::wait4,
                Sys::ptrace,
            ];
            let number = random.pick(&calls).number() as i32;
            if cfg!(target_arch = "x86_64") {
                let _ = ptrace(POKEUSER, tid, 15 * 8, number as u64);
            } else {
                let _ = set_set(tid, NT_ARM_SYSTEM_CALL, &number.to_ne_bytes());
            }
        }
        9 if cfg!(target_arch = "x86_64") => {
            let offset = random.below(128) * 8;
            let _ = ptrace(POKEUSER, tid, offset, random.word());
        }
        10 => {
            let _ = fs::read(format!("/proc/{tid}/syscall"));
            let _ = fs::read(format!("/proc/{tid}/wchan"));
            let _ = fs::read(format!("/proc/{tid}/children"));
            let _ = fs::read(format!("/proc/{tid}/maps"));
        }
        11 => {
            let signals = [sys::SIGUSR1, SIGSTOP, SIGCONT, SIGCONT, sys::SIGKILL];
            let _ = send(tid, random.pick(&signals));
        }
        _ => {}
    }
}

/// Has `tid`, which reported `status`, go on in one way or another.
fn let_go(random: &mut Random, tid: Pid, status: c_int) {
    let signal = match random.below(6) {
        0 => random.below(70),
        1 | 2 => 0,
        _ => match Event::decode(status) {
            Event::Signal(signal) if signal != SIGTRAP => signal as u64,
            _ => 0,
        },
    };
    let requests = [
        CONT, CONT, CONT, SYSCALL, SYSCALL, SINGLESTEP, SYSEMU, LISTEN, DETACH,
    ];
    let request = random.pick(&requests);
    match ptrace(request, tid, 0, signal) {
        Ok(_) if request == DETACH => note(Tally::DETACHED),
        Ok(_) => {}
        Err(_) => {
            let _ = ptrace(CONT, tid, 0, 0);
        }
    }
}

/// Attaches to whom it finds, and does as it likes with them.
fn trace(mut random: Random, prey: Prey) -> c_int {
    let mut place = Box::new([0u64; 128]);
    let mut known = Vec::new();
    loop {
        match random.below(40) {
            0 | 1 => {
                known = crowd();
                if prey == Prey::NoTracers {
                    known.retain(|&pid| status_field(pid, "Name").is_some_and(|n| n != TRACER));
                }
            }
            2..=9 if !known.is_empty() => {
                let threads = threads_of(random.pick(&known));
                if threads.is_empty() {
                    continue;
                }
                let tid = random.pick(&threads);
                let attached = match random.one_in(2) {
                    true => ptrace(SEIZE, tid, 0, options(&mut random, prey)),
                    false => ptrace(ATTACH, tid, 0, 0),
                };
                if attached.is_ok() {
                    note(Tally::ATTACHED);
                    if random.one_in(2) {
                        let _ = ptrace(INTERRUPT, tid, 0, 0);
                    }
                }
            }
            10 if !known.is_empty() => {
                let tid = random.pick(&known);
                let _ = ptrace(INTERRUPT, tid, 0, 0);
            }
            11 if !known.is_empty() => {
                let tid = random.pick(&known);
                meddle(&mut random, prey, tid, &mut place);
            }
            12 => nap(&mut random),
            13 if random.one_in(12) => return 0,
            14 if random.one_in(8) => {
                let next = random.split();
                let _ = thread::Builder::new().spawn(move || trace(next, prey));
            }
            _ => {
                let flags = sys::WNOHANG | WALL | random.pick(&[0, 0, WNOTHREAD]);
                let Ok((tid, status)) = wait_status(-1, flags) else {
                    thread::yield_now();
                    continue;
                };
                if tid == 0 {
                    thread::yield_now();
                    continue;
                }
                if matches!(Event::decode(status), Event::Exited(_) | Event::Killed(..)) {
                    continue;
                }
                note(Tally::STOPS);
                for _ in 0..random.below(4) {
                    meddle(&mut random, prey, tid, &mut place);
                }
                if !random.one_in(12) {
                    let_go(&mut random, tid, status);
                }
            }
        }
    }
}

/// Ends all of them, and waits until nothing of them is left.
fn put_all_down() {
    let start = Instant::now();
    loop {
        let left = crowd();
        for &pid in &left {
            let _ = kill(pid, sys::SIGKILL);
        }
        while let Ok((pid, _)) = wait_status(-1, sys::WNOHANG | WALL) {
            if pid == 0 {
                break;
            }
        }
        if left.is_empty() {
            return;
        }
        if start.elapsed() > Duration::from_secs(5) {
            let shown = left.iter().map(|&pid| {
                let status = fs::read_to_string(format!("/proc/{pid}/status"));
                let threads = threads_of(pid);
                let stacks: Vec<_> = threads
                    .iter()
                    .map(|tid| fs::read_to_string(format!("/proc/{pid}/task/{tid}/stack")))
                    .collect();
                format!("{pid}: {status:?} {threads:?} {stacks:?}")
            });
            fail(format!("left: {:#?}", shown.collect::<Vec<_>>()));
        }
        thread::sleep(Duration::from_millis(1));
    }
}

fn free_memory() -> u64 {
    let text = fs::read_to_string("/proc/meminfo").unwrap();
    let line = text.lines().find_map(|line| line.strip_prefix("MemFree:"));
    let number = line.and_then(|line| line.split_whitespace().next()?.parse().ok());
    must(number.ok_or(0), "MemFree")
}

fn limit(which: u64, most: u64) {
    let limit = [most, most];
    let args = [0, which, limit.as_ptr() as u64, 0];
    must(call(Sys::prlimit64, args), "prlimit64");
}

/// Keeps the calling process from doing harm with the calls it makes by
/// chance.
fn confine() {
    const RLIMIT_FSIZE: u64 = 1;
    const RLIMIT_CORE: u64 = 4;
    const RLIMIT_NPROC: u64 = 6;
    const RLIMIT_AS: u64 = 9;
    const PR_SET_DUMPABLE: u64 = 4;
    limit(RLIMIT_FSIZE, 4 << 20);
    limit(RLIMIT_CORE, 1 << 20);
    limit(RLIMIT_NPROC, 300);
    limit(RLIMIT_AS, 256 << 20);
    let null = fs::File::options()
        .read(true)
        .write(true)
        .open("/dev/null")
        .unwrap();
    for fd in 0..3 {
        let _ = call(Sys::dup3, [null.as_raw_fd() as u64, fd, 0]);
    }
    must(std::env::set_current_dir(DIR).map_err(|_| 0), "chdir");
    become_user(USER, USER, &[]);
    must(call(Sys::prctl, [PR_SET_DUMPABLE, 1]), "PR_SET_DUMPABLE");
}

fn round(random: &mut Random) {
    let births: &'static [AtomicU64; 1] = shared();
    let prey = random.pick(&[Prey::Everyone, Prey::NoTracers]);
    let (read, write) = sys::pipe_pair();
    for index in 0..7 {
        let next = random.split();
        sys::spawn(|| {
            close(write);
            confine();
            let start = || {
                let mut byte = 0u8;
                // SAFETY: the buffer has room. All begin when the other end
                // goes.
                unsafe { sys::read(read, (&raw mut byte).cast(), 1) };
                close(read);
            };
            match index % 2 {
                0 => {
                    start();
                    live(next, &births[0])
                }
                _ => {
                    const PR_SET_NAME: u64 = 15;
                    let name = text(TRACER);
                    must(call(Sys::prctl, [PR_SET_NAME, at(&name)]), "PR_SET_NAME");
                    start();
                    trace(next, prey)
                }
            }
        });
    }
    close(read);
    close(write);
    thread::sleep(Duration::from_millis(50 + random.below(250)));
    put_all_down();
    must(
        call(Sys::munmap, [births.as_ptr() as u64 & !4095, 4096]),
        "munmap",
    );
}

fn main() {
    const PR_SET_CHILD_SUBREAPER: u64 = 36;
    let arguments: Vec<_> = std::env::args().collect();
    if arguments[0] == COLLECTOR {
        // Now and then it does not care for the core dump.
        let mut random = Random(std::process::id().into());
        random.next();
        if !random.one_in(4) {
            let _ = io::copy(&mut io::stdin(), &mut io::sink());
        }
        return;
    }
    if let Some(given) = arguments.get(1).and_then(|text| text.strip_prefix("live ")) {
        let mut given = given.split(' ').map_while(|number| number.parse().ok());
        let (seed, left) = (given.next().unwrap_or(1), given.next().unwrap_or(0));
        let births: &'static [AtomicU64; 1] = shared();
        births[0].store(BIRTHS.saturating_sub(left), Ordering::Relaxed);
        std::process::exit(live(Random(seed | 1), &births[0]));
    }
    let mut seed = STORM_SEED;
    if seed == 0 {
        let place = &raw mut seed as u64;
        must(call(Sys::getrandom, [place, 8, 0]), "getrandom");
        seed = std::hint::black_box(seed) | 1;
    }
    say(&format!("seed {seed:#x}"));
    let _ = TALLY.set(Tally(shared()));
    let mut random = Random(seed);
    must(call(Sys::prctl, [PR_SET_CHILD_SUBREAPER, 1]), "a subreaper");
    let scope = corefile::get(SCOPE);
    let pattern = corefile::get(corefile::PATTERN);
    let pipes = corefile::get(CORE_PIPE_LIMIT);
    install(PROGRAM, 0, 0, 0o755);
    install(COLLECTOR, 0, 0, 0o755);
    let _ = fs::create_dir(DIR);
    fs::set_permissions(DIR, Permissions::from_mode(0o777)).unwrap();
    corefile::set(SCOPE, "0");
    let start = Instant::now();
    let (mut rounds, mut before) = (0u64, 0);
    while start.elapsed() < Duration::from_secs(STORM_SECONDS) {
        let piped = random.one_in(2);
        let target = match piped {
            true => format!("|{COLLECTOR}"),
            false => format!("{DIR}/core.%p"),
        };
        corefile::set(corefile::PATTERN, &target);
        corefile::set(CORE_PIPE_LIMIT, random.pick(&["0", "1", "8"]));
        round(&mut random);
        for entry in fs::read_dir(DIR).into_iter().flatten().flatten() {
            let _ = fs::remove_file(entry.path());
        }
        rounds += 1;
        if rounds == 2 {
            before = free_memory();
        }
        if rounds % 20 == 0 {
            say(&format!("{rounds} rounds, {} kB free", free_memory()));
        }
    }
    let after = free_memory();
    corefile::set(corefile::PATTERN, &pattern);
    corefile::set(CORE_PIPE_LIMIT, &pipes);
    corefile::set(SCOPE, &scope);
    let _ = fs::remove_dir_all(DIR);
    for program in [PROGRAM, COLLECTOR] {
        let _ = fs::remove_file(program);
    }
    let counts = TALLY.get().expect("it was set").0.iter().zip(Tally::NAMES);
    let counts: Vec<_> = counts
        .map(|(count, name)| format!("{} {name}", count.load(Ordering::Relaxed)))
        .collect();
    say(&format!(
        "{rounds} rounds, {}, {before} kB free, then {after} kB",
        counts.join(", ")
    ));
    if before > after + (32 << 10) {
        fail(format!(
            "{} kB are gone after {rounds} rounds",
            before - after
        ));
    }
}
