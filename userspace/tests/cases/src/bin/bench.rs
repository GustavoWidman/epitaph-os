//! System call, process, pipe, signal, epoll, socket, terminal and clock
//! timings. Each prints one line
//! `bench <name> <value> <unit>` to /dev/console, where it lands in the boot's
//! log on any kernel. The numbers are not judged: the test passes whenever it
//! runs to the end.

use std::ffi::c_int;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use cases::identity::must;
use cases::raw::{call, Sys};
use cases::{ev, pty, sys};

const FORKS: u32 = 100;
const SPAWNS: u32 = 30;
const PIPE_BYTES: usize = 8 << 20;
const PIPE_CHUNK: usize = 64 << 10;
const SIGNALS: u32 = 2000;
const WAKES: u32 = 1000;
/// Idle descriptors in the epoll set beside the busy pipe, to show that
/// the cost of a wakeup does not grow with the set. Bounded by the
/// descriptor limit the process can raise itself to.
const IDLE: usize = 10_000;
const CLOCK_READS: u32 = 20_000;
const NULL_CALLS: u32 = 5000;
const OPENS: u32 = 1000;
/// The short calls are timed this often, for the round nothing disturbed.
const ROUNDS: usize = 10;
const PTY_BYTES: usize = 4 << 20;
const PTY_CHUNK: usize = 4 << 10;
const RLIMIT_NOFILE: c_int = 7;

#[repr(C)]
struct Rlimit {
    current: u64,
    max: u64,
}

#[repr(C)]
struct Timespec {
    sec: i64,
    nsec: i64,
}

extern "C" {
    fn getrlimit(resource: c_int, limit: *mut Rlimit) -> c_int;
    fn setrlimit(resource: c_int, limit: *const Rlimit) -> c_int;
    fn socketpair(domain: c_int, kind: c_int, protocol: c_int, fds: *mut [c_int; 2]) -> c_int;
    fn clock_gettime(clock: c_int, now: *mut Timespec) -> c_int;
}

static HANDLED: AtomicU32 = AtomicU32::new(0);

extern "C" fn handler(_signal: c_int) {
    HANDLED.fetch_add(1, Ordering::Relaxed);
}

fn main() {
    let mut out: Box<dyn Write> = match OpenOptions::new().write(true).open("/dev/console") {
        Ok(console) => Box::new(console),
        Err(_) => Box::new(io::stderr()),
    };
    let mut report = |name: &str, value: f64, unit: &str| {
        let _ = writeln!(out, "bench {name} {value:.1} {unit}");
    };

    report("null_syscall", null_syscall(), "ns");
    report("open_close", least_micros_per(OPENS, open_close), "us");
    report("fork_exit_wait", micros_per(FORKS, fork_exit_wait), "us");
    report("spawn_true_wait", micros_per(SPAWNS, spawn_true_wait), "us");
    report("pipe_throughput", pipe_throughput(), "MiB/s");
    report(
        "signal_roundtrip",
        micros_per(SIGNALS, signal_roundtrip()),
        "us",
    );
    report("epoll_wake_pipe", epoll_wake(0), "us");
    let idle = raise_fd_limit(IDLE + 64).saturating_sub(64).min(IDLE);
    report(
        &format!("epoll_wake_pipe_idle{idle}"),
        epoll_wake(idle),
        "us",
    );
    report("unix_stream_throughput", unix_stream_throughput(), "MiB/s");
    if let Ok(master) = pty::open("/dev/ptmx", pty::O_RDWR | pty::O_NOCTTY) {
        pty::close(master);
        report("pty_throughput", pty_throughput(), "MiB/s");
    }
    report("clock_gettime_monotonic", clock_cost(), "ns");
}

/// Raises the descriptor limit toward `want`: both limits as root, or else
/// the soft one up to the hard one. Returns the limit it ends at.
fn raise_fd_limit(want: usize) -> usize {
    let mut limit = Rlimit { current: 0, max: 0 };
    // SAFETY: `limit` is a valid rlimit.
    unsafe { getrlimit(RLIMIT_NOFILE, &mut limit) };
    let raised = Rlimit {
        current: want as u64,
        max: limit.max.max(want as u64),
    };
    // SAFETY: `raised` is a valid rlimit.
    if unsafe { setrlimit(RLIMIT_NOFILE, &raised) } != 0 {
        limit.current = limit.max.min(want as u64).max(limit.current);
        // SAFETY: `limit` is a valid rlimit.
        unsafe { setrlimit(RLIMIT_NOFILE, &limit) };
    }
    // SAFETY: `limit` is a valid rlimit.
    unsafe { getrlimit(RLIMIT_NOFILE, &mut limit) };
    limit.current as usize
}

/// Half the round trip of a byte bounced between two processes over two
/// pipes, each side waiting in `epoll_wait` on an epoll set that holds its
/// read end and `idle` eventfds that never fire.
fn epoll_wake(idle: usize) -> f64 {
    let (ping_read, ping_write) = sys::pipe_pair();
    let (pong_read, pong_write) = sys::pipe_pair();
    let bounce = |read_end: c_int, write_end: c_int, serve: bool| {
        // SAFETY: plain call.
        let epoll = unsafe { ev::epoll_create1(0) };
        ev::epoll_add(epoll, read_end, ev::EPOLLIN, 0);
        let idle_fds: Vec<c_int> = (0..idle)
            .map(|i| {
                // SAFETY: plain call.
                let fd = unsafe { ev::eventfd(0, 0) };
                ev::epoll_add(epoll, fd, ev::EPOLLIN, i as u64 + 1);
                fd
            })
            .collect();
        let mut byte = [0u8; 1];
        let mut event = ev::EpollEvent::default();
        let mut step = |send_first: bool| {
            if send_first {
                ev::write_bytes(write_end, b"x");
            }
            // SAFETY: `event` has room for the one event asked for.
            while unsafe { ev::epoll_wait(epoll, &mut event, 1, -1) } != 1 {}
            ev::read_bytes(read_end, &mut byte);
            if !send_first {
                ev::write_bytes(write_end, b"x");
            }
        };
        let start = Instant::now();
        for _ in 0..WAKES {
            step(!serve);
        }
        let elapsed = start.elapsed();
        for fd in idle_fds.into_iter().chain([epoll]) {
            // SAFETY: closes descriptors this program owns.
            unsafe { sys::close(fd) };
        }
        elapsed
    };
    let child = sys::spawn(|| {
        bounce(ping_read, pong_write, true);
        0
    });
    let elapsed = bounce(pong_read, ping_write, false);
    sys::wait(child);
    for fd in [ping_read, ping_write, pong_read, pong_write] {
        // SAFETY: closes descriptors this program owns.
        unsafe { sys::close(fd) };
    }
    elapsed.as_secs_f64() * 1e6 / f64::from(WAKES) / 2.0
}

/// Nanoseconds per `getppid`, which does next to nothing.
fn null_syscall() -> f64 {
    let none = [0u64; 0];
    least_micros_per(NULL_CALLS, || {
        let _ = call(Sys::getppid, none);
    }) * 1e3
}

/// One round opens a small file and closes it.
fn open_close() {
    let file = must(pty::open("/etc/hosts", 0), "open");
    pty::close(file);
}

/// What a program writes to a terminal in raw mode, read at the master.
fn pty_throughput() -> f64 {
    let (master, terminal) = pty::pair();
    pty::make_raw(terminal);
    let start = Instant::now();
    let child = sys::spawn(|| {
        let chunk = [b'x'; PTY_CHUNK];
        let written = (0..PTY_BYTES / PTY_CHUNK).all(|_| sys::write_all(terminal, &chunk).is_ok());
        i32::from(!written)
    });
    let got = pty::read_exactly(master, PTY_BYTES).len();
    let elapsed = start.elapsed();
    sys::wait(child);
    pty::close(terminal);
    pty::close(master);
    mib_per_second(got, elapsed)
}

fn unix_stream_throughput() -> f64 {
    let mut fds = [0; 2];
    // SAFETY: `fds` has room for two descriptors.
    unsafe { socketpair(1, 1, 0, &mut fds) };
    let [ours, theirs] = fds;
    let start = Instant::now();
    let child = sys::spawn(|| {
        // SAFETY: closes the child's copy of the parent's end.
        unsafe { sys::close(ours) };
        let chunk = vec![0x5au8; PIPE_CHUNK];
        for _ in 0..PIPE_BYTES / PIPE_CHUNK {
            if sys::write_all(theirs, &chunk).is_err() {
                return 1;
            }
        }
        0
    });
    // SAFETY: closes the parent's copy of the child's end.
    unsafe { sys::close(theirs) };
    let got = sys::read_to_end(ours).map_or(0, |data| data.len());
    let elapsed = start.elapsed();
    sys::wait(child);
    // SAFETY: closes a descriptor this program owns.
    unsafe { sys::close(ours) };
    mib_per_second(got, elapsed)
}

/// Nanoseconds per `clock_gettime(CLOCK_MONOTONIC)` through libc, which
/// takes the vDSO where the kernel offers one.
fn clock_cost() -> f64 {
    let mut now = Timespec { sec: 0, nsec: 0 };
    let start = Instant::now();
    for _ in 0..CLOCK_READS {
        // SAFETY: `now` is a valid timespec.
        unsafe { clock_gettime(1, &mut now) };
    }
    start.elapsed().as_secs_f64() * 1e9 / f64::from(CLOCK_READS)
}

fn micros_per(rounds: u32, mut round: impl FnMut()) -> f64 {
    let start = Instant::now();
    for _ in 0..rounds {
        round();
    }
    start.elapsed().as_secs_f64() * 1e6 / f64::from(rounds)
}

/// [`micros_per`], the least of [`ROUNDS`].
fn least_micros_per(rounds: u32, mut round: impl FnMut()) -> f64 {
    (0..ROUNDS)
        .map(|_| micros_per(rounds, &mut round))
        .fold(f64::INFINITY, f64::min)
}

fn fork_exit_wait() {
    let child = sys::spawn(|| 0);
    sys::wait(child);
}

fn spawn_true_wait() {
    match Command::new("/bin/true").status() {
        Ok(status) if status.success() => {}
        other => cases::fail(format!("/bin/true did not run: {other:?}")),
    }
}

fn pipe_throughput() -> f64 {
    let (read_end, write_end) = sys::pipe_pair();
    let start = Instant::now();
    let child = sys::spawn(|| {
        // SAFETY: closes the child's copy of the read end.
        unsafe { sys::close(read_end) };
        let chunk = vec![0x5au8; PIPE_CHUNK];
        for _ in 0..PIPE_BYTES / PIPE_CHUNK {
            if sys::write_all(write_end, &chunk).is_err() {
                return 1;
            }
        }
        0
    });
    // SAFETY: closes the parent's copy of the write end.
    unsafe { sys::close(write_end) };
    let got = sys::read_to_end(read_end).map_or(0, |data| data.len());
    let elapsed = start.elapsed();
    sys::wait(child);
    // SAFETY: closes a descriptor this program owns.
    unsafe { sys::close(read_end) };
    mib_per_second(got, elapsed)
}

fn mib_per_second(bytes: usize, elapsed: Duration) -> f64 {
    bytes as f64 / (1 << 20) as f64 / elapsed.as_secs_f64()
}

/// One round sends SIGUSR1 to this process and returns once its handler ran.
fn signal_roundtrip() -> impl FnMut() {
    sys::set_handler(sys::SIGUSR1, handler as extern "C" fn(c_int) as usize, 0);
    // SAFETY: plain libc call.
    let me = unsafe { sys::getpid() };
    move || {
        let before = HANDLED.load(Ordering::Relaxed);
        // SAFETY: plain libc call; the handler is installed.
        unsafe { sys::kill(me, sys::SIGUSR1) };
        while HANDLED.load(Ordering::Relaxed) == before {
            std::hint::spin_loop();
        }
    }
}
