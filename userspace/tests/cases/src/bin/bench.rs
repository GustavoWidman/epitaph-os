//! Process, pipe, signal, epoll, socket and clock timings. Each prints one
//! line `bench <name> <value> <unit>` to /dev/console, where it lands in the
//! boot's log on any kernel. The numbers are not judged: the test passes
//! whenever it runs to the end.

use std::ffi::c_int;
use std::hint::black_box;
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Instant;

use cases::bench::{self, mib_per_second, micros_per};
use cases::identity::must;
use cases::raw::{call, Sys};
use cases::{cpu, ev, sys};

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
    let mut report = bench::report();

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
    report("switch_process", switch_process(), "us");
    report("unix_stream_throughput", unix_stream_throughput(), "MiB/s");
    report("clock_gettime_monotonic", clock_cost(), "ns");
    scattered_mappings();
    report(
        "fork_exit_wait_400maps",
        micros_per(FORKS, fork_exit_wait),
        "us",
    );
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

/// Half the round trip of a byte bounced over two pipes between two processes
/// that share a CPU, each of which reads a word of 64 pages in its turn: what
/// a switch costs, with what it forgets of the address space it leaves.
fn switch_process() -> f64 {
    const PAGES: usize = 64;
    const ROUNDS: u32 = 10 * WAKES;
    let everywhere = cpu::affinity().expect("read the affinity mask");
    let first = cpu::cpus_in(&everywhere)[0];
    cpu::set_affinity(&cpu::mask_of(&[first])).expect("stay on one CPU");
    let memory = vec![1u8; PAGES * 4096];
    let (ping_read, ping_write) = sys::pipe_pair();
    let (pong_read, pong_write) = sys::pipe_pair();
    let turn = |read_end: c_int| {
        ev::read_bytes(read_end, &mut [0u8; 1]);
        for page in memory.chunks(4096) {
            black_box(page[0]);
        }
    };
    let child = sys::spawn(|| {
        for _ in 0..ROUNDS {
            turn(ping_read);
            ev::write_bytes(pong_write, b"x");
        }
        0
    });
    let start = Instant::now();
    for _ in 0..ROUNDS {
        ev::write_bytes(ping_write, b"x");
        turn(pong_read);
    }
    let elapsed = start.elapsed();
    sys::wait(child);
    for fd in [ping_read, ping_write, pong_read, pong_write] {
        // SAFETY: closes descriptors this program owns.
        unsafe { sys::close(fd) };
    }
    cpu::set_affinity(&everywhere).expect("use every CPU again");
    elapsed.as_secs_f64() * 1e6 / f64::from(ROUNDS) / 2.0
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

/// Makes 400 mappings of 8 written pages each, with a hole after each: the address
/// space of a program with a hundred shared libraries.
fn scattered_mappings() {
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    const FIXED: u64 = 0x10;
    const STRIDE: u64 = 64 << 10;
    const WRITTEN: u64 = STRIDE / 2;
    let map = |at: u64, len: u64, prot: u64, flags: u64| {
        let args = [at, len, prot, PRIVATE_ANONYMOUS | flags, u64::MAX, 0];
        must(call(Sys::mmap, args), "mmap")
    };
    let base = map(0, 400 * STRIDE, 0, 0);
    for mapping in (0..400).map(|index| base + index * STRIDE) {
        map(mapping, WRITTEN, 3, FIXED);
        for page in (mapping..mapping + WRITTEN).step_by(4096) {
            // SAFETY: the page was just mapped to be written.
            unsafe { (page as *mut u8).write_volatile(1) };
        }
    }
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
