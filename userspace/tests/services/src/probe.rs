//! Says what the kernel lets a service do. `probe <what>...` tries each, and
//! prints `ok` or the name of the error it got:
//!
//! - `socket:<family>` makes a socket of that number.
//! - `unshare:<bits>` enters new namespaces of those `CLONE_NEW*` bits,
//!   `clone:<bits>` has a child begin in them, both in hexadecimal, and
//!   `setns` enters the network namespace it is in.
//! - `mmap` and `mprotect` ask for memory to write and to run, at once and
//!   one after the other.
//! - `realtime` asks for a real-time policy, `personality` for another
//!   execution domain, `clock` sets the clock to what it is, `module` loads
//!   none, `log` reads the kernel's log, `hostname` sets the host's name to
//!   `probe`, and `setuid:<path>` gives a file that bit.
//! - `zone:<minutes>` tells the kernel a time zone that far west of UTC.
//! - `pressure` programs the CPU trigger and waits for contention.
//!   `io-pressure` and `memory-pressure` try programming the other two.
//! - `bind:tcp:<address>` and `bind:udp:<address>` bind a socket.
//! - `leave` makes an object of every kind of IPC and leaves it there.
//! - `queue` makes a queue of Epitaph's own.
//! - `graphics` leaves a virtual console as a display server that was killed:
//!   it shows no text, and its keys type nothing.
//!
//! These print a value: `scheduler` the policy and priority, `reset` whether
//! children fall back to the normal one, `cpus` those it may run on as bits,
//! `slack` the timer slack in nanoseconds, `securebits` the bits, `ipc` how
//! many shared memories, semaphore sets and message queues there are, `now`
//! the microseconds since the machine started, and `console` what that virtual
//! console shows, 0 for text, and how its keys are read, 3 for UTF-8.

use std::ffi::{c_char, c_int, c_long, c_ulong, c_void, CString};
use std::fs::OpenOptions;
use std::io;
use std::net::{TcpListener, UdpSocket};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::process::ExitCode;
use std::ptr::null_mut;

epitaph::native!();

extern "C" {
    fn clock_gettime(clock: c_int, time: *mut [i64; 2]) -> c_int;
    fn clock_settime(clock: c_int, time: *const [i64; 2]) -> c_int;
    fn chmod(path: *const c_char, mode: u32) -> c_int;
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn klogctl(action: c_int, buffer: *mut c_char, length: c_int) -> c_int;
    fn mmap(
        at: *mut c_void,
        length: usize,
        protection: c_int,
        flags: c_int,
        fd: c_int,
        offset: i64,
    ) -> *mut c_void;
    fn mprotect(at: *mut c_void, length: usize, protection: c_int) -> c_int;
    fn personality(persona: c_ulong) -> c_int;
    fn prctl(option: c_int, ...) -> c_int;
    fn sched_getaffinity(pid: c_int, size: usize, mask: *mut u64) -> c_int;
    fn setns(fd: c_int, kind: c_int) -> c_int;
    fn sethostname(name: *const c_char, length: usize) -> c_int;
    fn shmget(key: c_int, size: usize, flags: c_int) -> c_int;
    fn semget(key: c_int, count: c_int, flags: c_int) -> c_int;
    fn msgget(key: c_int, flags: c_int) -> c_int;
    fn socket(family: c_int, kind: c_int, protocol: c_int) -> c_int;
    fn syscall(number: c_long, ...) -> c_long;
    fn unshare(flags: c_int) -> c_int;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn _exit(status: c_int) -> !;
}

#[cfg(target_arch = "x86_64")]
mod numbers {
    pub const CLONE: i64 = 56;
    pub const INIT_MODULE: i64 = 175;
    pub const SETTIMEOFDAY: i64 = 164;
    pub const SCHED_SETSCHEDULER: i64 = 144;
    pub const SCHED_GETSCHEDULER: i64 = 145;
    pub const SCHED_GETPARAM: i64 = 143;
}
#[cfg(target_arch = "aarch64")]
mod numbers {
    pub const CLONE: i64 = 220;
    pub const INIT_MODULE: i64 = 105;
    pub const SETTIMEOFDAY: i64 = 170;
    pub const SCHED_SETSCHEDULER: i64 = 119;
    pub const SCHED_GETSCHEDULER: i64 = 120;
    pub const SCHED_GETPARAM: i64 = 121;
}

const PAGE: usize = 4096;
const PR_GET_SECUREBITS: c_int = 27;
const PR_GET_TIMERSLACK: c_int = 30;
const RESET_ON_FORK: i64 = 0x4000_0000;
const O_NOCTTY: c_int = 0o400;

fn check(result: i64) -> io::Result<i64> {
    match result {
        -1 => Err(io::Error::last_os_error()),
        result => Ok(result),
    }
}

/// Anonymous memory with `protection`.
fn memory(protection: c_int) -> io::Result<*mut c_void> {
    const PRIVATE_ANONYMOUS: c_int = 0x22;
    // SAFETY: the kernel chooses a place that nothing uses.
    let at = unsafe { mmap(null_mut(), PAGE, protection, PRIVATE_ANONYMOUS, -1, 0) };
    check(at as i64).map(|_| at)
}

/// A virtual console that no login uses.
fn console() -> io::Result<std::fs::File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(O_NOCTTY)
        .open("/dev/tty9")
}

/// A child that starts with `flags` and ends at once.
fn child(flags: u64) -> io::Result<i64> {
    const SIGCHLD: u64 = 17;
    // SAFETY: the child shares no memory and uses none before it ends.
    let pid = check(unsafe { syscall(numbers::CLONE, flags | SIGCHLD, 0u64, 0u64, 0u64, 0u64) })?;
    if pid == 0 {
        unsafe { _exit(0) };
    }
    // SAFETY: no status is asked for.
    check(unsafe { waitpid(pid as c_int, null_mut(), 0) }.into())
}

fn values(what: &str) -> Option<String> {
    // SAFETY: what the calls write to outlives them.
    let value = unsafe {
        match what {
            "scheduler" => {
                let policy = syscall(numbers::SCHED_GETSCHEDULER, 0) & !RESET_ON_FORK;
                let mut priority: c_int = -1;
                syscall(numbers::SCHED_GETPARAM, 0, &raw mut priority);
                format!("{policy} {priority}")
            }
            "reset" => {
                let reset = syscall(numbers::SCHED_GETSCHEDULER, 0) & RESET_ON_FORK != 0;
                reset.to_string()
            }
            "cpus" => {
                let mut mask = 0u64;
                sched_getaffinity(0, 8, &mut mask);
                format!("{mask:b}")
            }
            "slack" => prctl(PR_GET_TIMERSLACK).to_string(),
            "securebits" => format!("{:#x}", prctl(PR_GET_SECUREBITS)),
            "now" => {
                let mut now = [0; 2];
                clock_gettime(1, &mut now);
                (now[0] * 1_000_000 + now[1] / 1000).to_string()
            }
            "ipc" => {
                let count = |kind: &str| {
                    let table = std::fs::read_to_string(format!("/proc/sysvipc/{kind}"));
                    table.unwrap_or_default().lines().skip(1).count()
                };
                format!("{} {} {}", count("shm"), count("sem"), count("msg"))
            }
            "console" => {
                const KDGETMODE: c_ulong = 0x4b3b;
                const KDGKBMODE: c_ulong = 0x4b44;
                let console = console().expect("open the console");
                let (mut shows, mut keys): (c_int, c_int) = (-1, -1);
                ioctl(console.as_raw_fd(), KDGETMODE, &raw mut shows);
                ioctl(console.as_raw_fd(), KDGKBMODE, &raw mut keys);
                format!("{shows} {keys}")
            }
            _ => return None,
        }
    };
    Some(value)
}

/// The service is pinned to one CPU. Two busy threads on it cause stalls.
fn pressure(resource: &str) -> io::Result<i64> {
    use cases::supervise::{poll, POLLPRI};
    use std::io::Write;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(std::env::var(format!("{resource}_PRESSURE_WATCH")).unwrap())?;
    let trigger = std::env::var(format!("{resource}_PRESSURE_WRITE")).unwrap();
    if resource != "CPU" {
        assert_eq!(trigger, "c29tZSAyMDAwMDAgMjAwMDAwMAA=");
        file.write_all(b"some 200000 2000000\0")?;
        return Ok(0);
    }
    assert_eq!(trigger, "c29tZSAxMDAwIDIwMDAwMDAA");
    file.write_all(b"some 1000 2000000\0")?;
    let done = AtomicBool::new(false);
    let events = std::thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    std::hint::spin_loop();
                }
            });
        }
        let events = poll(file.as_raw_fd(), POLLPRI, Duration::from_secs(5));
        done.store(true, Ordering::Relaxed);
        events
    });
    assert_eq!(events, POLLPRI);
    Ok(0)
}

fn attempt(what: &str) -> io::Result<i64> {
    match what {
        "pressure" => return pressure("CPU"),
        "io-pressure" => return pressure("IO"),
        "memory-pressure" => return pressure("MEMORY"),
        _ => {}
    }
    const READ_WRITE: c_int = 3;
    const READ_EXEC: c_int = 5;
    const READ_WRITE_EXEC: c_int = 7;
    let (what, value) = what.split_once(':').unwrap_or((what, ""));
    let decimal = value.parse::<c_int>().unwrap_or(-1);
    let bits = u64::from_str_radix(value, 16).unwrap_or(0);
    let zone = [decimal, 0];
    // SAFETY: the pointers are to what outlives each call.
    unsafe {
        check(match what {
            "socket" => socket(decimal, 2, 0).into(),
            "unshare" => unshare(bits as c_int).into(),
            "clone" => child(bits)?,
            "setns" => {
                let own = std::fs::File::open("/proc/self/ns/net")?;
                setns(std::os::fd::AsRawFd::as_raw_fd(&own), 0).into()
            }
            "mmap" => memory(READ_WRITE_EXEC)? as i64,
            "mprotect" => mprotect(memory(READ_WRITE)?, PAGE, READ_EXEC).into(),
            "realtime" => {
                let priority: c_int = 1;
                syscall(numbers::SCHED_SETSCHEDULER, 0, 1, &raw const priority)
            }
            // ADDR_NO_RANDOMIZE.
            "personality" => personality(0x4_0000).into(),
            "clock" => {
                let mut now = [0; 2];
                clock_gettime(0, &mut now);
                clock_settime(0, &now).into()
            }
            "zone" => syscall(numbers::SETTIMEOFDAY, 0u64, &raw const zone),
            "module" => syscall(numbers::INIT_MODULE, 0u64, 0u64, 0u64),
            "log" => {
                let mut text = [0; 256];
                klogctl(3, text.as_mut_ptr(), 256).into()
            }
            "hostname" => sethostname(c"probe".as_ptr(), 5).into(),
            "setuid" => {
                let path = CString::new(value)?;
                chmod(path.as_ptr(), 0o4755).into()
            }
            "open" => {
                OpenOptions::new()
                    .read(true)
                    .custom_flags(0o400)
                    .open(value)?;
                0
            }
            "openw" => {
                OpenOptions::new()
                    .write(true)
                    .custom_flags(0o400)
                    .open(value)?;
                0
            }
            "openrw" => {
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(0o400)
                    .open(value)?;
                0
            }
            "bind" => {
                let (protocol, address) = value.split_once(':').unwrap_or_default();
                match protocol {
                    "tcp" => drop(TcpListener::bind(address)?),
                    _ => drop(UdpSocket::bind(address)?),
                }
                0
            }
            "pty" => {
                const TIOCGPTN: c_ulong = 0x8004_5430;
                const TIOCSPTLCK: c_ulong = 0x4004_5431;
                let master = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(O_NOCTTY)
                    .open("/dev/ptmx")?;
                let unlock: c_int = 0;
                check(ioctl(master.as_raw_fd(), TIOCSPTLCK, &unlock).into())?;
                let mut number: u32 = 0;
                check(ioctl(master.as_raw_fd(), TIOCGPTN, &mut number).into())?;
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(O_NOCTTY)
                    .open(format!("/dev/pts/{number}"))?;
                0
            }
            "leave" => {
                const CREATE: c_int = 0o1600;
                let key = std::process::id() as c_int;
                check(shmget(key, PAGE, CREATE).into())?;
                check(semget(key, 1, CREATE).into())?;
                check(msgget(key, CREATE).into())?;
                std::fs::write("/dev/shm/left", "")?;
                0
            }
            "queue" => {
                let queue = epitaph::Queue::new(1 << 20);
                queue.map_err(|error| io::Error::from_raw_os_error(error.0))?;
                0
            }
            "graphics" => {
                const KDSETMODE: c_ulong = 0x4b3a;
                const KD_GRAPHICS: c_ulong = 1;
                const KDSKBMODE: c_ulong = 0x4b45;
                const K_OFF: c_ulong = 4;
                let console = console()?;
                check(ioctl(console.as_raw_fd(), KDSETMODE, KD_GRAPHICS).into())?;
                ioctl(console.as_raw_fd(), KDSKBMODE, K_OFF).into()
            }
            _ => return Err(io::Error::other("no such probe")),
        })
    }
}

fn main() -> ExitCode {
    let mut answers = Vec::new();
    for what in std::env::args().skip(1) {
        answers.push(values(&what).unwrap_or_else(|| match attempt(&what) {
            Ok(_) => "ok".to_string(),
            Err(error) => match error.raw_os_error() {
                Some(1) => "EPERM".to_string(),
                Some(2) => "ENOENT".to_string(),
                Some(6) => "ENXIO".to_string(),
                Some(12) => "ENOMEM".to_string(),
                Some(13) => "EACCES".to_string(),
                Some(22) => "EINVAL".to_string(),
                Some(38) => "ENOSYS".to_string(),
                Some(97) => "EAFNOSUPPORT".to_string(),
                _ => error.to_string(),
            },
        }));
    }
    println!("{}", answers.join(" "));
    ExitCode::SUCCESS
}
