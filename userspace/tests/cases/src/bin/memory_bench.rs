// standalone: Executes itself through /proc/self/exe.
//! What a thing that does nothing costs in memory: a sleeping process, an
//! open pipe, an empty file. Each is made hundreds of times, after a few that
//! pay for what they share, and prints two lines to /dev/console: `bench
//! memory_<name> <value> KiB`, what one more took, and `bench
//! memory_<name>_left <value> KiB`, what all of them left behind once they
//! were gone. The numbers are not judged: the test passes whenever it runs
//! to the end.

use std::ffi::c_int;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use cases::groups::Group;
use cases::memory::{Region, MAP_ANONYMOUS, MAP_PRIVATE, PROT_READ, PROT_RW};
use cases::namespaces::{enter, mount, umount, unshare};
use cases::raw::{call, Sys};
use cases::supervise::{close, put_down, sleeper};
use cases::{ev, fail, sys};

const CLONE_NEWNET: u64 = 0x4000_0000;
const MNT_DETACH: u64 = 2;
const RLIMIT_NOFILE: u64 = 7;
/// Made first, so that the caches and tables they all share are there.
const FIRST: usize = 32;
const DIR: &str = "/tmp/memory_bench";
/// As which argument the program sleeps and does nothing else.
const SLEEP: &str = "sleep";

extern "C" {
    fn execl(path: *const u8, arg: *const u8, ...) -> c_int;
}

/// The free memory in KiB. Linux does not count what its CPUs keep at hand,
/// which `/proc/zoneinfo` has.
fn free() -> f64 {
    let mut text = [0; 32 << 10];
    let mut read = |path: &str| {
        let file = File::open(path).and_then(|mut file| {
            let mut len = 0;
            loop {
                match file.read(&mut text[len..])? {
                    0 => return io::Result::Ok(len),
                    more => len += more,
                }
            }
        });
        file.map(|len| String::from_utf8_lossy(&text[..len]).into_owned())
    };
    let numbers = |text: &str, name: &str| -> u64 {
        text.lines()
            .filter_map(|line| line.trim_start().strip_prefix(name))
            .filter_map(|rest| rest.split_whitespace().next()?.parse::<u64>().ok())
            .sum()
    };
    let meminfo = read("/proc/meminfo").unwrap_or_else(|err| fail(format!("meminfo: {err}")));
    let held = read("/proc/zoneinfo").map_or(0, |zones| numbers(&zones, "count:") * 4);
    (numbers(&meminfo, "MemFree:") + held) as f64
}

/// The free memory once it stands still: a kernel may free what nobody uses
/// any more a little later.
fn settled() -> f64 {
    const STEP: Duration = Duration::from_millis(30);
    let mut last = free();
    for _ in 0..20 {
        thread::sleep(STEP);
        let now = free();
        if (now - last).abs() <= 16.0 {
            return now;
        }
        last = now;
    }
    last
}

struct Bench {
    console: Box<dyn Write>,
    /// What the counts are divided by, on a machine that takes its time.
    slowness: usize,
}

impl Bench {
    fn report(&mut self, name: &str, value: f64) {
        let _ = writeln!(self.console, "bench memory_{name} {value:.2} KiB");
    }

    /// Makes `count` of what `make` returns and drops them again.
    fn cost<T>(&mut self, name: &str, count: usize, mut make: impl FnMut(usize) -> T) {
        let count = count / self.slowness;
        // Its pages are there before anything is counted.
        let mut all: Vec<Option<T>> = Vec::new();
        all.resize_with(FIRST + count, || None);
        let start = settled();
        let (first, rest) = all.split_at_mut(FIRST);
        let fill = |things: &mut [Option<T>], from: usize, make: &mut dyn FnMut(usize) -> T| {
            for (n, thing) in things.iter_mut().enumerate() {
                *thing = Some(make(from + n));
            }
        };
        fill(first, 0, &mut make);
        let before = settled();
        fill(rest, FIRST, &mut make);
        let after = settled();
        self.report(name, (before - after) / count as f64);
        all.iter_mut().for_each(|thing| *thing = None);
        thread::sleep(Duration::from_millis(50));
        self.report(&format!("{name}_left"), start - settled());
    }
}

/// A child that is put down with this.
struct Child(sys::Pid);

impl Drop for Child {
    fn drop(&mut self) {
        put_down(self.0);
    }
}

/// A child that runs this program anew, asleep.
fn program(_: usize) -> Child {
    Child(sys::spawn(|| {
        // SAFETY: the strings end with a NUL and the arguments with a null.
        unsafe {
            execl(
                c"/proc/self/exe".as_ptr().cast(),
                c"memory_bench".as_ptr().cast(),
                c"sleep".as_ptr().cast::<u8>(),
                std::ptr::null::<u8>(),
            )
        }
    }))
}

/// A thread that sleeps until it is dropped.
struct Sleeper(Option<JoinHandle<()>>, Arc<AtomicBool>);

impl Sleeper {
    fn new(_: usize) -> Sleeper {
        let over = Arc::new(AtomicBool::new(false));
        let mine = over.clone();
        let sleep = move || {
            while !mine.load(Ordering::Acquire) {
                thread::park();
            }
        };
        let thread = thread::Builder::new().stack_size(16 << 10).spawn(sleep);
        Sleeper(Some(must(thread, "start a thread")), over)
    }
}

impl Drop for Sleeper {
    fn drop(&mut self) {
        self.1.store(true, Ordering::Release);
        if let Some(thread) = self.0.take() {
            thread.thread().unpark();
            let _ = thread.join();
        }
    }
}

/// Runs `undo` in the end.
struct Undo<F: FnMut()>(F);

impl<F: FnMut()> Drop for Undo<F> {
    fn drop(&mut self) {
        (self.0)();
    }
}

struct Fd(c_int);

impl Drop for Fd {
    fn drop(&mut self) {
        close(self.0);
    }
}

fn descriptor(result: Result<u64, i32>, what: &str) -> Fd {
    match result {
        Ok(fd) => Fd(fd as c_int),
        Err(errno) => fail(format!("{what} failed with {errno}")),
    }
}

fn must<T, E: std::fmt::Display>(result: Result<T, E>, what: &str) -> T {
    result.unwrap_or_else(|err| fail(format!("{what}: {err}")))
}

fn raise_descriptor_limit() {
    let limit = [16384u64, 16384];
    let args = [0, RLIMIT_NOFILE, limit.as_ptr() as u64, 0];
    must(call(Sys::prlimit64, args), "prlimit");
}

fn tcp_connection(listener: &TcpListener) -> (TcpStream, TcpStream) {
    let address = must(listener.local_addr(), "address");
    let client = must(TcpStream::connect(address), "connect");
    (client, must(listener.accept(), "accept").0)
}

fn file(name: &str, n: usize, contents: &[u8]) -> Undo<impl FnMut()> {
    let path = format!("{DIR}/{name}{n}");
    must(fs::write(&path, contents), "write a file");
    Undo(move || must(fs::remove_file(&path), "remove a file"))
}

fn mounted(n: usize) -> Undo<impl FnMut()> {
    let target = format!("{DIR}/on/{n}");
    must(mount("none", &target, "tmpfs", 0), "mount");
    Undo(move || must(umount(&target, MNT_DETACH).map(drop), "umount"))
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some(SLEEP) {
        loop {
            // SAFETY: plain call.
            unsafe { sys::pause() };
        }
    }
    raise_descriptor_limit();
    must(fs::create_dir_all(DIR), "mkdir");
    let mut bench = Bench {
        console: match fs::OpenOptions::new().write(true).open("/dev/console") {
            Ok(console) => Box::new(console),
            Err(_) => Box::new(io::stderr()),
        },
        slowness: if cases::emulated() { 8 } else { 1 },
    };

    bench.cost("process", 500, |_| Child(sleeper()));
    bench.cost("program", 500, program);
    bench.cost("thread", 1000, Sleeper::new);
    // The table of descriptors grows here, and stays with the process.
    drop((0..4096).map(|_| ev_fd()).collect::<Vec<_>>());
    bench.cost("descriptor", 1000, |_| {
        // SAFETY: plain call.
        Fd(unsafe { ev::dup(0) })
    });
    bench.cost("eventfd", 1000, |_| ev_fd());
    bench.cost("timerfd", 1000, |_| {
        descriptor(call(Sys::timerfd_create, [1, 0]), "timerfd_create")
    });
    bench.cost("pipe", 1000, |_| {
        let (read, write) = sys::pipe_pair();
        (Fd(read), Fd(write))
    });
    bench.cost("pipe_with_byte", 1000, |_| {
        let (read, write) = sys::pipe_pair();
        must(sys::write_all(write, b"x"), "write to a pipe");
        (Fd(read), Fd(write))
    });
    bench.cost("unix_pair", 1000, |_| must(UnixStream::pair(), "a pair"));
    let listener = must(TcpListener::bind("127.0.0.1:0"), "bind");
    bench.cost("tcp_connection", 500, |_| tcp_connection(&listener));
    let events: Vec<Fd> = (0..8).map(|_| ev_fd()).collect();
    bench.cost("epoll", 1000, |_| {
        // SAFETY: plain call.
        Fd(unsafe { ev::epoll_create1(0) })
    });
    bench.cost("epoll_of_8", 1000, |_| {
        // SAFETY: plain call.
        let epoll = Fd(unsafe { ev::epoll_create1(0) });
        for event in &events {
            ev::epoll_add(epoll.0, event.0, ev::EPOLLIN, 0);
        }
        epoll
    });
    // SAFETY: plain call.
    let epoll = Fd(unsafe { ev::epoll_create1(0) });
    bench.cost("watched_eventfd", 1000, |_| {
        let event = ev_fd();
        ev::epoll_add(epoll.0, event.0, ev::EPOLLIN, 0);
        event
    });
    bench.cost("open_file", 1000, |_| -> OwnedFd {
        must(File::open("/etc/passwd"), "open").into()
    });

    // A protection of its own keeps each from being one with its neighbour.
    bench.cost("mapping", 1000, |n| {
        let prot = if n % 2 == 0 { PROT_READ } else { PROT_RW };
        must(Region::map(1, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1), "map")
    });
    bench.cost("mapped_page", 1000, |_| {
        let page = Region::anonymous(1, MAP_PRIVATE);
        page.set(0, 1);
        page
    });

    bench.cost("file", 1000, |n| file("empty", n, b""));
    bench.cost("file_with_byte", 1000, |n| file("byte", n, b"x"));
    bench.cost("directory", 1000, |n| {
        let path = format!("{DIR}/dir{n}");
        must(fs::create_dir(&path), "mkdir");
        Undo(move || must(fs::remove_dir(&path), "rmdir"))
    });
    for n in 0..FIRST + 500 {
        must(fs::create_dir_all(format!("{DIR}/on/{n}")), "mkdir");
    }
    bench.cost("mount", 500, mounted);

    let own = must(File::open("/proc/self/ns/net"), "the network namespace");
    bench.cost("net_namespace", 100, |_| {
        must(unshare(CLONE_NEWNET), "unshare");
        must(File::open("/proc/self/ns/net"), "the new namespace")
    });
    let own = format!("/proc/self/fd/{}", own.as_raw_fd());
    must(enter(&own, CLONE_NEWNET), "go back");

    let top = Group::new("memory_bench", "+memory +pids +cpu");
    top.set("cgroup.subtree_control", "+memory +pids +cpu");
    bench.cost("cgroup", 200, |n| top.below(&n.to_string()));
    drop(top);
    must(fs::remove_dir_all(DIR), "rm");
}

fn ev_fd() -> Fd {
    // SAFETY: plain call.
    Fd(unsafe { ev::eventfd(0, 0) })
}
