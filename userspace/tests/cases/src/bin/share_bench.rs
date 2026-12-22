//! What calls cost that a program makes from several threads at once, each
//! thread with files, sockets and memory of its own: whatever the kernel
//! keeps for all of them together shows as a difference between the first
//! number and the others. Each call prints `bench <name> <value> ns` for one
//! thread alone, with `_threads` for up to four of one process, and with
//! `_processes` for as many of a process each, to /dev/console, where it
//! lands in the boot's log on any kernel. The numbers are not judged: the
//! test passes whenever it runs to the end.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::os::unix::net::UnixStream;

use cases::bench::{self, by_processes, by_threads, nanos_for_a_while};
use cases::cpu;
use cases::identity::must;
use cases::raw::{call, Sys};

const THREADS: usize = 4;
const PAGE: usize = 4096;

/// One call, or a few that belong together.
type Round = Box<dyn FnMut()>;

/// Makes what a thread needs for its rounds, told apart from what others
/// have by the thread's number.
type Make = fn(usize) -> Round;

const ROUNDS: &[(&str, Make)] = &[
    ("nothing", nothing),
    ("user_id", user_id),
    ("signal_mask", signal_mask),
    ("descriptor_flags", descriptor_flags),
    ("read_file", read_file),
    ("write_file", write_file),
    ("read_shared", read_shared),
    ("counter", counter),
    ("pipe", pipe),
    ("unix_stream", unix_stream),
    ("udp", udp),
    ("tcp", tcp),
    ("poll", poll),
    ("epoll_add", epoll_add),
    ("stat", stat),
    ("open", open),
    ("duplicate", duplicate),
    ("wake_nobody", wake_nobody),
    ("touch_page", touch_page),
    ("map_page", map_page),
    ("read_zeroes", read_zeroes),
];

fn main() {
    let mut report = bench::report();
    let threads = cpu::usable().len().min(THREADS);
    must(fs::create_dir_all("/tmp/share"), "/tmp/share");
    for of in 0..threads {
        must(fs::write(own_file(of), [b'x'; PAGE]), "a file");
    }
    for (name, make) in ROUNDS {
        report(name, nanos_for_a_while(make(0)), "ns");
        if threads > 1 {
            let each = by_threads(threads, make);
            report(&format!("{name}_threads"), each, "ns");
            let each = by_processes(threads, make);
            report(&format!("{name}_processes"), each, "ns");
        }
    }
    must(fs::remove_dir_all("/tmp/share"), "/tmp/share");
}

fn own_file(of: usize) -> String {
    format!("/tmp/share/{of}")
}

fn nothing(_: usize) -> Round {
    Box::new(|| {
        must(call(Sys::getppid, []), "getppid");
    })
}

fn user_id(_: usize) -> Round {
    Box::new(|| {
        must(call(Sys::getuid, []), "getuid");
    })
}

fn signal_mask(_: usize) -> Round {
    const SIG_BLOCK: u64 = 0;
    Box::new(|| {
        let mut old = 0_u64;
        let args = [SIG_BLOCK, 0, &raw mut old as u64, 8];
        must(call(Sys::rt_sigprocmask, args), "rt_sigprocmask");
    })
}

fn descriptor_flags(of: usize) -> Round {
    const F_GETFD: u64 = 1;
    let file = must(File::open(own_file(of)), "open");
    Box::new(move || {
        let args = [file.as_raw_fd() as u64, F_GETFD];
        must(call(Sys::fcntl, args), "F_GETFD");
    })
}

fn read_file(of: usize) -> Round {
    let file = must(File::open(own_file(of)), "open");
    Box::new(move || must(file.read_exact_at(&mut [0; 16], 0), "pread"))
}

fn write_file(of: usize) -> Round {
    let file = must(File::options().write(true).open(own_file(of)), "open");
    Box::new(move || must(file.write_all_at(&[b'y'; 16], 0), "pwrite"))
}

/// Everybody reads the same file, each through a description of its own.
fn read_shared(_: usize) -> Round {
    read_file(0)
}

fn counter(_: usize) -> Round {
    let mut counter = must(eventfd(), "eventfd");
    Box::new(move || {
        must(counter.write_all(&1_u64.to_ne_bytes()), "write");
        must(counter.read_exact(&mut [0; 8]), "read");
    })
}

fn eventfd() -> Result<File, i32> {
    use std::os::fd::FromRawFd;
    let fd = call(Sys::eventfd2, [0, 0])?;
    // SAFETY: the descriptor is new and nobody else has it.
    Ok(unsafe { File::from_raw_fd(fd as i32) })
}

fn pipe(_: usize) -> Round {
    let (mut from, mut to) = must(std::io::pipe(), "pipe");
    Box::new(move || {
        must(to.write_all(b"one message"), "write");
        must(from.read_exact(&mut [0; 11]), "read");
    })
}

fn unix_stream(_: usize) -> Round {
    let (mut here, mut there) = must(UnixStream::pair(), "socketpair");
    Box::new(move || {
        must(here.write_all(b"one message"), "write");
        must(there.read_exact(&mut [0; 11]), "read");
    })
}

fn udp(_: usize) -> Round {
    let socket = must(UdpSocket::bind("127.0.0.1:0"), "bind");
    let own = must(socket.local_addr(), "getsockname");
    must(socket.connect(own), "connect");
    Box::new(move || {
        must(socket.send(b"one message"), "send");
        must(socket.recv(&mut [0; 16]), "recv");
    })
}

fn tcp(_: usize) -> Round {
    let listener = must(TcpListener::bind("127.0.0.1:0"), "bind");
    let mut here = must(
        TcpStream::connect(must(listener.local_addr(), "getsockname")),
        "connect",
    );
    let (mut there, _) = must(listener.accept(), "accept");
    must(here.set_nodelay(true), "TCP_NODELAY");
    Box::new(move || {
        must(here.write_all(b"one message"), "write");
        must(there.read_exact(&mut [0; 11]), "read");
    })
}

/// A counter that goes into an epoll and out again.
fn epoll_add(_: usize) -> Round {
    const EPOLL_CTL_ADD: u64 = 1;
    const EPOLL_CTL_DEL: u64 = 2;
    let epoll = must(call(Sys::epoll_create1, [0]), "epoll_create1");
    let counter = must(eventfd(), "eventfd");
    Box::new(move || {
        let mut event = readable();
        let fd = counter.as_raw_fd() as u64;
        for control in [EPOLL_CTL_ADD, EPOLL_CTL_DEL] {
            let args = [epoll, control, fd, event.as_mut_ptr() as u64];
            must(call(Sys::epoll_ctl, args), "epoll_ctl");
        }
    })
}

/// `epoll_wait` that finds one of eight counters ready.
fn poll(_: usize) -> Round {
    const EPOLL_CTL_ADD: u64 = 1;
    let epoll = must(call(Sys::epoll_create1, [0]), "epoll_create1");
    let counters: Vec<File> = (0..8).map(|_| must(eventfd(), "eventfd")).collect();
    for counter in &counters {
        let mut event = readable();
        let fd = counter.as_raw_fd() as u64;
        let args = [epoll, EPOLL_CTL_ADD, fd, event.as_mut_ptr() as u64];
        must(call(Sys::epoll_ctl, args), "EPOLL_CTL_ADD");
    }
    must((&counters[3]).write_all(&1_u64.to_ne_bytes()), "write");
    let mut events = [0_u64; 16];
    Box::new(move || {
        let _open = &counters;
        let none = [0_u64; 2];
        let args = [
            epoll,
            events.as_mut_ptr() as u64,
            8,
            none.as_ptr() as u64,
            0,
            0,
        ];
        let ready = must(call(Sys::epoll_pwait2, args), "epoll_pwait2");
        assert_eq!(ready, 1);
    })
}

/// An `epoll_event` that asks for input, in the layout of either
/// architecture: the events come first.
fn readable() -> [u32; 4] {
    const EPOLLIN: u32 = 1;
    [EPOLLIN, 0, 0, 0]
}

fn stat(of: usize) -> Round {
    let path = own_file(of);
    Box::new(move || {
        must(fs::metadata(&path), "stat");
    })
}

fn open(of: usize) -> Round {
    let path = own_file(of);
    Box::new(move || drop(must(File::open(&path), "open")))
}

fn duplicate(of: usize) -> Round {
    let file = must(File::open(own_file(of)), "open");
    Box::new(move || drop(must(file.try_clone(), "dup")))
}

fn wake_nobody(_: usize) -> Round {
    const FUTEX_WAKE_PRIVATE: u64 = 1 | 128;
    let word = Box::new(0_u32);
    Box::new(move || {
        let args = [&raw const *word as u64, FUTEX_WAKE_PRIVATE, 1, 0, 0, 0];
        must(call(Sys::futex, args), "FUTEX_WAKE");
    })
}

const PROT_READ_WRITE: u64 = 3;
const MAP_PRIVATE_ANONYMOUS: u64 = 0x22;

fn map(bytes: usize) -> u64 {
    let args = [
        0,
        bytes as u64,
        PROT_READ_WRITE,
        MAP_PRIVATE_ANONYMOUS,
        u64::MAX,
        0,
    ];
    must(call(Sys::mmap, args), "mmap")
}

fn touch(page: u64) {
    // SAFETY: the page is mapped for writing, and only this thread knows it.
    unsafe { (page as *mut u8).write_volatile(1) };
}

/// Gives a page back and has another one made by writing to it.
fn touch_page(_: usize) -> Round {
    const MADV_DONTNEED: u64 = 4;
    let page = map(PAGE);
    Box::new(move || {
        touch(page);
        let args = [page, PAGE as u64, MADV_DONTNEED];
        must(call(Sys::madvise, args), "MADV_DONTNEED");
    })
}

/// Reads 64 pages that nobody wrote to, for which there may be one page of
/// zeroes for all.
fn read_zeroes(_: usize) -> Round {
    const MADV_DONTNEED: u64 = 4;
    const PAGES: usize = 64;
    let pages = map(PAGES * PAGE);
    Box::new(move || {
        for page in 0..PAGES {
            // SAFETY: the mapping is this thread's own and large enough.
            unsafe { ((pages as usize + page * PAGE) as *const u8).read_volatile() };
        }
        let args = [pages, (PAGES * PAGE) as u64, MADV_DONTNEED];
        must(call(Sys::madvise, args), "MADV_DONTNEED");
    })
}

fn map_page(_: usize) -> Round {
    Box::new(|| {
        let page = map(PAGE);
        touch(page);
        must(call(Sys::munmap, [page, PAGE as u64]), "munmap");
    })
}
