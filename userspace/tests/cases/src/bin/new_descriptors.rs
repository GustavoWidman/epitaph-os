//! A call that opens a file takes the number for it before anything else. So
//! one that finds no free number leaves everything as it was, and while one
//! waits, its number is neither free nor open.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::mpsc;
use std::thread;

use cases::identity::{expect, isolated, must};
use cases::ipc::until_asleep;
use cases::raw::{at, call, text, Sys, CWD, EAGAIN, EBADF, EBUSY, EFAULT, EINVAL, EMFILE, ENOENT};
use cases::sys;
use cases::uring::{Op, Ring, Sqe};

const NOFILE: u64 = 7;
const O_WRONLY: u64 = 0o1;
const O_CREAT: u64 = 0o100;
const O_TRUNC: u64 = 0o1000;
const SOCK_NONBLOCK: u64 = 0o4000;
const F_DUPFD: u64 = 0;
const F_GETFD: u64 = 1;

const DIR: &str = "/tmp/new-descriptors";

fn limit(descriptors: u64) {
    let limit = [descriptors, 1024];
    let args = [0, NOFILE, limit.as_ptr() as u64, 0];
    must(call(Sys::prlimit64, args), "prlimit");
}

fn open(path: &str, flags: u64) -> Result<u64, i32> {
    call(Sys::openat, [CWD, at(&text(path)), flags, 0o600])
}

/// Runs `test` without a free descriptor, and with one again after it.
fn with_a_full_table(test: impl FnOnce()) {
    limit(1024);
    let next = must(File::open("/dev/null"), "/dev/null").as_raw_fd() as u64;
    limit(next);
    expect(open("/dev/null", 0), Err(EMFILE), "a full table");
    test();
    limit(1024);
    expect(open("/dev/null", 0), Ok(next), "the lowest free descriptor");
    must(call(Sys::close, [next]), "close");
}

fn accept(listener: &impl AsRawFd, flags: u64) -> Result<u64, i32> {
    call(Sys::accept4, [listener.as_raw_fd() as u64, 0, 0, flags])
}

/// Checks that the connection that `client` made is still there for
/// `listener` after an `accept` without a descriptor for it.
fn a_connection_waits(listener: &impl AsRawFd, mut client: impl Write, what: &str) {
    must(client.write_all(b"hello"), "write");
    with_a_full_table(|| {
        expect(accept(listener, 0), Err(EMFILE), what);
        expect(accept(listener, SOCK_NONBLOCK), Err(EMFILE), what);
        expect(accept(listener, 1), Err(EINVAL), "an unknown flag");
    });
    let server = must(accept(listener, 0), "accept");
    // SAFETY: the descriptor is new and nobody else has it.
    let mut server = unsafe { File::from_raw_fd(server as RawFd) };
    let mut said = [0; 5];
    must(server.read_exact(&mut said), "read");
    expect(&said, b"hello", "what the client said");
}

fn connections_wait() {
    isolated(|| {
        let listener = must(TcpListener::bind("127.0.0.1:0"), "bind");
        let to = must(listener.local_addr(), "getsockname");
        let client = must(TcpStream::connect(to), "connect");
        a_connection_waits(&listener, client, "a TCP connection");
        // Nobody waits for a connection without a descriptor for it.
        with_a_full_table(|| expect(accept(&listener, 0), Err(EMFILE), "no connection"));

        let name = format!("{DIR}/socket");
        let listener = must(UnixListener::bind(&name), "bind");
        let client = must(UnixStream::connect(&name), "connect");
        a_connection_waits(&listener, client, "a Unix connection");
    });
}

fn files_stay() {
    isolated(|| {
        let (new, old) = (format!("{DIR}/new"), format!("{DIR}/old"));
        must(fs::write(&old, "old"), "write");
        with_a_full_table(|| {
            let made = open(&new, O_CREAT | O_WRONLY);
            expect(made, Err(EMFILE), "a new file");
            let emptied = open(&old, O_TRUNC | O_WRONLY);
            expect(emptied, Err(EMFILE), "a file to empty");
            expect(open(&new, 0), Err(EMFILE), "a file that is not there");
            let args = [CWD, 1, 0, 0];
            expect(call(Sys::openat, args), Err(EMFILE), "a name nowhere");
        });
        expect(open(&new, 0), Err(ENOENT), "the new file");
        expect(must(fs::read(&old), "read"), b"old".to_vec(), "the old one");
    });
}

fn pipes_need_two() {
    isolated(|| {
        let next = must(File::open("/dev/null"), "/dev/null").as_raw_fd() as u64;
        limit(next + 1);
        let mut ends = [-1_i32; 2];
        let room = ends.as_mut_ptr() as u64;
        expect(call(Sys::pipe2, [room, 0]), Err(EMFILE), "one is free");
        expect(ends, [-1; 2], "the room for the numbers");
        limit(1024);
        expect(call(Sys::pipe2, [1, 0]), Err(EFAULT), "no room for them");
        must(call(Sys::pipe2, [room, 0]), "pipe2");
        let next = next as i32;
        expect(ends, [next, next + 1], "the lowest numbers");
    });
}

/// The same through a ring, for connections and files alike.
fn rings_too() {
    isolated(|| {
        let ring = Ring::new(8);
        let listener = must(TcpListener::bind("127.0.0.1:0"), "bind");
        let to = must(listener.local_addr(), "getsockname");
        let mut client = must(TcpStream::connect(to), "connect");
        must(client.write_all(b"hello"), "write");
        let new = format!("{DIR}/through-a-ring");
        let name = text(&new);
        with_a_full_table(|| {
            let accept = Sqe::new(Op::ACCEPT, 1).on(&listener);
            expect(ring.run(accept), -EMFILE, "a connection");
            let create = Sqe::new(Op::OPENAT, 2)
                .fd(CWD as i32)
                .at(at(&name), 0o600)
                .op_flags((O_CREAT | O_WRONLY) as u32);
            expect(ring.run(create), -EMFILE, "a new file");
        });
        expect(open(&new, 0), Err(ENOENT), "the new file");
        let server = must(accept(&listener, SOCK_NONBLOCK), "accept");
        // SAFETY: the descriptor is new and nobody else has it.
        let mut server = unsafe { File::from_raw_fd(server as RawFd) };
        let mut said = [0; 5];
        must(server.read_exact(&mut said), "read");
        expect(&said, b"hello", "what the client said");
    });
}

/// What others find at the number of an `accept` that waits.
fn numbers_are_kept() {
    isolated(|| {
        let listener = must(TcpListener::bind("127.0.0.1:0"), "bind");
        let to = must(listener.local_addr(), "getsockname");
        let null = must(File::open("/dev/null"), "/dev/null");
        let kept = null.as_raw_fd() as u64 + 1;
        let (tell, told) = mpsc::channel();
        let waits = thread::spawn(move || {
            must(tell.send(must(call(Sys::gettid, []), "gettid")), "send");
            (accept(&listener, 0), listener)
        });
        let waiter = must(told.recv(), "recv") as sys::Pid;
        // From a process of its own, which takes no number here.
        isolated(|| until_asleep(waiter));

        let next = must(File::open("/dev/null"), "/dev/null");
        expect(next.as_raw_fd() as u64, kept + 1, "the number after it");
        let from = null.as_raw_fd() as u64;
        expect(call(Sys::dup3, [from, kept, 0]), Err(EBUSY), "dup3 onto it");
        expect(call(Sys::dup3, [kept, 99, 0]), Err(EBADF), "dup3 of it");
        let args = [from, F_DUPFD, kept];
        let copy = must(call(Sys::fcntl, args), "F_DUPFD");
        expect(copy, kept + 2, "the lowest number from it on");
        must(call(Sys::close, [copy]), "close");
        expect(call(Sys::fcntl, [kept, F_GETFD]), Err(EBADF), "F_GETFD");
        expect(call(Sys::close, [kept]), Err(EBADF), "close");
        expect(
            call(Sys::close_range, [kept, kept, 0]),
            Ok(0),
            "close_range",
        );
        let listed = fs::symlink_metadata(format!("/proc/self/fd/{kept}"));
        expect(listed.is_ok(), false, "its entry in /proc/self/fd");
        isolated(|| {
            let own = must(File::open("/dev/null"), "/dev/null");
            expect(own.as_raw_fd() as u64, kept, "the number in a child");
        });

        let _client = must(TcpStream::connect(to), "connect");
        let (server, _listener) = waits.join().expect("the thread ends");
        expect(server, Ok(kept), "the number it got");
        // SAFETY: the descriptor is open and nobody else has it.
        drop(unsafe { OwnedFd::from_raw_fd(kept as RawFd) });
        expect(open("/dev/null", 0), Ok(kept), "the number once closed");
    });
}

/// An `accept` that fails gives its number back.
fn numbers_come_back() {
    isolated(|| {
        let listener = must(TcpListener::bind("127.0.0.1:0"), "bind");
        must(listener.set_nonblocking(true), "O_NONBLOCK");
        let next = must(File::open("/dev/null"), "/dev/null").as_raw_fd() as u64;
        for _ in 0..3 {
            expect(accept(&listener, 0), Err(EAGAIN), "no connection");
            let missing = open("/tmp/new-descriptors/missing", 0);
            expect(missing, Err(ENOENT), "a file that is not there");
        }
        expect(open("/dev/null", 0), Ok(next), "the lowest number");
    });
}

fn main() {
    must(fs::create_dir_all(DIR), DIR);
    connections_wait();
    files_stay();
    rings_too();
    pipes_need_two();
    numbers_are_kept();
    numbers_come_back();
    must(fs::remove_dir_all(DIR), DIR);
}
