//! A `sendfile` from a file that a program serves: while it waits for room in
//! the socket, others use the file and its server, and it can be killed. Where
//! the server fails it returns what went before.

use std::fs::{self, File};
use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::thread;
use std::time::{Duration, Instant};

use cases::identity::expect;
use cases::ipc::until_asleep;
use cases::namespaces::{inside, must};
use cases::net::pattern;
use cases::raw::{call, Sys, EIO};
use cases::served::{honest, Answer, Hook, Server, Setup, S_IFREG};
use cases::supervise::{alive, put_down};
use cases::{fail, sys};
use fuse::proto::{fopen, Opcode, ReadIn};

const HERE: &str = "/tmp/sendfile_served";
/// More than the buffers of both ends take.
const SIZE: usize = 24 << 20;
/// Where the server fails, amid a packet.
const BAD: usize = (1 << 20) + (5 << 12);
const PATIENCE: Duration = Duration::from_secs(5);

fn main() {
    inside(0, || {
        let bytes = pattern(5, SIZE);
        // From the pages of the kernel, and past them.
        for open_flags in [0, fopen::DIRECT_IO] {
            let setup = Setup {
                open_flags,
                ..Setup::default()
            };
            let server = Server::start(HERE, setup, honest());
            server.tree().put("file", S_IFREG | 0o644, &bytes);
            asks_little(&server, &bytes);
            without_room(&server, &bytes);
            with_a_failure(&server, &bytes);
            server.end();
        }
    });
}

fn connect() -> (TcpStream, TcpStream) {
    let listener = must(TcpListener::bind("127.0.0.1:0"), "bind");
    let address = must(listener.local_addr(), "an address");
    let sender = must(TcpStream::connect(address), "connect");
    (sender, must(listener.accept(), "accept").0)
}

fn sendfile(to: &TcpStream, file: &File, offset: &mut i64, count: usize) -> Result<u64, i32> {
    let args = [
        to.as_raw_fd() as u64,
        file.as_raw_fd() as u64,
        offset as *mut i64 as u64,
        count as u64,
    ];
    call(Sys::sendfile, args)
}

/// Runs `work` in a process of its own, which has to end with 0 on time.
fn on_time(what: &str, work: impl FnOnce()) {
    let child = sys::spawn(|| {
        work();
        0
    });
    ends(child, what);
    expect(sys::exit_code(sys::wait(child)), Some(0), what);
}

fn ends(child: sys::Pid, what: &str) {
    let start = Instant::now();
    while alive(child) {
        if start.elapsed() > PATIENCE {
            put_down(child);
            fail(format!("{what}: not within {PATIENCE:?}"));
        }
        thread::sleep(Duration::from_millis(1));
    }
}

/// The size of the file is not asked for again before each packet.
fn asks_little(server: &Server, bytes: &[u8]) {
    const PART: usize = 1 << 20;
    let file = must(File::open(server.at("file")), "open");
    let (sender, mut receiver) = connect();
    let reader = thread::spawn(move || {
        let mut got = vec![0; PART];
        must(receiver.read_exact(&mut got), "read");
        got
    });
    let before = server.count(Opcode::Getattr);
    let sent = sendfile(&sender, &file, &mut 0, PART);
    let asked = server.count(Opcode::Getattr) - before;
    expect(sent, Ok(PART as u64), "a mebibyte");
    expect(asked <= 1, true, "at most one question for the size");
    let got = reader
        .join()
        .unwrap_or_else(|_| fail("the reader panicked"));
    expect(got == bytes[..PART], true, "the bytes");
}

/// Nobody reads from the socket, as when that is the server's own business.
fn without_room(server: &Server, bytes: &[u8]) {
    let file = must(File::open(server.at("file")), "open");
    let (sender, receiver) = connect();
    let child = sys::spawn(|| {
        let _ = sendfile(&sender, &file, &mut 0, SIZE);
        1
    });
    until_asleep(child);
    on_time("a read beside the call", || {
        let got = must(fs::read(server.at("file")), "read");
        expect(got == bytes, true, "the file");
    });
    on_time("a write beside the call", || {
        let there = File::options().write(true).open(server.at("file"));
        let there = must(there, "open for writing");
        must(there.write_all_at(&bytes[..100], 0), "write");
    });
    expect(alive(child), true, "a call without room waits");
    must(call(Sys::kill, [child as u64, 9]), "kill");
    ends(child, "the end of a killed sender");
    let status = sys::wait(child);
    expect(sys::term_signal(status), Some(sys::SIGKILL), "the sender");
    drop(receiver);
}

fn with_a_failure(server: &Server, bytes: &[u8]) {
    let failing: Hook = Box::new(|call, _| {
        if !call.is(Opcode::Read) {
            return None;
        }
        let read: ReadIn = call.head();
        let end = read.offset + u64::from(read.size);
        (end > BAD as u64).then_some(Answer::Fail(EIO))
    });
    server.tree().put("bad", S_IFREG | 0o644, bytes);
    server.set_hook(failing);
    let file = must(File::open(server.at("bad")), "open");
    let (sender, mut receiver) = connect();
    let reader = thread::spawn(move || {
        let mut got = Vec::new();
        must(receiver.read_to_end(&mut got), "read");
        got
    });
    let mut offset = 0;
    let sent = must(sendfile(&sender, &file, &mut offset, SIZE), "before it");
    expect(sent as i64, offset, "how far the offset moved");
    expect((1..=BAD as u64).contains(&sent), true, "what went before");
    let next = loop {
        match sendfile(&sender, &file, &mut offset, SIZE) {
            Ok(1..) => {}
            other => break other,
        }
    };
    expect(next, Err(EIO), "where the server fails");
    drop(sender);
    let got = reader
        .join()
        .unwrap_or_else(|_| fail("the reader panicked"));
    expect(got.len(), offset as usize, "what arrived");
    expect(
        got == bytes[..got.len()],
        true,
        "the bytes before the failure",
    );
    server.set_hook(honest());
}
