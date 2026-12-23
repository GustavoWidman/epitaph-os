//! However a `sendfile` to a TCP socket ends, it returns as many bytes as go to
//! the other end, those are the file's, and none is lost or sent twice: with
//! no room, at the end of the file, by a signal, with a dead peer, and in a file
//! that changes meanwhile. On one machine and over a network.

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read};
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use cases::identity::expect;
use cases::ipc::{catch, interrupt};
use cases::namespaces::must;
use cases::net::{pattern, set_opt, SOL_SOCKET, SO_LINGER};
use cases::networks::Machine;
use cases::raw::{call, Sys, EAGAIN};
use cases::{fail, sys};

/// More than the buffers of both ends take.
const SIZE: usize = 24 << 20;
const PATH: &str = "/tmp/sendfile-ends";
const PAGE: usize = 4096;
const SIGUSR1: i32 = 10;
const SIGKILL: i32 = 9;
const EPIPE: i32 = 32;
const ECONNRESET: i32 = 104;

/// The machines of the two ends.
type Ends<'a> = Option<(&'a Machine, &'a Machine)>;

fn main() {
    catch(SIGUSR1, sys::SA_RESTART);
    let bytes = pattern(3, SIZE);
    must(std::fs::write(PATH, &bytes), PATH);
    let file = must(File::open(PATH), PATH);
    let (one, other) = (Machine::new(), Machine::new());
    one.join("a", &other, "b");
    one.address("a", "10.3.0.1/24");
    other.address("b", "10.3.0.2/24");
    for ends in [None, Some((&one, &other))] {
        ranges(ends, &file, &bytes);
        full(ends, &file, &bytes);
        slow(ends, &file, &bytes);
        by_a_signal(ends, &file, &bytes);
        among_signals(ends, &file, &bytes);
        by_death(ends, &file, &bytes);
        to_the_dead(ends, &file);
        in_a_file_that_changes(ends, &bytes);
    }
    must(std::fs::remove_file(PATH), PATH);
}

fn connect(ends: Ends) -> (TcpStream, TcpStream) {
    let bind = |address| must(TcpListener::bind(address), "bind");
    let listener = match ends {
        None => bind("127.0.0.1:0"),
        Some((_, there)) => there.on(|| bind("10.3.0.2:0")),
    };
    let address = must(listener.local_addr(), "an address");
    let connect = || must(TcpStream::connect(address), "connect");
    let sender = match ends {
        None => connect(),
        Some((here, _)) => here.on(connect),
    };
    (sender, must(listener.accept(), "accept").0)
}

/// Sends up to `count` bytes from `offset` on, which it moves.
fn sendfile(to: &TcpStream, file: &File, count: usize, offset: &mut usize) -> Result<usize, i32> {
    let mut at = *offset as i64;
    let args = [
        to.as_raw_fd() as u64,
        file.as_raw_fd() as u64,
        &raw mut at as u64,
        count as u64,
    ];
    let sent = call(Sys::sendfile, args).map(|sent| sent as usize);
    let moved = at as usize - *offset;
    expect(moved, sent.unwrap_or(0), "how far the offset moved");
    *offset = at as usize;
    sent
}

/// Reads to the end, and slowly if asked.
fn read(mut from: TcpStream, is_slow: bool) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let (mut got, mut buffer) = (Vec::new(), vec![0; 100_000]);
        loop {
            match from.read(&mut buffer) {
                Ok(0) => return got,
                Ok(count) => got.extend_from_slice(&buffer[..count]),
                Err(err) if err.kind() == ErrorKind::ConnectionReset => return got,
                Err(err) => fail(err),
            }
            if is_slow {
                thread::sleep(Duration::from_micros(300));
            }
        }
    })
}

fn got(reader: thread::JoinHandle<Vec<u8>>) -> Vec<u8> {
    let end = reader.join();
    end.unwrap_or_else(|_| fail("the reader panicked"))
}

/// Compares without printing megabytes.
fn same(got: &[u8], want: &[u8], what: &str) {
    expect(got.len(), want.len(), what);
    let other = got.iter().zip(want).position(|(got, want)| got != want);
    expect(other, None, what);
}

/// Pieces that begin and end anywhere, and past the end of the file.
fn ranges(ends: Ends, file: &File, bytes: &[u8]) {
    let (sender, receiver) = connect(ends);
    let reader = read(receiver, false);
    let mut want = Vec::new();
    let sizes = [
        1,
        100,
        PAGE - 1,
        PAGE,
        PAGE + 1,
        5000,
        65_159,
        65_160,
        65_161,
    ];
    for (from, count) in sizes
        .iter()
        .flat_map(|&count| [0, 1, PAGE - 1, 70_000].map(|from| (from, count)))
        .chain([(5, 65_536), (0, 1 << 20), (77, 3 << 20)])
    {
        let mut offset = from;
        let sent = sendfile(&sender, file, count, &mut offset);
        expect(sent, Ok(count), "a piece of a file");
        want.extend_from_slice(&bytes[from..from + count]);
    }
    for left in [0, 1, PAGE, 100_000] {
        let from = bytes.len() - left;
        let mut offset = from;
        let sent = sendfile(&sender, file, 1 << 30, &mut offset);
        expect(sent, Ok(left), "the rest of a file");
        want.extend_from_slice(&bytes[from..]);
    }
    drop(sender);
    same(&got(reader), &want, "pieces");
}

/// A socket that may not wait takes what it has room for.
fn full(ends: Ends, file: &File, bytes: &[u8]) {
    let (sender, receiver) = connect(ends);
    must(sender.set_nonblocking(true), "O_NONBLOCK");
    let mut offset = 0;
    // What was sent arrives a little later over a network, and makes room.
    let mut times_full = 0;
    while times_full < 20 {
        match sendfile(&sender, file, SIZE - offset, &mut offset) {
            Ok(_) => times_full = 0,
            Err(EAGAIN) => {
                times_full += 1;
                thread::sleep(Duration::from_millis(2));
            }
            Err(err) => fail(format!("sendfile without room gave {err}")),
        }
        expect(offset < SIZE, true, "a socket that gets full");
    }
    // There is nothing to wait for at the end of the file.
    must(sender.set_nonblocking(false), "O_NONBLOCK");
    let sent = sendfile(&sender, file, PAGE, &mut SIZE.clone());
    expect(sent, Ok(0), "the end of a file with a full socket");
    let reader = read(receiver, false);
    drop(sender);
    same(&got(reader), &bytes[..offset], "until the socket was full");
}

/// The same with a reader that makes room bit by bit.
fn slow(ends: Ends, file: &File, bytes: &[u8]) {
    let (sender, receiver) = connect(ends);
    must(sender.set_nonblocking(true), "O_NONBLOCK");
    let reader = read(receiver, true);
    let mut offset = 0;
    while offset < SIZE {
        match sendfile(&sender, file, SIZE - offset, &mut offset) {
            Ok(1..) => {}
            Err(EAGAIN) => {
                use cases::net::{poll_one, POLLOUT};
                must(poll_one(&sender, POLLOUT, -1), "poll");
            }
            other => fail(format!("sendfile to a slow reader gave {other:?}")),
        }
    }
    drop(sender);
    same(&got(reader), bytes, "a slow reader");
}

/// A signal ends a call that waits for room, with what was sent until then.
fn by_a_signal(ends: Ends, file: &File, bytes: &[u8]) {
    let (sender, receiver) = connect(ends);
    let (mut from, to) = must(std::io::pipe(), "pipe");
    let child = sys::spawn(|| {
        let mut offset = 0;
        let sent = sendfile(&sender, file, SIZE, &mut offset);
        let sent = sent.unwrap_or_else(|err| fail(format!("a signal gave {err}")));
        must(
            std::io::Write::write_all(&mut &to, &sent.to_ne_bytes()),
            "write",
        );
        0
    });
    interrupt(child, SIGUSR1);
    expect(sys::exit_code(sys::wait(child)), Some(0), "the sender");
    let mut sent = [0; 8];
    must(from.read_exact(&mut sent), "read");
    let sent = usize::from_ne_bytes(sent);
    expect((1..SIZE).contains(&sent), true, "a part of the file");
    let reader = read(receiver, false);
    drop(sender);
    same(&got(reader), &bytes[..sent], "until a signal");
}

/// Many signals, at any place in the call.
fn among_signals(ends: Ends, file: &File, bytes: &[u8]) {
    let (sender, receiver) = connect(ends);
    let reader = read(receiver, false);
    let is_over = AtomicBool::new(false);
    let me = must(call(Sys::gettid, []), "gettid");
    let mut offset = 0;
    thread::scope(|scope| {
        scope.spawn(|| {
            while !is_over.load(Ordering::Relaxed) {
                let process = u64::from(std::process::id());
                must(call(Sys::tgkill, [process, me, SIGUSR1 as u64]), "tgkill");
                thread::sleep(Duration::from_micros(100));
            }
        });
        while offset < SIZE {
            let sent = sendfile(&sender, file, SIZE - offset, &mut offset);
            expect(matches!(sent, Ok(1..)), true, "some of the file");
        }
        is_over.store(true, Ordering::Relaxed);
    });
    drop(sender);
    same(&got(reader), bytes, "among signals");
}

/// What a killed program sent is the beginning of the file.
fn by_death(ends: Ends, file: &File, bytes: &[u8]) {
    let (sender, receiver) = connect(ends);
    let child = sys::spawn(|| {
        let _ = sendfile(&sender, file, SIZE, &mut 0);
        1
    });
    drop(sender);
    cases::ipc::until_asleep(child);
    must(call(Sys::kill, [child as u64, SIGKILL as u64]), "kill");
    expect(sys::exit_code(sys::wait(child)), None, "a killed sender");
    let got = got(read(receiver, false));
    expect((1..SIZE).contains(&got.len()), true, "a part of the file");
    same(&got, &bytes[..got.len()], "until the sender was killed");
}

/// A peer that is gone ends a call that waits.
fn to_the_dead(ends: Ends, file: &File) {
    let (sender, receiver) = connect(ends);
    let dies = thread::spawn(move || {
        thread::sleep(Duration::from_millis(50));
        must(
            set_opt(&receiver, SOL_SOCKET, SO_LINGER, &[1i32, 0]),
            "SO_LINGER",
        );
    });
    let mut offset = 0;
    let sent = sendfile(&sender, file, SIZE, &mut offset);
    expect(matches!(sent, Ok(1..)), true, "what went before the end");
    let first = sendfile(&sender, file, PAGE, &mut offset);
    expect(
        matches!(first, Err(ECONNRESET | EPIPE)),
        true,
        "a reset connection",
    );
    let sent = sendfile(&sender, file, PAGE, &mut offset);
    expect(sent, Err(EPIPE), "a connection that is over");
    must(dies.join().map_err(|_| "panicked"), "the peer");
}

/// The file is cut, or grows, while the call waits for the reader.
fn in_a_file_that_changes(ends: Ends, bytes: &[u8]) {
    let path = "/tmp/sendfile-changes";
    let (short, long) = (SIZE / 2 + 1234, SIZE / 2 + 9 * PAGE + 17);
    for (from, to) in [(SIZE, short), (long, SIZE)] {
        must(std::fs::write(path, &bytes[..from]), path);
        let file = must(OpenOptions::new().read(true).write(true).open(path), path);
        let (sender, receiver) = connect(ends);
        let changed = must(file.try_clone(), "dup");
        let more = bytes[from.min(to)..to].to_vec();
        let reader = thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            match more.is_empty() {
                true => must(changed.set_len(to as u64), "ftruncate"),
                false => must(changed.write_all_at(&more, from as u64), "pwrite"),
            }
            got(read(receiver, true))
        });
        let mut offset = 0;
        loop {
            match sendfile(&sender, &file, SIZE, &mut offset) {
                Ok(0) => break,
                Ok(_) => {}
                Err(err) => fail(format!("a file that changes gave {err}")),
            }
        }
        drop(sender);
        let got = got(reader);
        // Pages that were on their way may still go.
        let least = from.min(to);
        expect((least..=from.max(to)).contains(&offset), true, "its length");
        expect(got.len(), offset, "what came of a file that changes");
        same(&got[..least], &bytes[..least], "a file that changes");
    }
    must(std::fs::remove_file(path), path);
}
