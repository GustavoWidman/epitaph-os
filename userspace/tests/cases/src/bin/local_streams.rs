//! What the two ends of a connection on one machine send each other comes
//! whole and in order: in pieces of any size, held back or not, past a reader
//! that is slow or gone, and up to the end of either direction.

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, OwnedFd};
use std::thread;
use std::time::{Duration, Instant};

use cases::ev::{epoll_add, epoll_create1, epoll_events, EPOLLET, EPOLLIN, EPOLLOUT};
use cases::identity::expect;
use cases::net::*;
use cases::networks::eventually;

const FIONREAD: i32 = 0x541b;
const ECONNRESET: i32 = 104;
const MSG_MORE: i32 = 0x8000;
const QUIET: Duration = Duration::from_millis(50);

fn main() {
    for address in ["127.0.0.1:0", "[::1]:0"] {
        crowd(address);
        pieces(address);
    }
    held_back();
    full();
    slow_reader();
    smaller_room();
    half_closed();
    full_then_closed();
    unread();
    edges();
    turns();
    counts();
}

/// The two ends of a new connection: the one that connected comes first.
fn connection(address: &str) -> (TcpStream, TcpStream) {
    let listener = must(TcpListener::bind(address), "a listener");
    let to = must(listener.local_addr(), "its address");
    let near = must(TcpStream::connect(to), "a connection");
    let (far, _) = must(listener.accept(), "the connection");
    for end in [&near, &far] {
        must(end.set_nodelay(true), "TCP_NODELAY");
        must(
            end.set_read_timeout(Some(Duration::from_secs(5))),
            "a timeout",
        );
    }
    (near, far)
}

fn ready(stream: &TcpStream) -> i32 {
    let mut count = 0i32;
    // SAFETY: FIONREAD writes one int.
    let code = unsafe { raw::ioctl(stream.as_raw_fd(), FIONREAD, &mut count) };
    expect(code, 0, "FIONREAD");
    count
}

fn read(stream: &mut TcpStream, length: usize) -> Vec<u8> {
    let mut bytes = vec![0; length];
    must(stream.read_exact(&mut bytes), "a read");
    bytes
}

/// Byte by byte, with nobody reading until all were sent.
fn crowd(address: &str) {
    const BYTES: usize = 5000;
    let (mut near, mut far) = connection(address);
    let sent = pattern(1, BYTES);
    for byte in &sent {
        must(near.write_all(&[*byte]), "a byte");
    }
    eventually("the bytes ready", || ready(&far) == BYTES as i32);
    let mut peeked = [0; 100];
    let count = must(far.peek(&mut peeked), "a look");
    expect(&peeked[..count], &sent[..count], "what a look shows");
    expect(read(&mut far, BYTES) == sent, true, "the bytes");
    expect(ready(&far), 0, "the bytes left");
}

/// Both ways at once, in pieces of many sizes.
fn pieces(address: &str) {
    const SIZES: [usize; 9] = [1, 70_000, 3, 4096, 0, 65_483, 65_484, 200, 33];
    const LENGTH: usize = 4 << 20;
    let (near, far) = connection(address);
    let sends = |mut stream: TcpStream, which: u64| {
        thread::spawn(move || {
            let sent = pattern(which, LENGTH);
            let mut rest = &sent[..];
            for size in SIZES.iter().cycle() {
                let (piece, others) = rest.split_at(*size.min(&rest.len()));
                must(stream.write_all(piece), "a piece");
                rest = others;
                if rest.is_empty() {
                    return;
                }
            }
        })
    };
    let reads = |mut stream: TcpStream, which: u64| {
        thread::spawn(move || {
            let mut buffer = vec![0; 50_000];
            let mut got = Vec::new();
            for size in SIZES.iter().rev().cycle() {
                let room = (*size).clamp(1, buffer.len());
                let count = must(stream.read(&mut buffer[..room]), "a read");
                got.extend_from_slice(&buffer[..count]);
                if got.len() >= LENGTH {
                    break;
                }
            }
            expect(got == pattern(which, LENGTH), true, "a stream");
        })
    };
    let clone = |stream: &TcpStream| must(stream.try_clone(), "dup");
    let threads = [
        sends(clone(&near), 1),
        sends(clone(&far), 2),
        reads(far, 1),
        reads(near, 2),
    ];
    for thread in threads {
        expect(thread.join().is_ok(), true, "a thread");
    }
}

/// What waits for more goes ahead of what does not.
fn held_back() {
    let (mut near, mut far) = connection("127.0.0.1:0");
    must(near.write_all(b"a"), "a byte");
    must(send(&near, b"b", MSG_MORE), "MSG_MORE");
    must(near.write_all(b"c"), "a byte");
    must(set_int(&near, IPPROTO_TCP, TCP_CORK, 1), "TCP_CORK");
    must(near.write_all(b"d"), "a byte");
    must(near.write_all(b"e"), "a byte");
    expect(
        read(&mut far, 3),
        b"abc".to_vec(),
        "what nothing holds back",
    );
    must(far.set_read_timeout(Some(QUIET)), "a timeout");
    let corked = far.read(&mut [0; 8]).map_err(|error| error.kind());
    expect(corked, Err(ErrorKind::WouldBlock), "a read of what is held");
    must(set_int(&near, IPPROTO_TCP, TCP_CORK, 0), "TCP_CORK");
    must(near.write_all(b"f"), "a byte");
    expect(read(&mut far, 3), b"def".to_vec(), "what was held back");
}

/// Writes until the buffers are full, and returns what went in.
fn fill(stream: &mut TcpStream) -> Vec<u8> {
    let data = pattern(3, 10_000);
    let mut sent = Vec::new();
    loop {
        match stream.write(&data) {
            Ok(count) => sent.extend_from_slice(&data[..count]),
            Err(error) if error.kind() == ErrorKind::WouldBlock => return sent,
            Err(error) => cases::fail(format!("a write failed: {error}")),
        }
    }
}

/// A writer that does not wait hears of the room that a read makes.
fn full() {
    let (mut near, mut far) = connection("127.0.0.1:0");
    must(near.set_nonblocking(true), "O_NONBLOCK");
    for _ in 0..3 {
        let sent = fill(&mut near);
        expect(sent.len() > 100_000, true, "the room for what nobody reads");
        // SAFETY: plain call.
        let epoll = unsafe { epoll_create1(0) };
        epoll_add(epoll, near.as_raw_fd(), EPOLLOUT | EPOLLET, 7);
        expect(epoll_events(epoll, 0), vec![], "room");
        expect(must(poll_one(&near, POLLOUT, 0), "poll"), 0, "room");
        expect(read(&mut far, sent.len()) == sent, true, "what went in");
        expect(epoll_events(epoll, 2000), vec![(EPOLLOUT, 7)], "new room");
        expect(must(poll_one(&near, POLLOUT, 0), "poll"), POLLOUT, "room");
        // SAFETY: the test opened it.
        unsafe { cases::ev::close(epoll) };
    }
}

/// A writer that waits goes on as a slow reader makes room.
fn slow_reader() {
    const LENGTH: usize = 12 << 20;
    let (mut near, mut far) = connection("127.0.0.1:0");
    let writer = thread::spawn(move || must(near.write_all(&pattern(4, LENGTH)), "a write"));
    let mut got = Vec::new();
    let mut buffer = vec![0; 300_000];
    while got.len() < LENGTH {
        let count = must(far.read(&mut buffer), "a read");
        got.extend_from_slice(&buffer[..count]);
        if got.len() < LENGTH / 2 {
            thread::sleep(Duration::from_millis(1));
        }
    }
    expect(writer.join().is_ok(), true, "the writer");
    expect(got == pattern(4, LENGTH), true, "the stream");
}

/// A receive buffer that shrinks while bytes wait in it.
fn smaller_room() {
    let (mut near, mut far) = connection("127.0.0.1:0");
    must(near.set_nonblocking(true), "O_NONBLOCK");
    must(near.write_all(&pattern(5, 100_000)), "a write");
    must(set_int(&far, SOL_SOCKET, SO_RCVBUF, 4096), "SO_RCVBUF");
    must(set_int(&near, SOL_SOCKET, SO_SNDBUF, 4096), "SO_SNDBUF");
    let more = fill(&mut near);
    let first = read(&mut far, 100_000);
    expect(first == pattern(5, 100_000), true, "what came before");
    expect(read(&mut far, more.len()) == more, true, "what came after");
    must(near.set_nonblocking(false), "O_NONBLOCK");
    let writer = thread::spawn(move || must(near.write_all(&pattern(6, 30_000)), "a write"));
    expect(
        read(&mut far, 30_000) == pattern(6, 30_000),
        true,
        "a stream",
    );
    expect(writer.join().is_ok(), true, "the writer");
}

/// One direction ends while the other goes on.
fn half_closed() {
    let (mut near, mut far) = connection("127.0.0.1:0");
    for piece in [&b"last"[..], b" ", b"words"] {
        must(near.write_all(piece), "a write");
    }
    must(near.shutdown(Shutdown::Write), "shutdown");
    let mut words = String::new();
    must(far.read_to_string(&mut words), "a read");
    expect(&words[..], "last words", "what came before the end");
    let data = pattern(7, 1_000_000);
    let reader = thread::spawn(move || read(&mut near, 1_000_000));
    must(far.write_all(&data), "a write the other way");
    expect(reader.join().ok(), Some(data), "the other way");
}

/// The end comes right after the last byte, however full the buffers were.
fn full_then_closed() {
    let (mut near, mut far) = connection("127.0.0.1:0");
    must(near.set_nonblocking(true), "O_NONBLOCK");
    let sent = fill(&mut near);
    must(near.shutdown(Shutdown::Write), "shutdown");
    let mut got = Vec::new();
    let begin = Instant::now();
    must(far.read_to_end(&mut got), "a read");
    let took = begin.elapsed();
    expect(got == sent, true, "what went in");
    let is_late = took > Duration::from_millis(150);
    if is_late && !cases::shared_host() && !cases::emulated() {
        cases::fail(format!("the end came after {took:?}"));
    }
}

/// Who closes without having read everything resets the connection, and what
/// the other end had been sent before that stays readable.
fn unread() {
    let (mut near, mut far) = connection("127.0.0.1:0");
    must(near.write_all(b"unread"), "a write");
    must(far.write_all(b"farewell"), "a write");
    drop(far);
    let mut buffer = [0; 16];
    let first = near.read(&mut buffer);
    match first {
        Ok(count) => expect(&buffer[..count], b"farewell", "what came before the reset"),
        Err(error) => expect(error.raw_os_error(), Some(ECONNRESET), "a read"),
    }
    let after = near.write(b"more").map_err(|error| error.kind());
    expect(
        matches!(
            after,
            Err(ErrorKind::ConnectionReset | ErrorKind::BrokenPipe)
        ),
        true,
        "a write after the reset",
    );

    // With nothing unread, the other end sees an end and may still write once.
    let (mut near, mut far) = connection("127.0.0.1:0");
    must(far.write_all(b"farewell"), "a write");
    drop(far);
    expect(read(&mut near, 8), b"farewell".to_vec(), "the last bytes");
    expect(must(near.read(&mut buffer), "a read"), 0, "the end");
    must(near.write_all(b"too late"), "a write to nobody");
    thread::sleep(QUIET);
    let after = near.write(b"more").map_err(|error| error.kind());
    expect(after, Err(ErrorKind::BrokenPipe), "a write after that");
}

/// Each arrival is an edge.
fn edges() {
    let (mut near, mut far) = connection("127.0.0.1:0");
    // SAFETY: plain call.
    let epoll = unsafe { epoll_create1(0) };
    epoll_add(epoll, far.as_raw_fd(), EPOLLIN | EPOLLET, 9);
    expect(epoll_events(epoll, 0), vec![], "an event of nothing");
    for _ in 0..3 {
        must(near.write_all(b"ab"), "a write");
        expect(epoll_events(epoll, 2000), vec![(EPOLLIN, 9)], "an arrival");
        expect(epoll_events(epoll, 0), vec![], "a second event of it");
    }
    expect(read(&mut far, 3), b"aba".to_vec(), "half of it");
    expect(epoll_events(epoll, 0), vec![], "an event of a read");
    must(near.write_all(b"cd"), "a write");
    expect(epoll_events(epoll, 2000), vec![(EPOLLIN, 9)], "an arrival");
    expect(read(&mut far, 5), b"babcd".to_vec(), "the rest");
    // SAFETY: the test opened it.
    unsafe { cases::ev::close(epoll) };
}

/// Two threads that each wait for an edge of the other.
fn turns() {
    const ROUNDS: u32 = 20_000;
    let (near, far) = connection("127.0.0.1:0");
    let play = |stream: TcpStream, begins: bool| {
        move || {
            let stream = OwnedFd::from(stream);
            // SAFETY: plain call.
            let epoll = unsafe { epoll_create1(0) };
            epoll_add(epoll, stream.as_raw_fd(), EPOLLIN | EPOLLET, 0);
            let rounds = if cases::emulated() {
                ROUNDS / 10
            } else {
                ROUNDS
            };
            for round in 0..rounds {
                let number = round.to_le_bytes();
                if begins {
                    must(send(&stream, &number, 0), "a number");
                }
                let mut got = [0; 4];
                while recv(&stream, &mut got, MSG_DONTWAIT).is_err() {
                    if epoll_events(epoll, 5000).is_empty() {
                        cases::fail(format!("nothing came in round {round}"));
                    }
                }
                expect(got, number, "the number");
                if !begins {
                    must(send(&stream, &number, 0), "a number");
                }
            }
            // SAFETY: the test opened it.
            unsafe { cases::ev::close(epoll) };
        }
    };
    let other = thread::spawn(play(far, false));
    play(near, true)();
    expect(other.join().is_ok(), true, "the other player");
}

/// The interface and the connection count what went by.
fn counts() {
    const LENGTH: usize = 1 << 20;
    // What `lo` received, and what it sent.
    let carried = || {
        let path = "/proc/net/dev";
        let text = must(std::fs::read_to_string(path), path);
        let line = text
            .lines()
            .find_map(|line| line.trim().strip_prefix("lo:"));
        let numbers = line.unwrap_or_default().split_whitespace();
        let numbers: Vec<usize> = numbers.filter_map(|one| one.parse().ok()).collect();
        expect(numbers.len(), 16, "the numbers of lo");
        (numbers[0], numbers[8])
    };
    let info = |stream: &TcpStream| {
        must(
            get_opt::<TcpInfo>(stream, IPPROTO_TCP, TCP_INFO),
            "TCP_INFO",
        )
    };
    let (mut near, mut far) = connection("127.0.0.1:0");
    let before = carried();
    let reader = thread::spawn(move || {
        read(&mut far, LENGTH);
        far
    });
    must(near.write_all(&pattern(8, LENGTH)), "a write");
    let far = reader.join().unwrap_or_else(|_| cases::fail("the reader"));
    let after = carried();
    for by in [after.0 - before.0, after.1 - before.1] {
        expect((LENGTH..LENGTH * 2).contains(&by), true, "the bytes of lo");
    }
    thread::sleep(QUIET);
    for (end, last) in [
        (&near, info(&near).last_data_sent),
        (&far, info(&far).last_data_recv),
    ] {
        let info = info(end);
        expect(info.state, TCP_ESTABLISHED, "the state");
        expect((info.unacked, info.lost), (0, 0), "what is on its way");
        expect((40..4000).contains(&last), true, "when data last went by");
    }
}
