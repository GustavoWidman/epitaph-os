// standalone: Carries an Epitaph ELF note.
//! Bidirectional TCP streams, with an independent choice of how to serve
//! each end. Run as native_streams [seed] [--seconds N].

use std::{
    collections::VecDeque,
    fs::File,
    io::{self, Read, Seek, Write},
    net::{Shutdown, TcpListener, TcpStream},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    thread,
    time::{Duration, Instant},
};

use cases::{
    ev, net,
    networks::Machine,
    packet,
    raw::{call, Sys},
    sys,
    turns::{is_epitaph, pair, Turns},
};
use epitaph::{Event, Op, BEHIND, CLOSE, DATA, END, FINISH, ROOM, SEND};

epitaph::native!();

const MAX: usize = 2 << 20;

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut x = self.0;
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        self.next() as usize % n
    }

    fn size(&mut self) -> usize {
        match self.below(10) {
            0 => 0,
            1 => 1,
            2 => MAX,
            3 => (512 << 10) + 1,
            _ => self.below(256 << 10),
        }
    }

    fn step(&mut self) -> usize {
        [1, 31, 4095, 4097, 65536, 131071, 1 + self.below(256 << 10)][self.below(7)]
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Method {
    Blocking,
    Epoll,
    Message,
    Sendfile,
    Splice,
    Plain,
    Forward,
}

use Method::*;

/// The low bit of the stream number is its direction. Generate the
/// reference bytes once, independently of how either end splits them up.
struct Stream {
    id: usize,
    bytes: Vec<u8>,
    seed: u64,
    method: Method,
    slow: bool,
}

impl Stream {
    fn new(seed: u64, id: usize, len: usize, native: bool) -> Self {
        let mut random = Random(seed ^ id as u64);
        let methods = [Blocking, Epoll, Message, Sendfile, Splice, Plain, Forward];
        let method = methods[random.below(if native { 7 } else { 5 })];
        let slow = random.below(4) == 0;
        let mut bytes = vec![0; len];
        for word in bytes.chunks_mut(8) {
            word.copy_from_slice(&random.next().to_le_bytes()[..word.len()]);
        }
        Self {
            id,
            bytes,
            seed: random.next(),
            method,
            slow,
        }
    }

    fn check(&self, at: usize, got: &[u8]) {
        let want = &self.bytes[at..];
        if want.get(..got.len()) != Some(got) {
            let i = got.iter().zip(want).take_while(|(a, b)| a == b).count();
            cases::fail(format!(
                "connection {} direction {} ({:?}) offset {}: got {}, expected {:?} (length {})",
                self.id / 2,
                self.id % 2,
                self.method,
                at + i,
                got[i],
                want.get(i),
                self.bytes.len()
            ));
        }
    }

    fn end(&self, at: usize) {
        assert_eq!(
            at,
            self.bytes.len(),
            "connection {} direction {} ({:?}) EOF at {at}",
            self.id / 2,
            self.id % 2,
            self.method
        );
    }
}

/// Watch part of one long loopback stream each round. The transitions
/// depend on byte offsets, not on which thread happens to run first.
struct Reader<'a> {
    stream: &'a Stream,
    at: usize,
    tap: Option<OwnedFd>,
}

impl Reader<'_> {
    fn take(&mut self, data: &[u8]) {
        self.stream.check(self.at, data);
        self.at += data.len();
        if self.stream.id.is_multiple_of(8) {
            let watch = (MAX / 8..MAX / 2).contains(&self.at);
            if watch && self.tap.is_none() {
                self.tap = Some(packet::bound(
                    net::SOCK_RAW,
                    packet::ETH_P_ALL,
                    net::if_index("lo"),
                ));
            } else if !watch {
                self.tap = None;
            }
        }
    }
}

fn epoll(socket: &TcpStream, interest: u32) -> OwnedFd {
    let fd = call(Sys::epoll_create1, [0]).unwrap() as i32;
    // SAFETY: the descriptor is new.
    let poll = unsafe { OwnedFd::from_raw_fd(fd) };
    ev::epoll_add(fd, socket.as_raw_fd(), interest, 1);
    poll
}

fn ready(poll: &OwnedFd, mut attempt: impl FnMut() -> io::Result<usize>) -> usize {
    loop {
        match attempt() {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                assert!(
                    !ev::epoll_events(poll.as_raw_fd(), 5000).is_empty(),
                    "epoll timeout"
                );
            }
            result => return result.unwrap(),
        }
    }
}

enum MessageBuffer<'a> {
    Send(&'a [u8]),
    Receive(&'a mut [u8]),
}

fn message(socket: &TcpStream, buffer: MessageBuffer) -> usize {
    let (data, len, send) = match buffer {
        MessageBuffer::Send(part) => (part.as_ptr().cast_mut(), part.len(), true),
        MessageBuffer::Receive(part) => (part.as_mut_ptr(), part.len(), false),
    };
    let third = len / 3;
    let mut vectors = [0, third, 2 * third].map(|start| net::Iovec {
        base: data.wrapping_add(start).cast(),
        len: third,
    });
    vectors[2].len += len % 3;
    let mut header = net::MsgHdr::new(vectors.as_mut_ptr(), None);
    header.iovlen = 3;
    // SAFETY: the vectors partition the buffer, writable for a receive.
    let n = unsafe {
        if send {
            net::raw::sendmsg(socket.as_raw_fd(), &header, 0)
        } else {
            net::raw::recvmsg(socket.as_raw_fd(), &mut header, 0)
        }
    };
    ev::must(n, "stream message") as usize
}

fn write(mut socket: &TcpStream, tx: &Stream) {
    let fd = socket.as_raw_fd() as u64;
    let mut random = Random(tx.seed);
    let poll = (tx.method == Epoll).then(|| epoll(socket, ev::EPOLLOUT));
    let file = (tx.method == Sendfile).then(|| {
        let fd = call(Sys::memfd_create, [c"stream".as_ptr() as u64, 0]).unwrap();
        // SAFETY: the descriptor is new.
        let mut file = unsafe { File::from_raw_fd(fd as i32) };
        file.write_all(&tx.bytes).unwrap();
        file.rewind().unwrap();
        file
    });
    let mut pipe = (tx.method == Splice).then(|| {
        let (r, w) = sys::pipe_pair();
        // SAFETY: both descriptors are new.
        unsafe { (File::from_raw_fd(r), File::from_raw_fd(w)) }
    });
    let mut left = &tx.bytes[..];
    while !left.is_empty() {
        let part = &left[..random.step().min(left.len())];
        let n = match tx.method {
            Epoll => ready(poll.as_ref().unwrap(), || socket.write(part)),
            Message => message(socket, MessageBuffer::Send(part)),
            Sendfile => {
                let from = file.as_ref().unwrap().as_raw_fd() as u64;
                call(Sys::sendfile, [fd, from, 0, part.len() as u64]).unwrap() as usize
            }
            Splice => {
                let (r, w) = pipe.as_mut().unwrap();
                let len = part.len().min(4096);
                w.write_all(&part[..len]).unwrap();
                let mut rest = len as u64;
                while rest > 0 {
                    let n = call(Sys::splice, [r.as_raw_fd() as u64, 0, fd, 0, rest, 0]).unwrap();
                    assert!(n > 0);
                    rest -= n;
                }
                len
            }
            _ => socket.write(part).unwrap(),
        };
        assert!(n > 0);
        left = &left[n..];
    }
    socket.shutdown(Shutdown::Write).unwrap();
}

fn socket_end(socket: &TcpStream, tx: &Stream, mut rx: Reader) {
    if tx.method == Epoll {
        socket.set_nonblocking(true).unwrap();
    }
    thread::scope(|scope| {
        thread::Builder::new()
            .name(format!("writer {} {:?}", tx.id, tx.method))
            .spawn_scoped(scope, move || write(socket, tx))
            .unwrap();
        let mut socket = socket;
        let poll = (tx.method == Epoll).then(|| epoll(socket, ev::EPOLLIN));
        let mut random = Random(!tx.seed);
        let mut buffer = vec![0; 65536];
        if tx.slow {
            thread::sleep(Duration::from_millis(5));
        }
        loop {
            let n = random.step().min(if tx.slow { 4093 } else { buffer.len() });
            let part = &mut buffer[..n];
            let n = match tx.method {
                Epoll => ready(poll.as_ref().unwrap(), || socket.read(part)),
                Message => message(socket, MessageBuffer::Receive(part)),
                _ => socket.read(part).unwrap(),
            };
            if n == 0 {
                rx.stream.end(rx.at);
                break;
            }
            rx.take(&part[..n]);
        }
    });
}

/// A second connection feeds the forwarding end. Its stream is independent
/// of the traffic in the opposite direction, even for two forwarders.
fn queue_end(socket: TcpStream, tx: &Stream, mut rx: Reader) {
    let mut turns = Turns::new(1 << 20);
    let handle = turns.attach(&socket);
    drop(socket);
    thread::scope(|scope| {
        let source = (tx.method == Forward).then(|| {
            let (input, writer) = pair("127.0.0.1");
            let from = turns.attach(&input);
            scope.spawn(move || write(&writer, tx));
            from
        });
        let mut random = Random(tx.seed);
        let mut waiting = VecDeque::<Event>::new();
        let mut held = Vec::new();
        let (mut sent, mut fed) = (0, 0);
        let (mut behind, mut finished, mut ended) = (false, false, false);
        let mut eof = source.is_none();
        if tx.slow {
            thread::sleep(Duration::from_millis(5));
        }
        loop {
            if !behind && !finished {
                if let Some(event) = waiting.pop_front() {
                    sent += event.len as usize;
                    if random.below(2) == 0 {
                        turns.give(handle, &event);
                    } else {
                        turns.ops.push(Op {
                            code: SEND,
                            handle,
                            lent: turns.queue.address(&event),
                            lent_len: event.len,
                            ..Op::default()
                        });
                        held.push(event);
                    }
                } else if source.is_none() && sent < tx.bytes.len() {
                    let n = random.step().min(tx.bytes.len() - sent);
                    turns.ops.push(Op {
                        code: SEND,
                        handle,
                        data: tx.bytes[sent..].as_ptr() as u64,
                        data_len: n as u32,
                        ..Op::default()
                    });
                    sent += n;
                } else if eof {
                    tx.end(sent);
                    turns.tell(FINISH, handle);
                    finished = true;
                }
            }
            // Keep some loans across turns. Give them back out of order,
            // including when the only progress possible is returning credit.
            let sending = !turns.ops.is_empty() && !finished;
            let keep = if sending { random.below(8) } else { 0 };
            while held.len() > keep {
                let i = random.below(held.len());
                turns.release(&held.swap_remove(i));
            }
            if finished && ended {
                turns.tell(CLOSE, handle);
                turns.flush();
                assert_eq!(turns.next_within(Duration::ZERO), None);
                break;
            }
            let wait = if sending {
                Duration::ZERO
            } else {
                Duration::from_secs(5)
            };
            let mut next = turns.next_within(wait);
            assert!(
                sending || next.is_some(),
                "stream {} stalled at tx {sent}, rx {}, fed {fed}, behind {behind}",
                tx.id,
                rx.at
            );
            while let Some(event) = next {
                match (event.handle, event.kind) {
                    (h, DATA) if h == handle => {
                        assert!(!ended);
                        rx.take(turns.lent(&event));
                        held.push(event);
                    }
                    (h, END) if h == handle => {
                        rx.stream.end(rx.at);
                        ended = true;
                    }
                    (h, DATA) if Some(h) == source => {
                        tx.check(fed, turns.lent(&event));
                        fed += event.len as usize;
                        waiting.push_back(event);
                    }
                    (h, END) if Some(h) == source => {
                        tx.end(fed);
                        eof = true;
                    }
                    (h, BEHIND) if h == handle => behind = true,
                    (h, ROOM) if h == handle => behind = false,
                    _ => cases::fail(format!(
                        "stream {} tx {sent} rx {}: {event:?}",
                        tx.id, rx.at
                    )),
                }
                next = turns.next_within(Duration::ZERO);
            }
        }
    });
}

fn serve(socket: TcpStream, tx: &Stream, incoming: &Stream) {
    // A blocked call should fail before the runner ends
    // the test, even in a long run.
    let patience = Some(Duration::from_secs(5));
    socket.set_read_timeout(patience).unwrap();
    socket.set_write_timeout(patience).unwrap();
    let rx = Reader {
        stream: incoming,
        at: 0,
        tap: None,
    };
    match tx.method {
        Plain | Forward => queue_end(socket, tx, rx),
        _ => socket_end(&socket, tx, rx),
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mut seed = None;
    let mut seconds = None;
    while let Some(arg) = args.next() {
        if arg == "--seconds" {
            seconds = Some(args.next().unwrap().parse::<u64>().unwrap());
        } else {
            seed = Some(arg.parse::<u64>().unwrap());
        }
    }
    let seed = seed.unwrap_or_else(|| {
        let mut bytes = [0; 8];
        assert_eq!(
            call(Sys::getrandom, [bytes.as_mut_ptr() as u64, 8, 0]),
            Ok(8)
        );
        u64::from_ne_bytes(bytes)
    });
    let say = |text: String| {
        eprintln!("{text}");
        let _ = std::fs::write("/dev/console", format!("native_streams: {text}\n"));
    };
    say(format!("seed {seed}"));
    let start = Instant::now();
    let mut random = Random(seed);
    let native = is_epitaph();
    let (near, far) = (Machine::new(), Machine::new());
    near.join("a", &far, "b");
    near.address("a", "10.1.0.1/24");
    far.address("b", "10.1.0.2/24");
    near.address("a", "fd00::1/64");
    far.address("b", "fd00::2/64");
    let mut round = 0;
    let mut report = Duration::from_secs(30);
    loop {
        let mut pairs = Vec::new();
        let mut streams = Vec::new();
        for i in 0..4 {
            let v6 = (round + i) % 2 != 0;
            let (a, b) = if i == 3 {
                let address = if v6 { "fd00::2" } else { "10.1.0.2" };
                let listener = far.on(|| TcpListener::bind((address, 0)).unwrap());
                let to = listener.local_addr().unwrap();
                let a = near.on(|| TcpStream::connect(to).unwrap());
                (a, listener.accept().unwrap().0)
            } else {
                pair(if v6 { "::1" } else { "127.0.0.1" })
            };
            for socket in [&a, &b] {
                socket.set_nodelay(true).unwrap();
                net::set_int(socket, net::SOL_SOCKET, net::SO_SNDBUF, 65536).unwrap();
            }
            let id = round * 8 + i * 2;
            let lengths = match i {
                0 => [MAX, random.size()],
                1 => [random.size(), round % 2],
                _ => [random.size(), random.size()],
            };
            let x = Stream::new(seed, id, lengths[0], native);
            let y = Stream::new(seed, id + 1, lengths[1], native);
            pairs.push((a, b));
            streams.push((x, y));
        }
        thread::scope(|scope| {
            for ((a, b), (x, y)) in pairs.into_iter().zip(&streams) {
                for (socket, tx, rx) in [(a, x, y), (b, y, x)] {
                    let name = format!(
                        "stream {} {:?} ({}) to {:?} ({})",
                        tx.id,
                        tx.method,
                        tx.bytes.len(),
                        rx.method,
                        rx.bytes.len()
                    );
                    thread::Builder::new()
                        .name(name)
                        .spawn_scoped(scope, move || serve(socket, tx, rx))
                        .unwrap();
                }
            }
        });
        round += 1;
        if start.elapsed() >= report {
            say(format!(
                "round {round} after {} seconds",
                start.elapsed().as_secs()
            ));
            report += Duration::from_secs(30);
        }
        if seconds.map_or(round >= 8, |n| start.elapsed().as_secs() >= n) {
            break;
        }
    }
    say(format!("{} connections", round * 4));
}
