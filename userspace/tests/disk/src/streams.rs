//! Connections of `network`: some that send all the while, some at which a
//! program waits, and one in each state that it can be in as a kernel starts
//! the next.

use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::thread;
use std::time::Duration;

use cases::ev::{epoll_events, EPOLLET, EPOLLHUP, EPOLLIN, EPOLLOUT, EPOLLRDHUP};
use cases::fail;
use cases::identity::{expect, must};
use cases::net::set_int;
use cases::networks::eventually;
use cases::packet::{attach, insn, JGE_K, LD_LEN, RET_K, SO_DETACH_FILTER};
use cases::raw::{call, Sys, EADDRINUSE, EINPROGRESS};
use cases::sys::{self, Pid};
use disk::objects::{epoll, watch};
use disk::together::{at, out, send, Answer, Waiter, Words, Worker};
use disk::written::Rng;

use super::{
    connect, datagrams, exchange, labels, netlink_sockets, packet_rings, packet_sockets, raw,
    raw_sockets, tunnels, Socket, LOCALHOST, LOCALHOST6, SIGKILL,
};

const POLLOUT: u64 = 4;
const POLLERR: u64 = 8;
const MSG_OOB: u64 = 1;
const MSG_WAITALL: u64 = 0x100;
const TIME_WAIT: &str = "06";

/// A connection from the first to the second.
fn pair(host: IpAddr) -> [TcpStream; 2] {
    let listener = Socket::new(host).bound(host, 0).listening(5);
    let client = connect(listener.address());
    [client, must(listener.accept(0), "accept")]
}

fn number(stream: &TcpStream) -> u64 {
    stream.as_raw_fd() as u64
}

/// Waits up to 20 seconds for `events`, and returns those that came.
fn poll(stream: &TcpStream, events: u64) -> u64 {
    let mut polled = [stream.as_raw_fd(), events as i32];
    let time = [20u64, 0];
    let args = [out(&mut polled), 1, at(&time), 0, 0];
    expect(call(Sys::ppoll, args), Ok(1), "how many streams are ready");
    polled[1] as u64 >> 16
}

/// Writes until there is no room, and returns what it wrote.
fn fill(mut stream: &TcpStream, rng: &mut Rng) -> Vec<u8> {
    must(stream.set_nonblocking(true), "O_NONBLOCK");
    let mut sent = Vec::new();
    loop {
        let count = 1 + rng.below(100_000);
        let piece = rng.bytes(count);
        match stream.write(&piece) {
            Ok(count) => sent.extend_from_slice(&piece[..count]),
            Err(err) if err.kind() == ErrorKind::WouldBlock => break,
            Err(err) => fail(format!("writing until there is no room: {err}")),
        }
    }
    must(stream.set_nonblocking(false), "O_NONBLOCK");
    sent
}

/// The next that `stream` has is `wanted`.
fn receive(mut stream: &TcpStream, wanted: &[u8], what: &str) {
    let mut came = vec![0; wanted.len()];
    must(stream.read_exact(&mut came), what);
    if let Some(at) = came.iter().zip(wanted).position(|(a, b)| a != b) {
        fail(format!("{what}: byte {at} of {} is another", wanted.len()));
    }
}

/// All that `stream` has until its end is `wanted`.
fn receive_all(mut stream: &TcpStream, wanted: &[u8], what: &str) {
    receive(stream, wanted, what);
    expect(must(stream.read(&mut [0; 9]), what), 0, what);
}

/// The state of the connection with these addresses, as `/proc/net/tcp` has it.
fn state_of(local: SocketAddr, remote: SocketAddr) -> Option<String> {
    let text = must(std::fs::read_to_string("/proc/net/tcp"), "/proc/net/tcp");
    let ports = [local, remote].map(|address| format!(":{:04X}", address.port()));
    let fields = |line: &str| line.split_whitespace().map(str::to_string).collect();
    let mut lines = text.lines().skip(1).map(fields);
    let own = |line: &Vec<String>| line[1].ends_with(&ports[0]) && line[2].ends_with(&ports[1]);
    lines.find(own).map(|line| line[3].clone())
}

/// What the first process looks at under the next kernel.
pub type Look = Box<dyn FnOnce()>;

/// Connections and other sockets in one state each, for one start.
pub struct Moments(Vec<Look>);

impl Moments {
    /// They come to be in their states. While `/proc` is mounted.
    pub fn new(rng: &mut Rng) -> Self {
        let cases: [fn(&mut Rng) -> Look; 17] = [
            |rng| full(LOCALHOST, rng),
            |rng| full(LOCALHOST6, rng),
            not_accepted,
            half_shut,
            closed_with_bytes,
            closed_at_both_ends,
            from_a_chosen_port,
            reset,
            urgent,
            connecting,
            many,
            watched_by_level,
            |_| watched_by_edge(true),
            |_| watched_by_edge(false),
            writable_again,
            in_a_unix_socket,
            filtered,
        ];
        let cases = cases.into_iter().chain(datagrams::CASES);
        let cases = cases.chain(raw_sockets::CASES);
        let cases = cases.chain(packet_sockets::CASES);
        let cases = cases.chain(packet_rings::CASES);
        let cases = cases.chain(netlink_sockets::CASES);
        let cases = cases.chain(labels::CASES);
        // Sockets of netlink hear of the addresses that tunnels get and lose, so
        // the tunnels are there before them, and go after they are looked at.
        let mut tunnels = tunnels::CASES.map(|case| case(rng)).into();
        let mut all: Vec<_> = cases.map(|case| case(rng)).collect();
        all.append(&mut tunnels);
        Self(all)
    }

    /// They go on from there. While `/proc` is mounted.
    pub fn look(self) {
        self.0.into_iter().for_each(|look| look());
    }
}

/// Both ends wrote until there was no room.
fn full(host: IpAddr, rng: &mut Rng) -> Look {
    let ends = pair(host);
    let mut sent = [fill(&ends[0], rng), fill(&ends[1], rng)];
    let more = rng.bytes(70_000);
    Box::new(move || {
        // The first writes on as the second reads.
        let [mut first, second] = [&ends[0], &ends[1]];
        thread::scope(|scope| {
            scope.spawn(|| must(first.write_all(&more), "write after a full queue"));
            receive(second, &sent[0], "what a full queue had");
            receive(second, &more, "what came after a full queue");
        });
        sent[1].extend_from_slice(b"end");
        thread::scope(|scope| {
            scope.spawn(|| {
                let mut second = second;
                must(second.write_all(b"end"), "write after a full queue");
                must(second.shutdown(Shutdown::Write), "shutdown");
            });
            receive_all(first, &sent[1], "what the other full queue had");
        });
    })
}

/// Clients that nobody accepted have sent something, and one of them its end.
fn not_accepted(rng: &mut Rng) -> Look {
    let listener = Socket::new(LOCALHOST).bound(LOCALHOST, 0).listening(9);
    let clients: Vec<_> = (0..5)
        .map(|_| (connect(listener.address()), rng.bytes(30_000)))
        .collect();
    for (mut client, bytes) in clients.iter().map(|(client, bytes)| (client, bytes)) {
        must(client.write_all(bytes), "write before accept");
    }
    must(clients[3].0.shutdown(Shutdown::Write), "shutdown");
    Box::new(move || {
        for (at, (client, bytes)) in clients.into_iter().enumerate() {
            let mut server = must(listener.accept(0), "accept");
            let peer = must(server.peer_addr(), "getpeername");
            let own = must(client.local_addr(), "getsockname");
            expect(peer, own, "who is the next to be accepted");
            receive(&server, &bytes, "what a client sent before accept");
            must(server.write_all(b"back"), "write after accept");
            drop(server);
            receive_all(&client, b"back", &format!("the answer to client {at}"));
        }
    })
}

/// One end has sent all, and the other has not read it.
fn half_shut(rng: &mut Rng) -> Look {
    let [client, server] = pair(LOCALHOST);
    let sent = fill(&client, rng);
    must(client.shutdown(Shutdown::Write), "shutdown");
    Box::new(move || {
        receive_all(&server, &sent, "what one had sent before its end");
        exchange_back(client, server);
    })
}

fn exchange_back(client: TcpStream, mut server: TcpStream) {
    must(server.write_all(b"after the end"), "write to a half");
    drop(server);
    receive_all(&client, b"after the end", "what came after the end");
}

/// One end is closed with bytes on their way. No program has it any more.
fn closed_with_bytes(rng: &mut Rng) -> Look {
    let [client, server] = pair(LOCALHOST);
    let sent = fill(&client, rng);
    drop(client);
    Box::new(move || receive_all(&server, &sent, "what a closed end had sent"))
}

/// Both ends are closed, and the first waits in `TIME_WAIT`.
fn closed_at_both_ends(_: &mut Rng) -> Look {
    let [client, server] = pair(LOCALHOST);
    let own = must(client.local_addr(), "getsockname");
    let peer = must(client.peer_addr(), "getpeername");
    exchange(client, server);
    let look = move || {
        let state = state_of(own, peer);
        expect(state.as_deref(), Some(TIME_WAIT), "a closed connection");
        let another = Socket::new(LOCALHOST);
        expect(another.bind(own), Err(EADDRINUSE), "its port");
    };
    look();
    Box::new(look)
}

/// One end had chosen its port before it connected, which is free once that is
/// closed.
fn from_a_chosen_port(_: &mut Rng) -> Look {
    let listener = Socket::new(LOCALHOST).bound(LOCALHOST, 0).listening(5);
    let client = Socket::new(LOCALHOST).bound(Ipv4Addr::UNSPECIFIED.into(), 0);
    let client = client.connected(listener.address());
    let server = must(listener.accept(0), "accept");
    let own = must(client.local_addr(), "getsockname");
    Box::new(move || {
        let address = must(client.local_addr(), "getsockname");
        expect(address, own, "the address of one that chose its port");
        let another = Socket::new(LOCALHOST);
        expect(another.bind(own), Err(EADDRINUSE), "its port");
        // The first to close is the one that waits in `TIME_WAIT`.
        exchange(server, client);
        eventually("its port is free", || another.bind(own).is_ok());
    })
}

/// One end was reset, which its program has not heard of.
fn reset(_: &mut Rng) -> Look {
    let [mut client, server] = pair(LOCALHOST);
    must(client.write_all(b"nobody reads this"), "write");
    drop(server);
    expect(poll(&client, 0) & POLLERR, POLLERR, "a reset connection");
    Box::new(move || {
        let kind = client.read(&mut [0; 9]).map_err(|err| err.kind());
        expect(
            kind,
            Err(ErrorKind::ConnectionReset),
            "a read after a reset",
        );
        expect(must(client.read(&mut [0; 9]), "read"), 0, "the next read");
    })
}

/// A byte that is urgent waits among others.
fn urgent(_: &mut Rng) -> Look {
    let [client, server] = pair(LOCALHOST);
    let send = |bytes: &[u8], flags: u64| {
        let args = [number(&client), at(bytes), bytes.len() as u64, flags, 0, 0];
        let sent = call(Sys::sendto, args);
        expect(sent, Ok(bytes.len() as u64), "a send");
    };
    send(b"before", 0);
    send(b"!", MSG_OOB);
    send(b"after", 0);
    Box::new(move || {
        let _client = client;
        let mut byte = [0u8];
        let args = [number(&server), out(&mut byte), 1, MSG_OOB, 0, 0];
        expect(call(Sys::recvfrom, args), Ok(1), "an urgent byte");
        expect(byte, *b"!", "the urgent byte");
        // A read ends before it.
        let mut came = [0; 20];
        let count = must((&server).read(&mut came), "read");
        expect(&came[..count], b"before", "what is before the urgent byte");
        receive(&server, b"after", "what is after the urgent byte");
    })
}

/// Its peer has no room for another, so it has sent its request in vain.
fn connecting(_: &mut Rng) -> Look {
    const NONBLOCK: u64 = 0o4000;
    let listener = Socket::new(LOCALHOST).bound(LOCALHOST, 0).listening(0);
    let (address, length) = raw(listener.address());
    let mut clients = Vec::new();
    let waits = loop {
        let client = Socket::new(LOCALHOST);
        let args = [client.number(), 4, NONBLOCK];
        must(call(Sys::fcntl, args), "F_SETFL");
        let args = [client.number(), at(&address), length];
        match call(Sys::connect, args) {
            Ok(_) => clients.push(client),
            Err(EINPROGRESS) => {
                let mut polled = [client.number() as u32, POLLOUT as u32];
                let time = [0u64, 20_000_000];
                let args = [out(&mut polled), 1, at(&time), 0, 0];
                match must(call(Sys::ppoll, args), "ppoll") {
                    0 => break client,
                    _ => clients.push(client),
                }
            }
            Err(err) => fail(format!("connecting: {err}")),
        }
        expect(clients.len() < 20, true, "a listener without room");
    };
    Box::new(move || {
        for _ in &clients {
            must(listener.accept(0), "accept");
        }
        let waits = TcpStream::from(waits.0);
        expect(poll(&waits, POLLOUT), POLLOUT, "one that connects");
        must(waits.set_nonblocking(false), "O_NONBLOCK");
        exchange(waits, must(listener.accept(0), "accept"));
    })
}

/// Several that do nothing, and send something afterwards.
fn many(rng: &mut Rng) -> Look {
    let pairs: Vec<_> = (0..40).map(|_| pair(LOCALHOST)).collect();
    let bytes = rng.bytes(2000);
    Box::new(move || {
        for [mut client, server] in pairs {
            must(client.write_all(&bytes), "write");
            receive(&server, &bytes, "what came by one that did nothing");
            exchange(client, server);
        }
    })
}

/// One end takes only short segments, until its filter is gone.
fn filtered(rng: &mut Rng) -> Look {
    const LONG: usize = 1000;
    let [mut client, server] = pair(LOCALHOST);
    let program = [
        insn(LD_LEN, 0, 0, 0),
        insn(JGE_K, 0, 1, LONG as u32),
        insn(RET_K, 0, 0, 0),
        insn(RET_K, 0, 0, u32::MAX),
    ];
    must(attach(&server, &program), "SO_ATTACH_FILTER");
    let epoll = epoll();
    watch(&epoll, &server, EPOLLIN, 0);
    let bytes = rng.bytes(LONG);
    Box::new(move || {
        must(client.write_all(b"short"), "write");
        receive(&server, b"short", "what a filter lets through");
        must(client.write_all(&bytes), "write");
        expect(told(&epoll, 100), None, "what a filter keeps out");
        must(set_int(&server, 1, SO_DETACH_FILTER, 0), "SO_DETACH_FILTER");
        receive(&server, &bytes, "what comes once its filter is gone");
        exchange(client, server);
    })
}

/// The next events that `epoll` tells of its only file, within `millis`.
pub fn told(epoll: &File, millis: i32) -> Option<u32> {
    match epoll_events(epoll.as_raw_fd(), millis)[..] {
        [] => None,
        [(events, 0)] => Some(events),
        ref all => fail(format!("an epoll tells of {all:x?}")),
    }
}

/// Long enough for what has to come.
pub const SOON: i32 = 20_000;

/// An epoll tells of bytes for as long as they are there.
fn watched_by_level(_: &mut Rng) -> Look {
    let [mut far, near] = pair(LOCALHOST);
    let epoll = epoll();
    watch(&epoll, &near, EPOLLIN | EPOLLRDHUP, 0);
    must(far.write_all(b"before"), "write");
    expect(told(&epoll, SOON), Some(EPOLLIN), "bytes by their level");
    Box::new(move || {
        for _ in 0..2 {
            expect(told(&epoll, 0), Some(EPOLLIN), "bytes that nobody read");
        }
        receive(&near, b"before", "what an epoll told of");
        watched_until_its_end(epoll, far, near, false);
    })
}

/// An epoll has told of bytes by their edge. If some are left, the next kernel
/// tells of them once more, and else of nothing.
fn watched_by_edge(is_read: bool) -> Look {
    let [mut far, near] = pair(LOCALHOST);
    let epoll = epoll();
    watch(&epoll, &near, EPOLLIN | EPOLLRDHUP | EPOLLET, 0);
    must(far.write_all(b"before"), "write");
    expect(told(&epoll, SOON), Some(EPOLLIN), "an edge");
    if is_read {
        receive(&near, b"before", "what an edge was of");
    }
    expect(told(&epoll, 0), None, "an edge a second time");
    Box::new(move || {
        if !is_read {
            expect(told(&epoll, 0), Some(EPOLLIN), "an edge once more");
            expect(told(&epoll, 0), None, "an edge after that");
            receive(&near, b"before", "what an edge was of");
        }
        watched_until_its_end(epoll, far, near, is_read);
    })
}

/// `epoll` tells of what `far` sends to `near`, which has nothing now, and of
/// the end of each, whether `far` is closed or has only shut down its side.
fn watched_until_its_end(epoll: File, mut far: TcpStream, near: TcpStream, is_closed: bool) {
    const ENDED: u32 = EPOLLIN | EPOLLRDHUP;
    expect(told(&epoll, 0), None, "an epoll with nothing to tell");
    must(far.write_all(b"after"), "write");
    expect(told(&epoll, SOON), Some(EPOLLIN), "new bytes");
    receive(&near, b"after", "what came after a start");
    expect(told(&epoll, 0), None, "bytes that were read");
    match is_closed {
        true => drop(far),
        false => must(far.shutdown(Shutdown::Write), "shutdown"),
    }
    expect(told(&epoll, SOON), Some(ENDED), "the end of the far side");
    must(near.shutdown(Shutdown::Write), "shutdown");
    let events = told(&epoll, SOON);
    expect(events, Some(ENDED | EPOLLHUP), "the end of both sides");
}

/// An epoll tells by the edge once a queue that was full has room.
fn writable_again(rng: &mut Rng) -> Look {
    let [far, near] = pair(LOCALHOST);
    let epoll = epoll();
    watch(&epoll, &near, EPOLLOUT | EPOLLET, 0);
    let sent = fill_all(&epoll, &near, rng);
    Box::new(move || {
        expect(told(&epoll, 20), None, "a queue that is full");
        receive(&far, &sent, "what a full queue had");
        expect(told(&epoll, SOON), Some(EPOLLOUT), "a queue with room");
        exchange(near, far);
    })
}

/// Bytes wait in a UNIX socket too, while others do in the connections.
fn in_a_unix_socket(rng: &mut Rng) -> Look {
    let (mut near, mut far) = must(UnixStream::pair(), "socketpair");
    let sent = rng.bytes(9_000);
    must(near.write_all(&sent), "write to a UNIX socket");
    Box::new(move || {
        let mut came = vec![0; sent.len()];
        must(far.read_exact(&mut came), "read from a UNIX socket");
        expect(came == sent, true, "whether a UNIX socket has its bytes");
    })
}

/// Writes for as long as `epoll` tells of room, and returns what it wrote.
fn fill_all(epoll: &File, stream: &TcpStream, rng: &mut Rng) -> Vec<u8> {
    /// Longer than the other end may keep an acknowledgement back, which makes
    /// room for what it is of. While a packet socket listens at `lo`, bytes go
    /// there in segments.
    const ACKNOWLEDGED: i32 = 300;
    let mut sent = Vec::new();
    while told(epoll, ACKNOWLEDGED).is_some() {
        sent.extend(fill(stream, rng));
    }
    sent
}

/// Those that wait at a connection for as long as the test runs.
pub fn waiters() -> Vec<Waiter> {
    const LARGE: usize = 12 << 20;
    fn of(
        name: &'static str,
        wanted: Answer,
        wait: impl FnOnce(&TcpStream) -> Answer,
        give: impl FnOnce(&TcpStream) + 'static,
    ) -> Waiter {
        let [here, there] = pair(LOCALHOST);
        let give = move |_: Pid| {
            give(&here);
            here
        };
        Waiter::new(name, wanted, || wait(&there), give)
    }
    let say = |text: &'static [u8]| {
        move |mut stream: &TcpStream| must(stream.write_all(text), "write to one that waits")
    };
    let read = |stream: &TcpStream| {
        let mut bytes = [0u8; 9];
        call(Sys::read, [number(stream), out(&mut bytes), 9])
    };
    let part = |stream: &TcpStream| {
        let mut bytes = [0u8; 10];
        let args = [number(stream), out(&mut bytes), 10, MSG_WAITALL, 0, 0];
        let count = call(Sys::recvfrom, args)?;
        expect(bytes, *b"0123456789", "what came in two parts");
        Ok(count)
    };
    let poll = |stream: &TcpStream| {
        let mut polled = [stream.as_raw_fd() as u32, 1];
        call(Sys::ppoll, [out(&mut polled), 1, 0, 0, 0])
    };
    let watch_by = |by_edge: u32| {
        move |stream: &TcpStream| {
            let epoll = epoll();
            watch(&epoll, stream, EPOLLIN | by_edge, 0);
            Ok(told(&epoll, -1).unwrap_or(0).into())
        }
    };
    let write = |stream: &TcpStream| {
        let bytes = Rng(9).bytes(LARGE);
        call(Sys::write, [number(stream), at(&bytes[..]), LARGE as u64])
    };
    let take = |stream: &TcpStream| {
        receive_all(stream, &Rng(9).bytes(LARGE), "what one that waits wrote");
    };
    let waiter = of("read of a stream", Ok(5), read, say(b"later"));
    let ended = of("read until the end", Ok(0), read, |stream: &TcpStream| {
        must(stream.shutdown(Shutdown::Write), "shutdown");
    });
    let [here, there] = pair(LOCALHOST);
    must((&here).write_all(b"0123"), "write");
    let give = move |_: Pid| {
        must((&here).write_all(b"456789"), "write");
        here
    };
    let part = Waiter::new("recv of all", Ok(10), || part(&there), give);
    drop(there);
    let polled = of("poll of a stream", Ok(1), poll, say(b"now"));
    let input = Ok(EPOLLIN.into());
    let level = of("epoll_wait at a stream", input, watch_by(0), say(b"now"));
    let name = "epoll_wait at a stream by its edge";
    let edge = of(name, input, watch_by(EPOLLET), say(b"now"));
    let wrote = of("write of a stream", Ok(LARGE as u64), write, take);
    vec![waiter, ended, part, polled, level, edge, wrote]
}

/// Streams that never stop: what one process writes another reads, and each
/// checks what comes. Now and then one of them rests, so that a queue is full
/// at times and empty at others.
pub struct Endless {
    readers: Vec<Worker>,
    writers: Vec<Pid>,
}

/// The length of what a stream repeats, which no round number divides.
pub const PERIOD: usize = 65_521;

impl Endless {
    pub fn new(words: &mut Words) -> Self {
        let mut all = Self {
            readers: Vec::new(),
            writers: Vec::new(),
        };
        let table = Rng(77).bytes(PERIOD).repeat(3);
        for (host, name) in [
            (LOCALHOST, "reads a stream"),
            (LOCALHOST6, "reads a stream of IPv6"),
        ] {
            let [writer, reader] = pair(host);
            all.writers.push(sys::spawn(|| write_on(&writer, &table)));
            let (mut rng, mut place) = (Rng(3), 0);
            all.readers.push(Worker::new(name, words, || {
                read_some(&reader, &table, &mut rng, &mut place)
            }));
        }
        let [mut asks, mut answers] = pair(LOCALHOST);
        all.writers.push(sys::spawn(|| loop {
            let mut asked = [0; 4];
            must(answers.read_exact(&mut asked), "read of a question");
            must(answers.write_all(&asked), "write of an answer");
        }));
        let mut count = 0u32;
        all.readers.push(Worker::new("asks and hears", words, || {
            count = count.wrapping_add(1);
            must(asks.write_all(&count.to_le_bytes()), "write of a question");
            receive(&asks, &count.to_le_bytes(), "an answer");
            thread::sleep(Duration::from_micros(200));
        }));
        all
    }

    pub fn look(&mut self) {
        self.readers.iter_mut().for_each(Worker::look);
    }

    pub fn end(self) {
        self.readers.into_iter().for_each(Worker::end);
        for writer in self.writers {
            send(writer, SIGKILL);
            expect(sys::wait(writer), SIGKILL as i32, "how a writer ended");
        }
    }
}

pub fn write_on(mut stream: &TcpStream, table: &[u8]) -> ! {
    let (mut rng, mut place) = (Rng(4), 0);
    loop {
        let count = 1 + rng.below(PERIOD * 2);
        must(stream.write_all(&table[place..][..count]), "write of all");
        place = (place + count) % PERIOD;
        if rng.below(8) == 0 {
            thread::sleep(Duration::from_micros(rng.below(3000) as u64));
        }
    }
}

pub fn read_some(mut stream: &TcpStream, table: &[u8], rng: &mut Rng, place: &mut usize) {
    let mut came = vec![0; 1 + rng.below(PERIOD * 2)];
    let count = must(stream.read(&mut came), "read of a stream");
    let wanted = &table[*place..][..count];
    expect(count > 0 && came[..count] == *wanted, true, "a stream");
    *place = (*place + count) % PERIOD;
    if rng.below(8) == 0 {
        thread::sleep(Duration::from_micros(rng.below(3000) as u64));
    }
}
