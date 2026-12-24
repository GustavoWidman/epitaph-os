// standalone: Carries an Epitaph ELF note.
//! Connections that a queue serves: what arrives, in which order and from
//! whom, what is sent and sent on, and how a connection ends. All of it once
//! between sockets of one machine and once across a wire.

use std::{
    io::{Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    os::fd::FromRawFd,
    thread,
    time::Duration,
};

use cases::{
    fail,
    identity::{expect, isolated, must},
    networks::Machine,
    turns::{noise, read_all, reset, reset_behind, write_all, Turns},
};
use epitaph::*;

epitaph::native!();

const EPIPE: u32 = 32;
const ECONNRESET: u32 = 104;

fn main() {
    let probe = Turns::new(1 << 20);
    drop(probe);
    through("127.0.0.1", &|body| body(), &|body| body());
    through("::1", &|body| body(), &|body| body());
    isolated(|| {
        let (near, far) = (Machine::new(), Machine::new());
        near.join("a0", &far, "b0");
        near.address("a0", "10.1.0.1/24");
        far.address("b0", "10.1.0.2/24");
        through("10.1.0.1", &|body| near.on(body), &|body| far.on(body));
    });
}

/// Runs something on one of the machines.
type On<'a> = &'a dyn Fn(&mut dyn FnMut());

struct Net<'a> {
    address: &'a str,
    here: On<'a>,
    there: On<'a>,
}

impl Net<'_> {
    fn listen(&self) -> (TcpListener, SocketAddr) {
        let mut listener = None;
        (self.here)(&mut || {
            listener = Some(must(TcpListener::bind((self.address, 0)), "listen"));
        });
        let listener = listener.expect("set above");
        let address = must(listener.local_addr(), "address");
        (listener, address)
    }

    fn connect(&self, to: SocketAddr) -> TcpStream {
        let mut stream = None;
        (self.there)(&mut || stream = Some(must(TcpStream::connect(to), "connect")));
        stream.expect("set above")
    }

    /// The end that a queue serves, and the other.
    fn pair(&self) -> (TcpStream, TcpStream) {
        let (listener, address) = self.listen();
        let other = self.connect(address);
        (must(listener.accept(), "accept").0, other)
    }
}

fn through(address: &str, here: On, there: On) {
    let net = Net {
        address,
        here,
        there,
    };
    accepts(&net);
    echoes(&net);
    sends_on(&net);
    tells_of_room(&net);
    gives_credit(&net);
    ends(&net);
    answers_early(&net);
    resets(&net);
    sends_after_a_reset(&net);
    closes(&net);
}

fn accepts(net: &Net) {
    let mut turns = Turns::new(1 << 20);
    let (listener, address) = net.listen();
    let door = turns.attach(&listener);
    drop(listener);
    turns.expect_silence("nobody connected");
    let mut others: Vec<TcpStream> = (0..40).map(|_| net.connect(address)).collect();
    let mut handles = Vec::new();
    while handles.len() < others.len() {
        let event = turns.expect(ACCEPTED, "a connection");
        expect(event.handle, door, "the listener");
        let names = turns.names(&event);
        let of = |other: &TcpStream| must(other.local_addr(), "own address");
        let port = names.peer_port;
        let other = others.iter().position(|other| of(other).port() == port);
        let other = other.unwrap_or_else(|| fail("a connection of nobody"));
        let bytes = match of(&others[other]).ip() {
            std::net::IpAddr::V4(address) => (4, address.octets().to_vec()),
            std::net::IpAddr::V6(address) => (6, address.octets().to_vec()),
        };
        expect(names.version, bytes.0, "version");
        expect(&names.peer[..bytes.1.len()], &bytes.1[..], "peer");
        expect(names.local_port, address.port(), "own port");
        handles.push((event.value, other));
        turns.release(&event);
    }
    // Each is the one that it says it is.
    for &(handle, other) in &handles {
        must(others[other].write_all(b"who"), "write");
        let event = turns.expect(DATA, "a question");
        expect(event.handle, handle, "who asks");
        expect(turns.lent(&event), b"who", "what they ask");
        turns.release(&event);
        turns.send(handle, b"you");
        turns.flush();
        let mut answer = [0; 3];
        must(others[other].read_exact(&mut answer), "read");
        expect(&answer, b"you", "the answer");
    }
    // One has a descriptor once it is asked for.
    let (handle, other) = handles[0];
    let fd = must(turns.queue.descriptor(handle), "a descriptor");
    // SAFETY: the descriptor is new.
    let same = unsafe { TcpStream::from_raw_fd(fd) };
    let peer = must(same.peer_addr(), "peer");
    expect(peer, must(others[other].local_addr(), "own"), "whose it is");
    must(same.set_nodelay(true), "an option");
    drop(same);
    turns.send(handle, b"still");
    turns.flush();
    let mut still = [0; 5];
    must(others[other].read_exact(&mut still), "read");
    // Nobody connects any more.
    turns.tell(CLOSE, door);
    turns.flush();
    let mut refused = false;
    (net.there)(&mut || refused = TcpStream::connect(address).is_err());
    expect(refused, true, "a closed listener");
}

/// What is sent comes back whole, in writes and reads of all sizes.
fn echoes(net: &Net) {
    let mut turns = Turns::new(4 << 20);
    for (round, step) in [1, 700, 4096, 70_000, 1 << 20].into_iter().enumerate() {
        let data = noise(if step == 1 { 2000 } else { 3_000_001 }, round as u64 + 1);
        let (near, other) = net.pair();
        let handle = turns.attach(&near);
        drop(near);
        let writer = must(other.try_clone(), "clone");
        let writer = thread::spawn(move || {
            let mut writer = writer;
            for part in data.chunks(step) {
                must(writer.write_all(part), "write");
            }
            must(writer.shutdown(Shutdown::Write), "shutdown");
        });
        let reader = thread::spawn(move || read_all(other, step.max(100)));
        let mut waits = std::collections::VecDeque::new();
        let (mut is_behind, mut is_over) = (false, false);
        while !is_over || !waits.is_empty() {
            let event = turns.event();
            expect(event.handle, handle, "whose event");
            match event.kind {
                DATA => waits.push_back(event),
                END => is_over = true,
                BEHIND => is_behind = true,
                ROOM => is_behind = false,
                _ => fail(format!("echo: {event:?}")),
            }
            while !is_behind && !waits.is_empty() {
                turns.give(handle, &waits.pop_front().expect("there are some"));
            }
        }
        turns.tell(FINISH, handle);
        turns.tell(CLOSE, handle);
        turns.flush();
        writer.join().expect("the writer");
        let got = reader.join().expect("the reader");
        expect(got.len(), data.len(), "how much came back");
        expect(got == data, true, "what came back");
    }
}

/// Bytes of one connection go to several others, with bytes of the program
/// before them.
fn sends_on(net: &Net) {
    let mut turns = Turns::new(4 << 20);
    let (near, source) = net.pair();
    let from = turns.attach(&near);
    let sinks: Vec<_> = (0..3).map(|_| net.pair()).collect();
    let to: Vec<u32> = sinks.iter().map(|(near, _)| turns.attach(near)).collect();
    let data = noise(500_000, 7);
    let readers: Vec<_> = sinks
        .into_iter()
        .map(|(near, other)| {
            drop(near);
            thread::spawn(move || read_all(other, 10_000))
        })
        .collect();
    let writer = thread::spawn(move || write_all(source, data));
    let mut wanted = Vec::new();
    loop {
        let event = turns.event();
        match event.kind {
            DATA => {
                let bytes = turns.lent(&event);
                wanted.extend_from_slice(b"<");
                wanted.extend_from_slice(bytes);
                for &handle in &to {
                    let mut op = Op {
                        code: SEND,
                        handle,
                        data: b"<".as_ptr() as u64,
                        data_len: 1,
                        lent: turns.queue.address(&event),
                        lent_len: event.len,
                        ..Op::default()
                    };
                    if handle == to[2] {
                        op.code |= GIVES;
                        op.from = from;
                        op.credit = event.len;
                    }
                    turns.ops.push(op);
                }
            }
            END => break,
            BEHIND | ROOM => {}
            _ => fail(format!("sending on: {event:?}")),
        }
    }
    for &handle in &to {
        turns.tell(CLOSE, handle);
    }
    turns.flush();
    writer.join().expect("the writer");
    for reader in readers {
        expect(reader.join().expect("a reader") == wanted, true, "a copy");
    }
}

/// A connection whose other end does not read says so, takes what it was sent
/// before, and says when there is room again.
fn tells_of_room(net: &Net) {
    let mut turns = Turns::new(1 << 20);
    let (near, other) = net.pair();
    let handle = turns.attach(&near);
    drop(near);
    let part = noise(100_000, 3);
    let mut sent = 0;
    loop {
        turns.send(handle, part);
        sent += 1;
        match turns.next_within(Duration::ZERO) {
            None if sent < 1000 => {}
            Some(event) if event.kind == BEHIND => break,
            other => fail(format!("sending without a reader: {other:?}")),
        }
    }
    // It takes a little more than it should, and then no more.
    let refused = loop {
        turns.send(handle, part);
        match turns.next_within(Duration::ZERO) {
            None => sent += 1,
            Some(event) if event.kind == REFUSED => break event,
            other => fail(format!("sending too much: {other:?}")),
        }
    };
    const ENOBUFS: u32 = 105;
    expect((refused.handle, refused.value), (handle, ENOBUFS), "why");
    let reader = thread::spawn(move || read_all(other, 50_000));
    turns.expect(ROOM, "after it read");
    turns.tell(CLOSE, handle);
    turns.flush();
    let got = reader.join().expect("the reader");
    expect(got.len(), sent * part.len(), "how much it got");
    let is_right = got.chunks(part.len()).all(|chunk| chunk == part);
    expect(is_right, true, "what it got");
}

/// A program that does not give back what it was lent gets no more, and the
/// sender waits.
fn gives_credit(net: &Net) {
    let mut turns = Turns::new(8 << 20);
    let (near, other) = net.pair();
    let handle = turns.attach(&near);
    let data = noise(20_000_000, 9);
    let writer = thread::spawn(move || write_all(other, data));
    let mut held = Vec::new();
    while let Some(event) = turns.next_within(Duration::from_millis(50)) {
        expect((event.kind, event.handle), (DATA, handle), "an event");
        held.push(event);
    }
    let count: usize = held.iter().map(|event| event.len as usize).sum();
    expect(
        (256 << 10..2 << 20).contains(&count),
        true,
        "how much is lent",
    );
    expect(writer.is_finished(), false, "the sender waits");
    let mut got: Vec<u8> = Vec::with_capacity(data.len());
    for event in held {
        got.extend_from_slice(turns.lent(&event));
        turns.release(&event);
    }
    got.extend(turns.read_to_end(handle));
    expect(got == data, true, "all of it");
    writer.join().expect("the writer");
}

fn ends(net: &Net) {
    let mut turns = Turns::new(1 << 20);
    let (near, mut other) = net.pair();
    let handle = turns.attach(&near);
    drop(near);
    // What was sent before the end comes before it.
    must(other.write_all(b"last"), "write");
    must(other.shutdown(Shutdown::Write), "shutdown");
    expect(&turns.read_to_end(handle)[..], b"last", "before the end");
    turns.expect_silence("after the end");
    // The other way is open until it ends too.
    turns.send(handle, b"more");
    turns.tell(FINISH, handle);
    turns.flush();
    let mut more = Vec::new();
    must(other.read_to_end(&mut more), "read");
    expect(&more[..], b"more", "after the end of the other way");
    turns.send(handle, b"too late");
    let event = turns.expect(ERROR, "after its own end");
    expect((event.handle, event.value), (handle, EPIPE), "which error");
}

/// A server that answers without having heard everything, and closes once it
/// has, is heard to the end. One that closes before that resets the
/// connection.
fn answers_early(net: &Net) {
    let data = noise(900_000, 7);
    for hears_all in [true, false] {
        let mut turns = Turns::new(1 << 20);
        let (near, mut other) = net.pair();
        let handle = turns.attach(&near);
        drop(near);
        turns.flush();
        must(other.write_all(b"one more question"), "write");
        turns.send(handle, data);
        turns.tell(if hears_all { FINISH } else { CLOSE }, handle);
        // SAFETY: the ops name bytes that stay.
        let turn = unsafe { turns.queue.turn(&turns.ops, &mut [], None) };
        must(turn, "a turn");
        turns.ops.clear();
        if hears_all {
            expect(read_all(other, 100_000) == data, true, "an early answer");
            expect(&turns.read_to_end(handle)[..], b"one more question", "what");
            turns.tell(CLOSE, handle);
            turns.expect_silence("heard to the end");
        } else {
            let end = other.read_to_end(&mut Vec::new());
            let error = end.map_err(|error| error.raw_os_error());
            expect(error, Err(Some(ECONNRESET as i32)), "a question unheard");
        }
    }
}

fn resets(net: &Net) {
    for (ends_before, error) in [(false, ECONNRESET), (true, EPIPE)] {
        let mut turns = Turns::new(1 << 20);
        let (near, mut other) = net.pair();
        let handle = turns.attach(&near);
        drop(near);
        turns.flush();
        // What arrived before that comes before it.
        must(other.write_all(b"last"), "write");
        if ends_before {
            must(other.shutdown(Shutdown::Write), "shutdown");
            expect(&turns.read_to_end(handle)[..], b"last", "what came first");
            reset(other);
        } else {
            reset(other);
            let event = turns.expect(DATA, "what came first");
            expect(turns.lent(&event), b"last", "what");
            turns.release(&event);
        }
        let event = turns.expect(ERROR, "a reset");
        expect((event.handle, event.value), (handle, error), "which");
        turns.expect_silence("after a reset");
        turns.tell(CLOSE, handle);
        turns.expect_silence("closed");
    }
}

/// A program that sends before it heard of a reset hears first what arrived
/// before that, and last what its own bytes met.
fn sends_after_a_reset(net: &Net) {
    const CREDIT: usize = 512 << 10;
    let many = noise(60_000, 8);
    for (ends_before, held, data) in [
        (false, 0, &b"last"[..]),
        (false, 0, many),
        (false, CREDIT, many),
        (true, 0, many),
    ] {
        let mut turns = Turns::new(4 << 20);
        let (near, mut other) = net.pair();
        let handle = turns.attach(&near);
        turns.flush();
        let mut lent = Vec::new();
        thread::scope(|scope| {
            scope.spawn(|| must((&other).write_all(noise(held, 9)), "write"));
            let mut left = held;
            while left > 0 {
                let event = turns.expect(DATA, "all that the credit is for");
                left -= event.len as usize;
                lent.push(event);
            }
        });
        // More pieces than a turn has events for.
        for part in data.chunks(1000) {
            must(other.write_all(part), "write");
        }
        if ends_before {
            must(other.shutdown(Shutdown::Write), "shutdown");
        }
        reset_behind(&near, other, data.len());
        turns.send(handle, b"too late");
        // SAFETY: the op names bytes that stay.
        let turn = unsafe { turns.queue.turn(&turns.ops, &mut [], None) };
        must(turn, "a turn");
        turns.ops.clear();
        if held > 0 {
            turns.expect_silence("without credit");
            lent.iter().for_each(|event| turns.release(event));
        }
        if ends_before {
            // That is about sending alone.
            let event = turns.expect(ERROR, "sending");
            expect((event.handle, event.value), (handle, EPIPE), "which error");
            expect(turns.read_to_end(handle) == data, true, "what came first");
        } else {
            let (got, error) = turns.read_to_error(handle);
            expect(got == data, true, "what came first");
            expect(error, ECONNRESET, "which error");
        }
        turns.expect_silence("after the last word");
        turns.send(handle, b"again");
        let event = turns.expect(ERROR, "sending again");
        expect((event.handle, event.value), (handle, EPIPE), "which error");
        turns.expect_silence("after that");
    }
}

/// A connection that the program closes sends what it was given, and its
/// handle names nothing any more, not even once its place is used again.
fn closes(net: &Net) {
    let mut turns = Turns::new(1 << 20);
    let data = noise(300_000, 5);
    let (listener, address) = net.listen();
    let door = turns.attach(&listener);
    let mut old = Vec::new();
    for _ in 0..50 {
        let other = net.connect(address);
        let event = turns.expect(ACCEPTED, "a connection");
        expect(event.handle, door, "the listener");
        turns.release(&event);
        let handle = event.value;
        expect(old.contains(&handle), false, "a handle used again");
        turns.send(handle, data);
        turns.tell(CLOSE, handle);
        turns.flush();
        for &handle in old.iter().chain([&handle]) {
            turns.send(handle, b"nobody");
            let event = turns.expect(REFUSED, "a closed handle");
            const EBADF: u32 = 9;
            expect((event.handle, event.value), (handle, EBADF), "why");
        }
        old.push(handle);
        expect(read_all(other, 100_000) == data, true, "what it was sent");
    }
}
