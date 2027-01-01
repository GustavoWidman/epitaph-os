//! A queue with something of each kind that it may have as a kernel starts the
//! next.

use std::collections::HashSet;
use std::io::{ErrorKind, PipeReader, PipeWriter, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Duration;

use cases::ev::{epoll_events, EPOLLIN};
use cases::fail;
use cases::identity::{expect, must};
use cases::raw::{call, Sys, EBADF, EFAULT};
use cases::supervise::close;
use cases::turns::{reset_behind, Turns};
use disk::objects::{epoll, keep_only, new_pipe, number, poll, watch, IN};
use disk::stay::{self, Child};
use disk::together::comes_back;
use disk::written::Rng;
use epitaph::{
    Error, Event, Op, Queue, ACCEPTED, BEHIND, CLOSE, DATA, END, ERROR, FINISH, READY, REFUSED,
    ROOM, SEND, TURN, WAKE, WOKEN,
};

use super::listen;

const ECONNRESET: u32 = 104;
/// The most that a program may have of one connection.
const CREDIT: usize = 512 << 10;

pub struct Kept {
    turns: Turns,
    rng: Rng,
    /// It is served by `door`.
    _listener: TcpListener,
    address: SocketAddr,
    door: u32,
    /// Something that stays lent under all kernels.
    oldest: (TcpStream, Lent),
    /// Another process has a descriptor of this one.
    shared: (TcpStream, u32),
    other: Child,
    /// The memory of a queue that is closed.
    closed: u64,
    moment: Option<Moment>,
}

/// What the program has of a connection, and what that has to be.
struct Lent {
    events: Vec<Event>,
    bytes: Vec<u8>,
}

/// Connections in one state each, for one start, and their handles.
struct Moment {
    lent: (TcpStream, u32, Lent),
    /// The program has all that it may have of it, and there is more.
    full: (TcpStream, u32, Lent),
    /// It does not read what the queue sent, which is some bytes so many times.
    behind: (TcpStream, u32, &'static [u8], u32),
    /// The program knows that it has ended.
    ended: (TcpStream, u32),
    /// Nobody serves it any more.
    stale: u32,
    /// Its event could not be written, so the program does not know of it.
    unsaid: (TcpStream, u32, Vec<u8>),
    /// It was reset, which the queue met as it sent something.
    failed: (TcpStream, u32, Vec<u8>),
    /// The program has not asked since this came.
    unread: (TcpStream, u32, Vec<u8>),
    ends: (TcpStream, u32),
    ready: (PipeReader, PipeWriter, u32),
    waits: TcpStream,
}

impl Kept {
    pub fn new() -> Self {
        stay::begin();
        let mut turns = Turns::new(16 << 20);
        let (listener, address) = listen();
        let door = turns.attach(&listener);
        let mut rng = Rng(5);
        let take = |turns: &mut Turns| accepted(turns, address, door);
        let shared = take(&mut turns);
        let descriptor = descriptor(&turns, shared.1);
        let other = Child::new("has a connection of a queue", || {
            keep_only(&[number(&descriptor)]);
            let mut stream = TcpStream::from(descriptor);
            move || must(stream.write_all(b"from the other"), "a write")
        });
        comes_back(&shared.0, b"from the other", "what the other wrote");
        let (stream, handle) = take(&mut turns);
        let oldest = (&stream, handle, rng.bytes(3000));
        let oldest = lent(&mut turns, oldest);
        let mut kept = Self {
            turns,
            rng,
            _listener: listener,
            address,
            door,
            oldest: (stream, oldest),
            shared,
            other,
            closed: closed(),
            moment: None,
        };
        kept.turns.expect_silence("a queue at first");
        kept
    }

    fn take(&mut self) -> (TcpStream, u32) {
        accepted(&mut self.turns, self.address, self.door)
    }

    /// Everything comes to be in its state. What a turn would tell of comes
    /// last.
    pub fn prepare(&mut self) {
        let [lends, full, behind, ended, stale, unsaid, failed, unread, ends] =
            [(); 9].map(|()| self.take());
        let mut bytes = |count| self.rng.bytes(count);
        let turns = &mut self.turns;

        let some = lent(turns, (&lends.0, lends.1, bytes(100_000)));
        let all = fill(turns, &full, &mut bytes);
        let sent: &'static [u8] = bytes(1 << 20).leak();
        let mut times = 0;
        let event = loop {
            turns.send(behind.1, sent);
            times += 1;
            if let Some(event) = turns.next_within(Duration::from_millis(10)) {
                break event;
            }
        };
        expect(event.kind, BEHIND, "one that does not read");
        expect(event.handle, behind.1, "who does not read");
        must(ended.0.shutdown(Shutdown::Write), "shutdown");
        let event = turns.expect(END, "one that ends");
        expect(event.handle, ended.1, "who ends");
        turns.tell(CLOSE, stale.1);
        let (file, mut writer) = new_pipe();
        let watched = must(turns.queue.watch(file.as_raw_fd()), "WATCH");
        turns.expect_silence("a queue before the next kernel");

        let told = bytes(5000);
        must((&unsaid.0).write_all(&told), "a write");
        expect(poll(&turns.queue.fd(), IN), Ok(IN), "something to say");
        expect(turn(&turns.queue, &[], 1, 32), Err(EFAULT), "a bad place");

        let before = bytes(2000);
        must((&failed.0).write_all(&before), "a write");
        let near = TcpStream::from(descriptor(turns, failed.1));
        reset_behind(&near, failed.0, before.len());
        let ops = [
            Op {
                code: SEND,
                handle: failed.1,
                data: sent.as_ptr() as u64,
                data_len: 5,
                ..Op::default()
            },
            Op {
                code: WAKE,
                ..Op::default()
            },
        ];
        expect(turn(&turns.queue, &ops, 0, 0), Ok(0), "a turn without room");

        let new = bytes(70_000);
        must((&unread.0).write_all(&new), "a write");
        must(ends.0.shutdown(Shutdown::Write), "shutdown");
        must(writer.write_all(b"."), "a write to a pipe");
        self.moment = Some(Moment {
            lent: (lends.0, lends.1, some),
            full: (full.0, full.1, all),
            behind: (behind.0, behind.1, sent, times),
            ended,
            stale: stale.1,
            unsaid: (unsaid.0, unsaid.1, told),
            failed: (near, failed.1, before),
            unread: (unread.0, unread.1, new),
            ends,
            ready: (file, writer, watched),
            waits: must(TcpStream::connect(self.address), "connect"),
        });
    }

    pub fn look(&mut self) {
        let Some(moment) = self.moment.take() else {
            fail("nothing was prepared");
        };
        let turns = &mut self.turns;
        let mut events = Vec::new();
        while let Some(event) = turns.next_within(Duration::from_millis(100)) {
            events.push(event);
        }
        // What the program could not be told comes before all else.
        expect(events[0].kind, WOKEN, "the first event");
        expect(events[1].handle, moment.unsaid.1, "whose the second is");
        let mut of = |handle: u32| -> Vec<Event> {
            let own = events.iter().filter(|event| event.handle == handle);
            let own = own.copied().collect();
            events.retain(|event| event.handle != handle);
            own
        };
        expect(of(0).len(), 1, "how often it was woken");
        for (_, handle, bytes) in [&moment.unsaid, &moment.unread] {
            let told = of(*handle);
            let came = came(turns, &told, *handle);
            expect(came == *bytes, true, "what came before a start");
        }
        let mut told = of(moment.failed.1);
        let last = told.pop().map(|event| (event.kind, event.value));
        expect(last, Some((ERROR, ECONNRESET)), "the last of one");
        told.retain(|event| event.kind != END);
        let came = came(turns, &told, moment.failed.1);
        expect(came == moment.failed.2, true, "what came before a reset");
        let kinds =
            |events: Vec<Event>| -> Vec<u32> { events.iter().map(|event| event.kind).collect() };
        expect(kinds(of(moment.ends.1)), vec![END], "what an end is");
        expect(kinds(of(moment.ready.2)), vec![READY], "what a file is");
        let new = of(self.door);
        expect(kinds(new.clone()), vec![ACCEPTED], "who connected");
        let peer = must(moment.waits.local_addr(), "getsockname").port();
        expect(turns.names(&new[0]).peer_port, peer, "whose names they are");
        expect(
            new[0].value != moment.stale,
            true,
            "whether it is a new one",
        );
        turns.release(&new[0]);
        // Of the others there is nothing new.
        expect(events, vec![], "what else the queue says");

        self.answer(&moment.waits, new[0].value);
        for (stream, handle, _) in [&moment.unsaid, &moment.unread] {
            self.answer(stream, *handle);
        }
        self.lent_goes_on(moment);
        self.others_go_on();
        self.turns.expect_silence("a queue under the next kernel");
    }

    /// What was lent is there, and its connections go on once it is given back.
    fn lent_goes_on(&mut self, moment: Moment) {
        let (stream, handle, lent) = moment.lent;
        lent.is_whole(&self.turns);
        lent.release(&mut self.turns);
        self.answer(&stream, handle);

        let (stream, handle, lent) = moment.full;
        lent.is_whole(&self.turns);
        lent.release(&mut self.turns);
        let mut left = &lent.bytes[CREDIT..];
        while !left.is_empty() {
            let event = self.turns.expect(DATA, "what is behind the rest");
            expect(event.handle, handle, "whose it is");
            let came = self.turns.lent(&event);
            expect(left.starts_with(came), true, "what is behind the rest");
            left = &left[came.len()..];
            self.turns.release(&event);
        }
        self.answer(&stream, handle);

        let (stream, handle, sent, times) = moment.behind;
        for _ in 0..times {
            comes_back(&stream, sent, "what one did not read");
        }
        let event = self.turns.expect(ROOM, "one that has read");
        expect(event.handle, handle, "who has read");
        self.answer(&stream, handle);

        for (stream, handle) in [moment.ended, moment.ends] {
            self.turns.send(handle, b"after the end");
            self.turns.tell(FINISH, handle);
            self.turns.tell(CLOSE, handle);
            self.turns.flush();
            comes_back(&stream, b"after the end", "what comes after an end");
            expect(must((&stream).read(&mut [0; 9]), "read"), 0, "the end");
        }
        self.turns.tell(CLOSE, moment.failed.1);
        self.turns.tell(CLOSE, moment.ready.2);
        self.turns.send(moment.stale, b"nobody");
        let refused = self.turns.expect(REFUSED, "a handle of nothing");
        let refused = (refused.handle, refused.at, refused.value);
        expect(refused, (moment.stale, 2, EBADF as u32), "what is refused");
    }

    fn others_go_on(&mut self) {
        self.oldest.1.is_whole(&self.turns);
        self.other.look();
        let (stream, handle) = &self.shared;
        comes_back(stream, b"from the other", "what the other wrote");
        must((&*stream).write_all(b"to the queue"), "a write");
        let event = self.turns.expect(DATA, "one that two have");
        expect(event.handle, *handle, "its handle");
        expect(self.turns.lent(&event), b"to the queue", "what it sent");
        self.turns.release(&event);

        // No kernel has what a closed queue had lent.
        let (_reader, writer) = new_pipe();
        let args = [number(&writer), self.closed, 1];
        expect(
            call(Sys::write, args),
            Err(EFAULT),
            "a closed queue's memory",
        );
    }

    /// `stream` still speaks to the queue, which lets go of it then.
    fn answer(&mut self, stream: &TcpStream, handle: u32) {
        let asked = self.rng.bytes(3000);
        must((&*stream).write_all(&asked), "a question");
        let mut left = &asked[..];
        while !left.is_empty() {
            let event = self.turns.expect(DATA, "a question");
            expect(event.handle, handle, "whose question it is");
            let came = self.turns.lent(&event);
            expect(left.starts_with(came), true, "a question");
            left = &left[came.len()..];
            self.turns.give(handle, &event);
        }
        self.turns.tell(CLOSE, handle);
        self.turns.flush();
        comes_back(stream, &asked, "an answer");
        expect(must((&*stream).read(&mut [0; 9]), "read"), 0, "the end");
    }

    pub fn end(mut self) {
        let (stream, lent) = &self.oldest;
        let handle = lent.events[0].handle;
        lent.release(&mut self.turns);
        let stream = must(stream.try_clone(), "dup");
        self.answer(&stream, handle);
        self.other.end();
    }
}

/// A queue that serves nothing, and yet has something to say.
pub struct Bare {
    turns: Turns,
    /// Never ready.
    pipe: (PipeReader, PipeWriter),
    /// All handles that there ever were.
    handles: HashSet<u32>,
}

impl Bare {
    /// More than the closed handles whose places the queue leaves alone.
    const TIMES: usize = 100;

    pub fn new() -> Self {
        Self {
            turns: Turns::new(1 << 20),
            pipe: new_pipe(),
            handles: HashSet::new(),
        }
    }

    pub fn prepare(&mut self) {
        let mut last = 0;
        for _ in 0..Self::TIMES {
            last = must(self.turns.queue.watch(self.pipe.0.as_raw_fd()), "WATCH");
            let is_new = self.handles.insert(last);
            expect(is_new, true, "whether nothing had this handle before");
            self.turns.tell(CLOSE, last);
            self.turns.flush();
        }
        let op = Op {
            code: FINISH,
            handle: last,
            ..Op::default()
        };
        expect(
            turn(&self.turns.queue, &[op], 1, 32),
            Err(EFAULT),
            "a bad place",
        );
    }

    pub fn look(&mut self) {
        let epoll = epoll();
        watch(&epoll, &self.turns.queue.fd(), EPOLLIN, 1);
        let told = epoll_events(epoll.as_raw_fd(), 5000);
        expect(told, vec![(EPOLLIN, 1)], "what a queue has to say");
        let refused = self.turns.expect(REFUSED, "a handle that is closed");
        expect(self.handles.contains(&refused.handle), true, "whose it was");
        self.turns.expect_silence("a queue that serves nothing");
    }
}

impl Lent {
    fn is_whole(&self, turns: &Turns) {
        let mut left = &self.bytes[..];
        for event in &self.events {
            let has = turns.lent(event);
            expect(left.starts_with(has), true, "what was lent");
            left = &left[has.len()..];
        }
    }

    fn release(&self, turns: &mut Turns) {
        self.events.iter().for_each(|event| turns.release(event));
    }
}

/// A connection to `address`, at which the queue listens with `door`, and the
/// handle of its other end.
fn accepted(turns: &mut Turns, address: SocketAddr, door: u32) -> (TcpStream, u32) {
    let stream = must(TcpStream::connect(address), "connect");
    let event = turns.expect(ACCEPTED, "one that connects");
    expect(event.handle, door, "whom it connects to");
    turns.release(&event);
    (stream, event.value)
}

/// Has a connection send some bytes, which the queue lends.
fn lent(turns: &mut Turns, (mut stream, handle, bytes): (&TcpStream, u32, Vec<u8>)) -> Lent {
    must(stream.write_all(&bytes), "a write");
    let (mut events, mut count) = (Vec::new(), 0);
    while count < bytes.len() {
        let event = turns.expect(DATA, "what one sends");
        expect(event.handle, handle, "who sends");
        count += event.len as usize;
        events.push(event);
    }
    Lent { events, bytes }
}

/// Has a connection send for as long as somebody takes it.
fn fill(
    turns: &mut Turns,
    (stream, handle): &(TcpStream, u32),
    bytes: &mut impl FnMut(usize) -> Vec<u8>,
) -> Lent {
    must(stream.set_nonblocking(true), "O_NONBLOCK");
    let (mut sent, mut events) = (Vec::new(), Vec::new());
    loop {
        let piece = bytes(60_000);
        match (&*stream).write(&piece) {
            Ok(count) => {
                sent.extend_from_slice(&piece[..count]);
                continue;
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => {}
            Err(error) => fail(format!("writing until there is no room: {error}")),
        }
        let before = events.len();
        while let Some(event) = turns.next_within(Duration::from_millis(30)) {
            expect((event.kind, event.handle), (DATA, *handle), "who sends");
            events.push(event);
        }
        if events.len() == before {
            break;
        }
    }
    must(stream.set_nonblocking(false), "O_NONBLOCK");
    let has: usize = events.iter().map(|event| event.len as usize).sum();
    expect(has, CREDIT, "how much a program may have");
    expect(sent.len() > CREDIT, true, "whether there is more");
    Lent {
        events,
        bytes: sent,
    }
}

/// The bytes that `events` of `handle` lend, which are given back.
fn came(turns: &mut Turns, events: &[Event], handle: u32) -> Vec<u8> {
    let mut came = Vec::new();
    for event in events {
        expect((event.kind, event.handle), (DATA, handle), "what came");
        came.extend_from_slice(turns.lent(event));
        turns.release(event);
    }
    came
}

fn descriptor(turns: &Turns, handle: u32) -> OwnedFd {
    let made = must(turns.queue.descriptor(handle), "a descriptor");
    // SAFETY: the call made it for the caller alone.
    unsafe { OwnedFd::from_raw_fd(made) }
}

/// A turn that writes up to `count` events to `events`.
pub fn turn(queue: &Queue, ops: &[Op], events: u64, count: u64) -> Result<u64, i32> {
    let ops = (ops.as_ptr() as u64, ops.len() as u64);
    let args = [queue.fd() as u64, ops.0, ops.1, events, count, 0];
    // SAFETY: what the ops name is there, and no program has the first page.
    unsafe { epitaph::call(TURN, args) }.map_err(|Error(number)| number)
}

/// The memory of a queue that is closed, where something is lent.
fn closed() -> u64 {
    let mut turns = Turns::new(1 << 20);
    let (listener, address) = listen();
    let door = turns.attach(&listener);
    let (stream, handle) = accepted(&mut turns, address, door);
    let lent = lent(&mut turns, (&stream, handle, vec![7; 100]));
    let at = turns.queue.address(&lent.events[0]);
    let (queue, _) = turns.queue.into_parts();
    close(queue);
    at
}
