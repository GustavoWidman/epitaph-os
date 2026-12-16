// standalone: Carries an Epitaph ELF note.
//! What a queue does not let a program do: keep the kernel busy or fill its
//! memory, have more connections than descriptors, and see or change what is
//! not for it.

use std::{
    fs::{File, OpenOptions},
    io::{ErrorKind, Write},
    net::{TcpListener, TcpStream},
    os::{fd::AsRawFd, unix::fs::FileExt},
    time::Duration,
};

use cases::{
    cpu, fail,
    identity::{expect, isolated, must},
    memory::kib,
    networks::Machine,
    nftables::{Batch, ACCEPT, DROP},
    raw::{call, Sys},
    turns::{noise, pair, write_all, Turns},
};
use epitaph::*;

epitaph::native!();

const EBADF: u32 = 9;
const EBUSY: i32 = 16;
const EINVAL: i32 = 22;
const EMFILE: i32 = 24;

fn main() {
    drop(Turns::new(1 << 20));
    takes_so_many_ops();
    keeps_so_many_events();
    has_so_many_handles();
    is_not_written_to();
    gets_to_what_is_before_a_full_memory();
    has_memory_beside_a_slow_reader();
    forgets_handles();
    writes_as_many_events_as_fit();
    isolated(stops_at_a_filter);
}

/// An op that is refused.
const BAD: Op = Op {
    code: SEND,
    handle: 0,
    data: 0,
    lent: 0,
    data_len: 0,
    lent_len: 0,
    from: 0,
    credit: 0,
};

fn takes_so_many_ops() {
    let turns = Turns::new(1 << 20);
    let ops = vec![BAD; MOST_OPS as usize + 1];
    let mut events = vec![Event::default(); MOST_OPS as usize + 1];
    let mut turn = |ops| {
        // SAFETY: the ops name no memory.
        unsafe { turns.queue.turn(ops, &mut events, Some(Duration::ZERO)) }
    };
    expect(turn(&ops), Err(Error(EINVAL)), "too many ops");
    expect(turn(&[]), Ok(0), "none of them was carried out");
    expect(turn(&ops[1..]), Ok(MOST_OPS as usize), "just as many");
    for (at, event) in (0..).zip(&events[..MOST_OPS as usize]) {
        expect(
            (event.kind, event.at, event.value),
            (REFUSED, at, EBADF),
            "each",
        );
    }
}

/// A program that never has room for what its ops have to say is told to take
/// that first, and then finds all of it.
fn keeps_so_many_events() {
    let turns = Turns::new(1 << 20);
    let ops = vec![BAD; MOST_OPS as usize];
    let mut kept = 0;
    loop {
        // SAFETY: the ops name no memory.
        match unsafe { turns.queue.turn(&ops, &mut [], Some(Duration::ZERO)) } {
            Ok(0) if kept < 100 * ops.len() => kept += ops.len(),
            Err(Error(EBUSY)) => break,
            other => fail(format!("after {kept} events: {other:?}")),
        }
    }
    let mut events = [Event::default(); 1000];
    while kept > 0 {
        // SAFETY: there are no ops.
        let count = unsafe { turns.queue.turn(&[], &mut events, Some(Duration::ZERO)) };
        let count = must(count, "a turn");
        expect(count > 0 && count <= kept, true, "what is left");
        kept -= count;
    }
    // SAFETY: the ops name no memory.
    let count = unsafe {
        turns
            .queue
            .turn(&ops[..1], &mut events, Some(Duration::ZERO))
    };
    expect(count, Ok(1), "after it took them");
}

/// Sets how many descriptors this process may have and returns how many it
/// might before.
fn limit_descriptors(count: u64) -> u64 {
    const RLIMIT_NOFILE: u64 = 7;
    let mut old = [0u64; 2];
    let of = |new: u64, old: u64| call(Sys::prlimit64, [0, RLIMIT_NOFILE, new, old]);
    must(of(0, &raw mut old as u64), "prlimit64");
    let new = [count, old[1]];
    must(of(&raw const new as u64, 0), "prlimit64");
    old[0]
}

fn has_so_many_handles() {
    const MOST: usize = 10;
    let mut turns = Turns::new(1 << 20);
    let listener = must(TcpListener::bind("127.0.0.1:0"), "listen");
    let address = must(listener.local_addr(), "address");
    let connect = |_| must(TcpStream::connect(address), "connect");
    let mut others: Vec<TcpStream> = (0..2 * MOST).map(connect).collect();
    let door = turns.attach(&listener);
    let before = limit_descriptors(MOST as u64);
    let mut handles = Vec::new();
    while let Some(event) = turns.next_within(Duration::from_millis(50)) {
        expect((event.kind, event.handle), (ACCEPTED, door), "an event");
        handles.push(event.value);
        turns.release(&event);
    }
    expect(handles.len(), MOST - 1, "beside the listener's own");
    let refused = turns.queue.attach(listener.as_raw_fd());
    expect(refused, Err(Error(EMFILE)), "one more");
    // The others wait until there is room for them.
    while handles.len() < others.len() {
        let done = handles[handles.len() - MOST + 1];
        turns.tell(CLOSE, done);
        let event = turns.expect(ACCEPTED, "the next");
        handles.push(event.value);
        turns.release(&event);
        turns.expect_silence("and no more than that");
    }
    limit_descriptors(before);
    for (other, &handle) in others.iter_mut().zip(&handles).rev().take(MOST - 1) {
        must(other.write_all(b"x"), "write");
        let event = turns.expect(DATA, "one of those that are open");
        expect(event.handle, handle, "which");
        turns.release(&event);
    }
}

/// The bytes of the queue's memory, as far as it has any.
fn look_through(turns: &Turns, mut each: impl FnMut(&[u8])) {
    let memory = must(OpenOptions::new().read(true).open("/proc/self/mem"), "mem");
    let place = turns.queue.place();
    let mut block = vec![0; BLOCK];
    for at in (place.base..place.base + place.len).step_by(BLOCK) {
        if let Ok(count) = memory.read_at(&mut block, at) {
            each(&block[..count]);
        }
    }
}

/// Not even a debugger writes there, which `/proc/<pid>/mem` is for.
fn is_not_written_to() {
    let mut turns = Turns::new(1 << 20);
    let (near, mut far) = pair("127.0.0.1");
    turns.attach(&near);
    must(far.write_all(b"as it was sent"), "write");
    let event = turns.expect(DATA, "bytes");
    let memory = OpenOptions::new().write(true).open("/proc/self/mem");
    let written = must(memory, "mem").write_at(b"X", turns.queue.address(&event));
    expect(written.is_err(), true, "a write through mem");
    let file = must(File::open("/proc/self/exe"), "open");
    let args = [file.as_raw_fd() as u64, turns.queue.address(&event), 1, 0];
    const EFAULT: i32 = 14;
    expect(call(Sys::read, args), Err(EFAULT), "a read into it");
    expect(turns.lent(&event), b"as it was sent", "what is there");
    let mut found = 0;
    look_through(&turns, |bytes| {
        found += bytes
            .windows(14)
            .filter(|&part| part == b"as it was sent")
            .count();
    });
    expect(found, 1, "where `look_through` looks");
}

/// The far end of a connection that a queue serves, and how much of `data`
/// went each way.
struct Stream {
    handle: u32,
    far: TcpStream,
    data: &'static [u8],
    sent: usize,
    arrived: usize,
}

impl Stream {
    fn new(turns: &Turns, seed: u64) -> Stream {
        let (near, far) = pair("127.0.0.1");
        must(far.set_nonblocking(true), "nonblocking");
        Stream {
            handle: turns.attach(&near),
            far,
            data: noise(1 << 20, seed),
            sent: 0,
            arrived: 0,
        }
    }

    /// Sends up to `most` bytes, or what the connection takes.
    fn send(&mut self, most: usize) {
        self.send_parts(most, 16 << 10);
    }

    fn send_parts(&mut self, most: usize, part: usize) {
        for part in self.data[self.sent..][..most].chunks(part) {
            match self.far.write(part) {
                Ok(count) => self.sent += count,
                Err(error) if error.kind() == ErrorKind::WouldBlock => return,
                Err(error) => fail(format!("a write: {error}")),
            }
        }
    }
}

/// What arrives first on some connections finds the queue's memory full. Then
/// there is some again, and what arrives next on them fills all of that. The
/// queue has to lend what is first before any of it can come back.
fn gets_to_what_is_before_a_full_memory() {
    const FIRST: usize = 32 << 10;
    const REST: usize = 256 << 10;
    let mut turns = Turns::new(1 << 20);
    let mut streams: Vec<Stream> = (1..=32).map(|seed| Stream::new(&turns, seed)).collect();
    let (early, late) = (0..16, 16..32);
    let mut events = [Event::default(); 256];
    // The queue only gets more memory as it is short of it.
    for _ in 0..16 {
        for stream in &mut streams[early.clone()] {
            stream.send(FIRST);
        }
        take_all(&mut turns, &mut streams);
    }
    for stream in &mut streams[early] {
        stream.send(REST);
    }
    for stream in &mut streams[late.clone()] {
        stream.send(FIRST);
    }
    // SAFETY: there are no ops.
    let count = unsafe { turns.queue.turn(&[], &mut events, Some(Duration::ZERO)) };
    for event in &events[..must(count, "a turn")] {
        take(&mut turns, &mut streams, event);
    }
    // It gives memory back and has no time to look at what waits for that.
    // SAFETY: the events that the ops name are done with.
    let count = unsafe { turns.queue.turn(&turns.ops, &mut [], Some(Duration::ZERO)) };
    must(count, "a turn");
    turns.ops.clear();
    for stream in &mut streams[late] {
        stream.send(REST);
    }
    take_all(&mut turns, &mut streams);
}

/// A write of more than a block that finds the queue's memory full stays in one
/// piece, and it takes several events to lend that. The small ones between them
/// find a place. This has more to say of one connection than fits beside what
/// there is to say of the others.
fn writes_as_many_events_as_fit() {
    const FEWEST: usize = FEWEST_EVENTS as usize;
    const SMALL: usize = 100;
    let mut turns = Turns::new(16 << 20);
    let mut streams: Vec<Stream> = (1..=3).map(|seed| Stream::new(&turns, seed)).collect();
    // The small ones go to what this CPU fills.
    cpu::pin(cpu::usable()[0]);
    streams[0].send(SMALL);
    for stream in &mut streams[..2] {
        stream.send_parts(6 * BLOCK, BLOCK);
    }
    for _ in 0..7 {
        streams[2].send_parts(BLOCK + 1, BLOCK + 1);
        streams[2].send(SMALL);
    }
    let untouched = Event {
        kind: u32::MAX,
        ..Event::default()
    };
    let mut events = [untouched; 2 * FEWEST];
    // SAFETY: there are no ops.
    let count = unsafe {
        turns
            .queue
            .turn(&[], &mut events[..FEWEST], Some(Duration::ZERO))
    };
    let (there, beyond) = events.split_at(FEWEST);
    let is_kept = beyond.iter().all(|event| event.kind == u32::MAX);
    expect(is_kept, true, "what is behind the events");
    expect(must(count, "a turn") <= FEWEST, true, "the count");
    for event in there.iter().take_while(|event| event.kind != u32::MAX) {
        take(&mut turns, &mut streams, event);
    }
    take_all(&mut turns, &mut streams);
}

/// Checks what `event` lends, which is the next of one of `streams`, and gives
/// it back in the next turn.
fn take(turns: &mut Turns, streams: &mut [Stream], event: &Event) {
    expect(event.kind, DATA, "an event");
    let of_it = |stream: &&mut Stream| stream.handle == event.handle;
    let Some(stream) = streams.iter_mut().find(of_it) else {
        fail(format!("of no connection: {event:?}"));
    };
    let there = turns.lent(event);
    let is_next = stream.data[stream.arrived..].starts_with(there);
    expect(is_next, true, "what comes next of a stream");
    stream.arrived += there.len();
    turns.release(event);
}

/// Takes what `streams` sent.
fn take_all(turns: &mut Turns, streams: &mut [Stream]) {
    while streams.iter().any(|stream| stream.arrived < stream.sent) {
        let event = turns.event();
        take(turns, streams, &event);
    }
}

/// Somebody who does not read what is passed on to them does not keep the
/// memory that the others need.
fn has_memory_beside_a_slow_reader() {
    let mut turns = Turns::new(1 << 20);
    let (source, origin) = pair("127.0.0.1");
    let (sink, _slow) = pair("127.0.0.1");
    let (other, mut client) = pair("127.0.0.1");
    let [from, to, third] = [&source, &sink, &other].map(|socket| turns.attach(socket));
    let data = noise(4_000_000, 8);
    let writer = std::thread::spawn(move || write_all(origin, data));
    let mut is_behind = false;
    loop {
        let event = turns.event();
        match event.kind {
            DATA if !is_behind => turns.give(to, &event),
            DATA => turns.release(&event),
            BEHIND => is_behind = true,
            END => break expect(event.handle, from, "whose end"),
            _ => fail(format!("passing on: {event:?}")),
        }
    }
    writer.join().expect("the writer");
    expect(is_behind, true, "somebody who does not read");
    must(client.write_all(b"hello"), "write");
    let event = turns.expect(DATA, "beside a slow reader");
    expect((event.handle, event.len), (third, 5), "which");
}

/// Handles that come and go leave nothing in the kernel, also if the program
/// never asks for events, and name nothing else for a long time.
fn forgets_handles() {
    const COUNT: usize = 200_000;
    let turns = Turns::new(1 << 20);
    let (near, _far) = pair("127.0.0.1");
    let first = turns.attach(&near);
    let before = kib("../meminfo", "MemFree");
    let mut handle = first;
    for _ in 0..COUNT {
        let close = [Op {
            code: CLOSE,
            handle,
            ..Op::default()
        }];
        // SAFETY: the op names no memory.
        must(unsafe { turns.queue.turn(&close, &mut [], None) }, "close");
        handle = turns.attach(&near);
        expect(handle == first, false, "a handle used again");
    }
    let taken = before.saturating_sub(kib("../meminfo", "MemFree"));
    if taken > 6 << 10 {
        fail(format!("{COUNT} handles, all closed, hold {taken} KiB"));
    }
}

/// What a rule drops on its way between two sockets of this machine is not in
/// the memory of who it was for either.
fn stops_at_a_filter() {
    const LOCAL_IN: u32 = 1;
    const SECRET: &[u8] = b"nobody is to see this";
    let machine = Machine::new();
    let (near, mut far) = machine.on(|| pair("127.0.0.1"));
    let mut turns = Turns::new(1 << 20);
    let handle = turns.attach(&near);
    must(far.write_all(b"before"), "write");
    let event = turns.expect(DATA, "before there is a rule");
    expect(turns.lent(&event), b"before", "what");
    turns.release(&event);
    let load = |policy| {
        let base = ("filter", LOCAL_IN, 0);
        Batch::new().table().base("in", base, policy).load(&machine);
    };
    load(DROP);
    must(far.write_all(SECRET), "write");
    turns.expect_silence("what a rule drops");
    look_through(&turns, |bytes| {
        let is_there = bytes.windows(SECRET.len()).any(|part| part == SECRET);
        expect(is_there, false, "what a rule drops in the queue's memory");
    });
    load(ACCEPT);
    let event = turns.expect(DATA, "once the rule lets it through");
    expect((event.handle, turns.lent(&event)), (handle, SECRET), "what");
}
