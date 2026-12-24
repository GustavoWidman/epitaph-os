//! A queue loses nothing where something goes wrong: not the bytes that it had
//! no memory for, not the events that it could not write, not what came of ops
//! in a turn without room for events, not what a failed connection was sent, and
//! no memory for a queue that never was.

use std::{
    io::{Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    thread,
    time::Duration,
};

use cases::{
    fail,
    identity::{expect, must},
    memory::kib,
    raw::{call, Sys},
    turns::{noise, pair, reset_behind, write_all, Turns},
};
use epitaph::*;

epitaph::native!();

const EBADF: u32 = 9;
const EFAULT: i32 = 14;
const EMFILE: i32 = 24;
const EPIPE: u32 = 32;
const ECONNRESET: u32 = 104;
const NOWHERE: u64 = 8;
const BRIEFLY: Duration = Duration::from_millis(50);

fn main() {
    drop(Turns::new(1 << 20));
    leaves_bytes_in_the_stream();
    waits_for_memory_to_fail();
    gives_back_what_nobody_gets();
    keeps_events();
    stops_at_ops_it_cannot_read();
    tells_the_thread_that_waits();
    leaves_no_mapping();
}

/// `turn` of `turns` with its arguments as they are.
fn turn(turns: &Turns, args: [u64; 5]) -> Result<u64> {
    raw(
        TURN,
        [
            turns.queue.fd() as u64,
            args[0],
            args[1],
            args[2],
            args[3],
            args[4],
        ],
    )
}

/// One of Epitaph's calls.
fn raw(number: u64, args: [u64; 6]) -> Result<u64> {
    extern "C" {
        fn syscall(number: i64, ...) -> i64;
    }
    let [a, b, c, d, e, f] = args;
    // SAFETY: the tests pass nothing that they need to stay as it is.
    match unsafe { syscall(number as i64, a, b, c, d, e, f) } {
        -1 => Err(Error(
            std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
        )),
        result => Ok(result as u64),
    }
}

/// Who closes a handle and goes on with the descriptor reads all that no event
/// lent.
fn leaves_bytes_in_the_stream() {
    let mut turns = Turns::new(1 << 20);
    // Others have all of the queue's memory.
    let others: Vec<_> = (0..4).map(|_| pair("127.0.0.1")).collect();
    for (near, far) in &others {
        turns.attach(near);
        must((&mut &*far).write_all(noise(700_000, 1)), "write");
    }
    while turns.next_within(BRIEFLY).is_some() {}
    let (mut near, mut far) = pair("127.0.0.1");
    let data = noise(200_000, 2);
    must(far.write_all(data), "write");
    must(far.shutdown(Shutdown::Write), "shutdown");
    let handle = turns.attach(&near);
    turns.expect_silence("without memory");
    turns.tell(CLOSE, handle);
    turns.flush();
    let mut got = Vec::new();
    must(near.read_to_end(&mut got), "read");
    expect(got == data, true, "what the stream has");
}

/// What arrived before a reset comes once there is memory for it, and then the
/// error of who sent something in the meantime.
fn waits_for_memory_to_fail() {
    let mut turns = Turns::new(1 << 20);
    let others: Vec<_> = (0..4).map(|_| pair("127.0.0.1")).collect();
    for (near, far) in &others {
        turns.attach(near);
        must((&mut &*far).write_all(noise(700_000, 1)), "write");
    }
    let mut lent = Vec::new();
    while let Some(event) = turns.next_within(BRIEFLY) {
        lent.push(event);
    }
    let (near, mut far) = pair("127.0.0.1");
    let data = noise(100_000, 2);
    must(far.write_all(data), "write");
    reset_behind(&near, far, data.len());
    let handle = turns.attach(&near);
    turns.send(handle, b"too late");
    turns.expect_silence("without memory");
    lent.iter().for_each(|event| turns.release(event));
    let mut got = Vec::new();
    loop {
        let event = turns.event();
        match event.kind {
            DATA => {
                if event.handle == handle {
                    got.extend_from_slice(turns.lent(&event));
                }
                turns.release(&event);
            }
            ERROR => {
                let which = (event.handle, event.value);
                expect(which, (handle, ECONNRESET), "which error");
                break;
            }
            _ => fail(format!("with memory: {event:?}")),
        }
    }
    expect(got == data, true, "what came before the error");
}

/// Lent bytes that go to a connection that was reset are given back, both those
/// that meet the reset and those after them.
fn gives_back_what_nobody_gets() {
    let mut turns = Turns::new(1 << 20);
    let (source, mut far) = pair("127.0.0.1");
    let source = turns.attach(&source);
    // More than the queue has memory for.
    for round in 0..40 {
        let (near, other) = pair("127.0.0.1");
        let handle = turns.attach(&near);
        let lent = [(); 2].map(|()| {
            must(far.write_all(noise(30_000, 3)), "write");
            let event = turns.expect(DATA, "what to send on");
            expect((event.handle, event.len), (source, 30_000), "of whom");
            event
        });
        reset_behind(&near, other, 0);
        lent.iter().for_each(|event| turns.give(handle, event));
        // The second send meets no more than the end of the connection.
        for error in [EPIPE, ECONNRESET] {
            let event = turns.expect(ERROR, &format!("round {round}"));
            expect((event.handle, event.value), (handle, error), "which error");
        }
        turns.tell(CLOSE, handle);
        turns.flush();
    }
    turns.expect_silence("at the end");
}

fn keeps_events() {
    let mut turns = Turns::new(1 << 20);
    let (near, mut far) = pair("127.0.0.1");
    let handle = turns.attach(&near);
    turns.flush();
    for text in [b"first", b"again"] {
        must(far.write_all(text), "write");
        for _ in 0..3 {
            let result = turn(&turns, [0, 0, NOWHERE, 32, 0]);
            expect(result, Err(Error(EFAULT)), "events at no address");
        }
        let event = turns.expect(DATA, "after that");
        expect(
            (event.handle, turns.lent(&event)),
            (handle, &text[..]),
            "what",
        );
        turns.expect_silence("and once only");
    }
    // Nobody knows of what a closed handle was to lend, so it goes back.
    let (near, mut far) = pair("127.0.0.1");
    for _ in 0..200 {
        let handle = turns.attach(&near);
        must(far.write_all(&[1; 5000]), "write");
        let result = turn(&turns, [0, 0, NOWHERE, 32, 0]);
        expect(result, Err(Error(EFAULT)), "events at no address");
        turns.tell(CLOSE, handle);
        turns.flush();
    }
    turns.expect_silence("of closed handles");
    let (near, far) = pair("127.0.0.1");
    let handle = turns.attach(&near);
    write_all(far, noise(500_000, 3));
    expect(turns.read_to_end(handle).len(), 500_000, "the memory left");
}

/// The ops before those are carried out, and the program hears how many.
fn stops_at_ops_it_cannot_read() {
    const PAGE: usize = 4096;
    const COUNT: usize = 200;
    let mut turns = Turns::new(1 << 20);
    let (near, mut far) = pair("127.0.0.1");
    let handle = turns.attach(&near);
    let region = must(
        call(Sys::mmap, [0, 2 * PAGE as u64, 3, 0x22, u64::MAX, 0]),
        "mmap",
    );
    must(
        call(Sys::munmap, [region + PAGE as u64, PAGE as u64]),
        "munmap",
    );
    let there = PAGE / size_of::<Op>();
    let ops = region + (PAGE - there * size_of::<Op>()) as u64;
    for index in 0..there {
        let send = Op {
            code: SEND,
            handle,
            data: b"x".as_ptr() as u64,
            data_len: 1,
            ..Op::default()
        };
        // SAFETY: the page is the test's and has room for so many.
        unsafe { (ops as *mut Op).add(index).write(send) };
    }
    expect(turn(&turns, [ops, COUNT as u64, 0, 0, 0]), Ok(0), "a turn");
    let event = turns.expect(REFUSED, "the first that is not there");
    expect(event.value, EFAULT as u32, "why");
    let done = event.at as usize;
    expect(done > 0 && done <= there, true, "how many are carried out");
    turns.expect_silence("the others");
    turns.tell(FINISH, handle);
    turns.flush();
    let mut got = Vec::new();
    must(far.read_to_end(&mut got), "read");
    expect(got.len(), done, "what they sent");
    let nothing = turn(&turns, [region + PAGE as u64, 1, 0, 0, 0]);
    expect(nothing, Err(Error(EFAULT)), "none that is there");
    turns.expect_silence("none");
}

/// One thread waits, and what there is to say comes of the ops of another that
/// asks for no events.
fn tells_the_thread_that_waits() {
    // Credit that a connection has waited for.
    let mut turns = Turns::new(4 << 20);
    let (near, far) = pair("127.0.0.1");
    turns.attach(&near);
    write_all(far, noise(900_000, 1));
    let mut ops = Vec::new();
    while let Some(event) = turns.next_within(BRIEFLY) {
        turns.release(&event);
        ops.append(&mut turns.ops);
    }
    expect(while_waiting(&turns, &ops).kind, DATA, "after credit");

    // A handle that a connection in the listener has waited for.
    const RLIMIT_NOFILE: u64 = 7;
    let mut turns = Turns::new(1 << 20);
    let listener = must(TcpListener::bind("127.0.0.1:0"), "listen");
    let address = must(listener.local_addr(), "address");
    let connect = |_| must(TcpStream::connect(address), "connect");
    let others: Vec<TcpStream> = (0..20).map(connect).collect();
    turns.attach(&listener);
    let mut old = [0u64; 2];
    let limit = |new: u64, old: u64| call(Sys::prlimit64, [0, RLIMIT_NOFILE, new, old]);
    must(limit(0, &raw mut old as u64), "prlimit64");
    let new = [10, old[1]];
    must(limit(&raw const new as u64, 0), "prlimit64");
    let mut handle = 0;
    while let Some(event) = turns.next_within(BRIEFLY) {
        handle = event.value;
        turns.release(&event);
    }
    turns.flush();
    let close = Op {
        code: CLOSE,
        handle,
        ..Op::default()
    };
    expect(
        while_waiting(&turns, &[close]).kind,
        ACCEPTED,
        "after a free handle",
    );
    must(limit(&raw const old as u64, 0), "prlimit64");
    drop(others);

    // An op that is refused.
    let turns = Turns::new(1 << 20);
    let bad = Op {
        code: SEND,
        ..Op::default()
    };
    let event = while_waiting(&turns, &[bad]);
    expect(
        (event.kind, event.value),
        (REFUSED, EBADF),
        "after a bad op",
    );
}

/// What a thread that waits hears first of what `ops` bring about.
fn while_waiting(turns: &Turns, ops: &[Op]) -> Event {
    let queue = &turns.queue;
    thread::scope(|scope| {
        let waiter = scope.spawn(move || {
            let mut events = [Event::default(); 32];
            // SAFETY: there are no ops.
            let count = unsafe { queue.turn(&[], &mut events, Some(Duration::from_secs(5))) };
            expect(
                must(count, "waiting") > 0,
                true,
                "whether it hears anything",
            );
            events[0]
        });
        thread::sleep(BRIEFLY);
        // SAFETY: nobody looks at what the ops give back.
        must(unsafe { queue.turn(ops, &mut [], None) }, "a turn");
        waiter.join().expect("the waiter")
    })
}

/// A call that makes no queue leaves nothing behind, and a queue that nothing
/// arrived at takes little, whatever it may grow to.
fn leaves_no_mapping() {
    let mappings = || {
        let maps = must(std::fs::read_to_string("/proc/self/maps"), "maps");
        let of_queues = maps.lines().filter(|line| line.ends_with("[queue]"));
        of_queues.count()
    };
    let before = (mappings(), kib("../meminfo", "MemFree"));
    for _ in 0..100 {
        let refused = raw(QUEUE, [1 << 30, NOWHERE, 0, 0, 0, 0]);
        expect(refused, Err(Error(EFAULT)), "nowhere to write the place");
    }
    const RLIMIT_NOFILE: u64 = 7;
    let mut old = [0u64; 2];
    let limit = |new: u64, old: u64| call(Sys::prlimit64, [0, RLIMIT_NOFILE, new, old]);
    must(limit(0, &raw mut old as u64), "prlimit64");
    let new = [3, old[1]];
    must(limit(&raw const new as u64, 0), "prlimit64");
    let mut place = Place::default();
    for _ in 0..100 {
        let refused = raw(QUEUE, [1 << 30, &raw mut place as u64, 0, 0, 0, 0]);
        expect(refused, Err(Error(EMFILE)), "no descriptor");
    }
    must(limit(&raw const old as u64, 0), "prlimit64");
    expect(mappings(), before.0, "mappings after calls that failed");
    let queues: Vec<_> = (0..100)
        .map(|_| must(Queue::new(1 << 30), "a queue"))
        .collect();
    let taken = before.1.saturating_sub(kib("../meminfo", "MemFree"));
    if taken > 16 << 10 {
        fail(format!(
            "100 queues that nothing arrived at hold {taken} KiB"
        ));
    }
    drop(queues);
}
