// standalone: Carries an Epitaph ELF note.
//! What a queue does beside serving connections: it waits, wakes, watches
//! files, refuses what makes no sense and gives memory back.

use std::{
    fs::File,
    io::{Read, Write},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    thread,
    time::{Duration, Instant},
};

use cases::{
    fail,
    identity::{expect, must},
    memory,
    networks::eventually,
    raw::{call, Sys},
    signals,
    turns::{noise, pair, write_all, Turns},
};
use epitaph::*;

epitaph::native!();

const EBADF: u32 = 9;
const EFAULT: u32 = 14;
const EBUSY: i32 = 16;
const EINVAL: u32 = 22;
const ENOTSOCK: i32 = 88;
const EMSGSIZE: u32 = 90;
const ENOTCONN: i32 = 107;

fn main() {
    drop(Turns::new(1 << 20));
    waits();
    wakes();
    watches();
    several_watch();
    is_watched();
    refuses();
    is_read_only();
    runs_out();
    gives_memory_back();
    goes_away();
}

fn waits() {
    let turns = Turns::new(1 << 20);
    let mut events = [Event::default(); 32];
    let start = Instant::now();
    // SAFETY: there are no ops.
    let nothing = unsafe {
        let patience = Some(Duration::from_millis(40));
        turns.queue.turn(&[], &mut events, patience)
    };
    expect(nothing, Ok(0), "a wait");
    expect(
        start.elapsed() >= Duration::from_millis(40),
        true,
        "how long",
    );
    // A signal ends the wait.
    signals::interrupt_after(Duration::from_millis(20));
    // SAFETY: there are no ops.
    let count = unsafe { turns.queue.turn(&[], &mut events, None) };
    expect(must(count, "a turn"), 0, "after a signal");
    // Without room for events a turn only does what it is told.
    // SAFETY: as above.
    let count = unsafe { turns.queue.turn(&[], &mut [], None) };
    expect(must(count, "a turn"), 0, "without room");
    // SAFETY: as above.
    let few = unsafe { turns.queue.turn(&[], &mut events[..31], None) };
    expect(few, Err(Error(EINVAL as i32)), "too little room");
}

fn wakes() {
    let turns = Turns::new(1 << 20);
    let wake = [Op {
        code: WAKE,
        ..Op::default()
    }];
    thread::scope(|scope| {
        for _ in 0..100 {
            let queue = &turns.queue;
            // SAFETY: the op names no memory.
            let waker = scope.spawn(move || unsafe { queue.turn(&wake, &mut [], None) });
            let mut events = [Event::default(); 32];
            // SAFETY: there are no ops.
            let count = unsafe { queue.turn(&[], &mut events, None) };
            expect(must(count, "a turn"), 1, "an event");
            expect(events[0].kind, WOKEN, "which");
            must(waker.join().expect("the waker"), "waking");
        }
    });
    wakes_others(&turns, &wake);
}

/// A `WAKE` is never for the call that sends it, also if that has room for
/// events and waits itself.
fn wakes_others(turns: &Turns, wake: &[Op]) {
    const WAITERS: usize = 4;
    let queue = &turns.queue;
    let wait = |ops: &[Op], patience| {
        let mut events = [Event::default(); 32];
        // SAFETY: the ops name no memory.
        let count = must(unsafe { queue.turn(ops, &mut events, patience) }, "a turn");
        let is_woken = events[..count].iter().all(|event| event.kind == WOKEN);
        expect(is_woken, true, "what there is to say");
        count
    };
    let briefly = Some(Duration::from_millis(20));
    thread::scope(|scope| {
        // Each wakes the next.
        let waiters = [(); WAITERS].map(|()| {
            scope.spawn(|| {
                let count = wait(&[], None);
                // SAFETY: the op names no memory.
                must(unsafe { queue.turn(wake, &mut [], None) }, "waking");
                count
            })
        });
        expect(
            wait(wake, Some(Duration::ZERO)),
            0,
            "what a call sends itself",
        );
        for waiter in waiters {
            expect(waiter.join().expect("a waiter"), 1, "how often");
        }
        expect(wait(&[], briefly), 1, "what the last one sent");
        expect(wait(&[], briefly), 0, "after that");
        // Two that wake each other.
        let other = scope.spawn(|| wait(wake, None));
        expect(wait(wake, None), 1, "one of two");
        expect(other.join().expect("the other"), 1, "the other of two");
    });
    // What nobody waited for is there later.
    for _ in 0..10 {
        // SAFETY: the op names no memory.
        must(unsafe { queue.turn(wake, &mut [], None) }, "waking");
    }
    expect(wait(&[], briefly), 1, "all of them at once");
    expect(wait(&[], briefly), 0, "and no more");
    expect(wait(wake, briefly), 0, "nobody else");
    expect(wait(&[], briefly), 1, "the next turn");
    expect(wait(&[], briefly), 0, "the one after");
}

fn pipe() -> (File, File) {
    let mut ends = [0i32; 2];
    must(call(Sys::pipe2, [ends.as_mut_ptr() as u64, 0]), "pipe");
    // SAFETY: the descriptors are new.
    ends.map(|fd| unsafe { File::from_raw_fd(fd) }).into()
}

/// A descriptor of any kind says when it is ready, once for each time.
fn watches() {
    const IN: u32 = 1;
    const HUP: u32 = 0x10;
    let mut turns = Turns::new(1 << 20);
    let (mut reader, mut writer) = pipe();
    let handle = must(turns.queue.watch(reader.as_raw_fd()), "watch");
    turns.expect_silence("an empty pipe");
    for round in 0..3 {
        must(writer.write_all(b"x"), "write");
        let event = turns.expect(READY, "a pipe");
        expect((event.handle, event.value & IN), (handle, IN), "for what");
        turns.expect_silence("nothing new");
        if round > 0 {
            must(reader.read_exact(&mut [0; 1]), "read");
        }
    }
    drop(writer);
    let event = turns.expect(READY, "a pipe without a writer");
    expect(event.value & HUP, HUP, "for what");
    turns.tell(SEND, handle);
    let event = turns.expect(REFUSED, "a pipe is no connection");
    expect(event.value as i32, ENOTCONN, "why");
    // It goes away with the file, and the handle can still be closed.
    drop(reader);
    turns.expect_silence("a file that is gone");
    turns.tell(CLOSE, handle);
    turns.expect_silence("closed");
    let file = must(File::open("/proc/self/exe"), "open");
    let refused = turns.queue.watch(file.as_raw_fd());
    expect(refused, Err(Error(1)), "a file that is always ready");
    let refused = turns.queue.watch(turns.queue.fd());
    expect(refused, Err(Error(EINVAL as i32)), "a queue in itself");
}

/// All queues that watch a file hear of it, and so does who reads it.
fn several_watch() {
    let (mut reader, mut writer) = pipe();
    let mut both = [(); 2].map(|()| Turns::new(1 << 20));
    let handles = both
        .each_ref()
        .map(|turns| must(turns.queue.watch(reader.as_raw_fd()), "watch"));
    let mut expect_all = |what: &str| {
        for (turns, handle) in both.iter_mut().zip(handles) {
            expect(turns.expect(READY, what).handle, handle, what);
            turns.expect_silence(what);
        }
    };
    must(writer.write_all(b"x"), "write");
    expect_all("a pipe that two watch");
    must(reader.read_exact(&mut [0; 1]), "read");
    thread::scope(|scope| {
        let read = scope.spawn(|| must(reader.read_exact(&mut [0; 1]), "read"));
        thread::sleep(Duration::from_millis(50));
        must(writer.write_all(b"x"), "write");
        expect(read.join().is_ok(), true, "a read of what two watch");
    });
}

/// `poll` and `epoll` say when a turn would find something.
fn is_watched() {
    let mut turns = Turns::new(1 << 20);
    let (near, mut far) = pair("127.0.0.1");
    let handle = turns.attach(&near);
    turns.flush();
    let ready = |timeout: i32| {
        let mut poll = [turns.queue.fd(), 1];
        let time = [
            i64::from(timeout / 1000),
            i64::from(timeout % 1000) * 1_000_000,
        ];
        let args = [poll.as_mut_ptr() as u64, 1, time.as_ptr() as u64, 0, 0];
        must(call(Sys::ppoll, args), "ppoll")
    };
    expect(ready(20), 0, "nothing");
    must(far.write_all(b"x"), "write");
    expect(ready(5000), 1, "something");
    let event = turns.expect(DATA, "a byte");
    expect((event.handle, event.len), (handle, 1), "which");
    let epoll = must(call(Sys::epoll_create1, [0]), "epoll");
    // SAFETY: the descriptor is new.
    let epoll = unsafe { OwnedFd::from_raw_fd(epoll as i32) };
    let refused = turns.queue.watch(epoll.as_raw_fd());
    expect(refused, Err(Error(EINVAL as i32)), "an epoll");
}

fn refuses() {
    let mut turns = Turns::new(1 << 20);
    let file = must(File::open("/proc/self/exe"), "open");
    expect(
        turns.queue.attach(file.as_raw_fd()),
        Err(Error(ENOTSOCK)),
        "a file",
    );
    expect(turns.queue.attach(-1), Err(Error(EBADF as i32)), "no file");
    let idle = must(call(Sys::socket, [2, 1, 0]), "socket");
    // SAFETY: the descriptor is new.
    let idle = unsafe { OwnedFd::from_raw_fd(idle as i32) };
    let refused = turns.queue.attach(idle.as_raw_fd());
    expect(refused, Err(Error(ENOTCONN)), "an idle socket");
    expect(
        turns.queue.descriptor(0),
        Err(Error(EBADF as i32)),
        "no handle",
    );

    let (near, mut far) = pair("127.0.0.1");
    let handle = turns.attach(&near);
    let other = Turns::new(1 << 20);
    for queue in [&turns.queue, &other.queue] {
        let again = queue.attach(near.as_raw_fd());
        expect(again, Err(Error(EBUSY)), "a connection that is served");
    }
    must(far.write_all(b"hello"), "write");
    let event = turns.expect(DATA, "bytes");
    let lent = turns.queue.address(&event);
    let send = Op {
        code: SEND,
        handle,
        ..Op::default()
    };
    let text = b"abc".as_ptr() as u64;
    // A block that nothing is lent of.
    let elsewhere = lent + (4 * BLOCK) as u64;
    for (what, op, error) in [
        ("no code", Op { code: 0, ..send }, EINVAL),
        ("no such code", Op { code: 77, ..send }, EINVAL),
        ("no handle", Op { handle: 0, ..send }, EBADF),
        (
            "bad bytes",
            Op {
                data: 8,
                data_len: 9,
                ..send
            },
            EFAULT,
        ),
        (
            "too many bytes",
            Op {
                data: text,
                data_len: MOST_DATA + 1,
                ..send
            },
            EMSGSIZE,
        ),
        (
            "not lent",
            Op {
                lent: text,
                lent_len: 3,
                ..send
            },
            EFAULT,
        ),
        (
            "across blocks",
            Op {
                lent,
                lent_len: BLOCK as u32 + 1,
                ..send
            },
            EFAULT,
        ),
        (
            "another block",
            Op {
                lent: elsewhere,
                lent_len: 3,
                ..send
            },
            EINVAL,
        ),
        (
            "nothing to release",
            Op {
                code: RELEASE,
                lent: elsewhere,
                ..send
            },
            EINVAL,
        ),
    ] {
        // The ones before and after it are carried out.
        turns.send(handle, b"1");
        turns.ops.push(op);
        turns.send(handle, b"2");
        let event = turns.expect(REFUSED, what);
        expect((event.at, event.value), (1, error), what);
        expect(event.handle, op.handle, what);
        let mut both = [0; 2];
        must(far.read_exact(&mut both), "read");
        expect(&both, b"12", what);
    }
    turns.release(&event);
    turns.release(&event);
    let refused = turns.expect(REFUSED, "released twice");
    expect((refused.at, refused.value), (1, EINVAL), "which");

    // Once nothing serves it, something else may.
    turns.tell(CLOSE, handle);
    turns.flush();
    let mut turns = other;
    turns.attach(&near);
    must(far.write_all(b"again"), "write");
    let event = turns.expect(DATA, "bytes for the other queue");
    expect(turns.lent(&event), b"again", "what");
}

/// The program cannot write to the queue's memory or make it writable.
fn is_read_only() {
    let mut turns = Turns::new(1 << 20);
    let (near, mut far) = pair("127.0.0.1");
    turns.attach(&near);
    must(far.write_all(b"hello"), "write");
    let event = turns.expect(DATA, "bytes");
    let at = turns.queue.address(&event);
    const ACCERR: i32 = 2;
    // SAFETY: the store faults, which the test is of.
    let fault = memory::fault(|| unsafe { (at as *mut u8).write_volatile(1) });
    expect(fault, Some((11, ACCERR)), "a store");
    let page = at & !4095;
    let refused = call(Sys::mprotect, [page, 4096, 3]);
    expect(refused, Err(13), "mprotect");
    expect(turns.lent(&event), b"hello", "what is there");
}

/// A queue whose memory is all lent goes on once the program gives some back,
/// and loses nothing.
fn runs_out() {
    const COUNT: usize = 12;
    let mut turns = Turns::new(1 << 20);
    let data = noise(1_500_000, 11);
    let mut writers = Vec::new();
    let mut handles = Vec::new();
    for _ in 0..COUNT {
        let (near, far) = pair("127.0.0.1");
        handles.push(turns.attach(&near));
        writers.push(thread::spawn(move || write_all(far, data)));
    }
    let mut got = vec![Vec::new(); COUNT];
    let mut held = Vec::new();
    let mut open = COUNT;
    while open > 0 {
        let Some(event) = turns.next_within(Duration::from_millis(20)) else {
            if held.is_empty() {
                fail("nothing is lent and nothing happens");
            }
            for event in held.drain(..) {
                turns.release(&event);
            }
            continue;
        };
        let of = handles.iter().position(|&handle| handle == event.handle);
        let of = of.unwrap_or_else(|| fail("an event of nobody"));
        match event.kind {
            DATA => {
                got[of].extend_from_slice(turns.lent(&event));
                held.push(event);
            }
            END => open -= 1,
            _ => fail(format!("running out: {event:?}")),
        }
    }
    for writer in writers {
        writer.join().expect("a writer");
    }
    expect(got.iter().all(|got| got == data), true, "what arrived");
}

fn resident() -> u64 {
    let maps = must(std::fs::read_to_string("/proc/self/smaps"), "smaps");
    let queue = maps
        .split("[queue]")
        .nth(1)
        .unwrap_or_else(|| fail("no queue"));
    let line = queue.lines().find(|line| line.starts_with("Rss:"));
    let count = line.and_then(|line| line.split_whitespace().nth(1));
    count
        .and_then(|count| count.parse().ok())
        .unwrap_or_else(|| fail("no size"))
}

/// What a burst took goes back when nobody needs it.
fn gives_memory_back() {
    let mut turns = Turns::new(16 << 20);
    let data = noise(6_000_000, 13);
    let mut writers = Vec::new();
    for _ in 0..16 {
        let (near, far) = pair("127.0.0.1");
        turns.attach(&near);
        writers.push(thread::spawn(move || write_all(far, data)));
    }
    let mut held = Vec::new();
    while let Some(event) = turns.next_within(Duration::from_millis(50)) {
        if event.kind == DATA {
            turns.lent(&event).chunks(4096).for_each(|page| {
                std::hint::black_box(page[0]);
            });
            held.push(event);
        }
    }
    let most = resident();
    expect(most > 4096, true, "what a burst takes");
    let mut open = writers.len();
    for event in held.drain(..) {
        turns.release(&event);
    }
    while open > 0 {
        let event = turns.event();
        match event.kind {
            DATA => turns.release(&event),
            END => open -= 1,
            _ => fail(format!("draining: {event:?}")),
        }
    }
    for writer in writers {
        writer.join().expect("a writer");
    }
    eventually("the memory of a burst goes back", || {
        turns.next_within(Duration::from_millis(500));
        resident() < 1024
    });
}

/// A queue that goes away with connections, lent bytes and a sender in the
/// middle of a write leaves nothing behind.
fn goes_away() {
    for _ in 0..20 {
        let mut turns = Turns::new(4 << 20);
        let (near, far) = pair("127.0.0.1");
        let handle = turns.attach(&near);
        let data = noise(5_000_000, 17);
        let writer = thread::spawn(move || {
            let mut far = far;
            let _ = far.write_all(data);
        });
        let event = turns.expect(DATA, "bytes");
        expect(event.handle, handle, "which");
        drop(near);
        drop(turns);
        writer.join().expect("the writer");
    }
}
