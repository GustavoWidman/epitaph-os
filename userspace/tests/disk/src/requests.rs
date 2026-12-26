//! Contexts of `io_setup` under one kernel after another. Transfers end before
//! their program rests, and what waits for a file to be ready waits on.

use std::fs::File;
use std::io::{PipeReader, PipeWriter, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::slice;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use cases::aio::{Context, Event, Iocb, FSYNC, POLL, PREAD, PWRITE};
use cases::fail;
use cases::identity::{expect, must};
use cases::memory::PAGE;
use cases::pty::{self, POLLIN, POLLOUT};
use cases::raw::{call, Sys, EINPROGRESS};
use disk::objects::{eventfd, new_pipe, read_count, signalfd, O_NONBLOCK};

use crate::{new, open, signals, KERNELS};

const O_DIRECT: i32 = if cfg!(target_arch = "aarch64") {
    0o200_000
} else {
    0o40000
};
const NOW: Option<Duration> = Some(Duration::ZERO);

fn poll(file: &impl AsRawFd, events: i16, data: u64) -> Iocb {
    Iocb {
        buf: events as u64,
        ..Iocb::new(POLL, file.as_raw_fd(), data)
    }
}

/// One that stays where it is, as its address is its name.
fn submit(context: &Context, request: Iocb) -> Box<Iocb> {
    let mut request = Box::new(request);
    let address = &raw mut *request as u64;
    expect(context.submit_at(&[address]), Ok(1), "io_submit");
    request
}

/// What `request` leaves once its file has something to read.
fn readable(request: &Iocb) -> Event {
    ended(request, POLLIN.into())
}

fn ended(request: &Iocb, res: i64) -> Event {
    Event {
        data: request.data,
        obj: request as *const Iocb as u64,
        res,
        res2: 0,
    }
}

/// Moves the ring of `context`, whose name that changes.
fn moved(context: Context) -> Context {
    const MAYMOVE_FIXED: u64 = 3;
    /// `MAP_PRIVATE | MAP_ANONYMOUS`
    const PRIVATE: u64 = 0x22;
    let size = PAGE as u64;
    let free = [0, size, 0, PRIVATE, u64::MAX, 0];
    let target = must(call(Sys::mmap, free), "a free page");
    let args = [context.0, size, size, MAYMOVE_FIXED, target];
    expect(call(Sys::mremap, args), Ok(target), "moving a ring");
    Context(target)
}

/// What waits from one look to the next.
struct Round {
    /// Over at once, but nobody has taken their events.
    unread: [Box<Iocb>; 2],
    pipes: [(PipeReader, PipeWriter); 3],
    near: Box<Iocb>,
    /// Its thread has ended.
    of_another: Box<Iocb>,
    /// No descriptor leads to its file.
    closed: (Box<Iocb>, PipeWriter),
    called_off: Box<Iocb>,
}

impl Round {
    fn new(context: &Context, signal: &File, number: u64) -> Self {
        let pipes = [(); 3].map(|()| new_pipe());
        let data = |kind: u64| number << 8 | kind;
        let ready = |kind| submit(context, poll(&pipes[0].1, POLLOUT, data(kind)));
        let unread = [ready(1), ready(2)];
        let near = poll(&pipes[0].0, POLLIN, data(3)).signals(signal.as_raw_fd());
        let of_another = poll(&pipes[1].0, POLLIN, data(4));
        let of_another = thread::scope(|scope| {
            let thread = scope.spawn(|| submit(context, of_another));
            thread.join().expect("a thread that submits")
        });
        let (reader, writer) = new_pipe();
        let closed = submit(context, poll(&reader, POLLIN, data(5)));
        drop(reader);
        Self {
            unread,
            near: submit(context, near),
            of_another,
            closed: (closed, writer),
            called_off: submit(context, poll(&pipes[2].0, POLLIN, data(6))),
            pipes,
        }
    }

    fn end(self, context: &Context, signal: &File) {
        for request in &self.unread {
            let event = Some(ended(request, POLLOUT.into()));
            expect(context.take(), event, "an event that nobody took");
        }
        expect(context.events(0, 1, NOW), Ok(vec![]), "the others wait");
        let next = |request: &Iocb, what| {
            let event = context.events(1, 1, None);
            expect(event, Ok(vec![readable(request)]), what);
        };
        let quiet = "a signal before the end";
        expect(pty::poll(signal.as_raw_fd(), 0) & POLLIN, 0, quiet);
        must((&self.pipes[0].1).write_all(b"x"), "writing");
        next(&self.near, "a request that waits");
        expect(read_count(signal), Ok(1), "the signal of its end");
        must((&self.pipes[1].1).write_all(b"x"), "writing");
        next(&self.of_another, "one whose thread has ended");
        must((&self.closed.1).write_all(b"x"), "writing");
        next(&self.closed.0, "one whose file is closed");
        let address = &raw const *self.called_off as u64;
        expect(context.cancel(address), Err(EINPROGRESS), "io_cancel");
        let event = context.events(1, 1, None);
        let wanted = ended(&self.called_off, 0);
        expect(event, Ok(vec![wanted]), "one that is called off");
    }
}

/// Has requests that wait under one kernel and end under the next, and events
/// that it takes there.
pub fn waits() -> impl FnMut() {
    let context = moved(Context::new(16));
    let signal = eventfd(0, O_NONBLOCK as u64);
    let mut waiting: Option<Round> = None;
    let mut number = 0;
    move || {
        if let Some(round) = waiting.take() {
            round.end(&context, &signal);
        }
        number += 1;
        waiting = Some(Round::new(&context, &signal, number));
    }
}

/// Has a request whose ring it unmapped. Its end still signals an eventfd.
pub fn unmapped() -> impl FnMut() {
    let context = Context::new(16);
    let signal = eventfd(0, O_NONBLOCK as u64);
    let (reader, mut writer) = new_pipe();
    let polled = poll(&reader, POLLIN, 1).signals(signal.as_raw_fd());
    let request = submit(&context, polled);
    must(call(Sys::munmap, [context.0, PAGE as u64]), "munmap");
    let mut number = 0;
    move || {
        let _ = (&reader, &request);
        number += 1;
        expect(pty::poll(signal.as_raw_fd(), 0) & POLLIN, 0, "it waits");
        if number == KERNELS + 1 {
            must(writer.write_all(b"x"), "writing");
            expect(read_count(&signal), Ok(1), "the signal of its end");
        }
    }
}

/// Looks whether the count that a thread keeps comes to what it should.
fn comes_to(count: &AtomicU64, wanted: u64, what: &str) {
    let start = Instant::now();
    while count.load(Ordering::SeqCst) < wanted {
        if start.elapsed() > Duration::from_secs(20) {
            fail(format!("{what} does not go on"));
        }
        thread::sleep(Duration::from_millis(1));
    }
}

/// Has two threads that wait in `io_getevents`, for a pipe and for a signal.
pub fn hears() -> impl FnMut() {
    const SIGNAL: i32 = 42;
    signals(&[SIGNAL]);
    let start = |name: &'static str, mut file: File, len: usize| {
        let count = Arc::new(AtomicU64::new(0));
        let heard = count.clone();
        thread::spawn(move || {
            let context = Context::new(4);
            loop {
                let number = heard.load(Ordering::SeqCst);
                let request = submit(&context, poll(&file, POLLIN, number));
                let event = context.events(1, 1, None);
                expect(event, Ok(vec![readable(&request)]), name);
                must(file.read_exact(&mut vec![0; len]), name);
                heard.fetch_add(1, Ordering::SeqCst);
            }
        });
        count
    };
    let (reader, mut writer) = new_pipe();
    let reader = OwnedFd::from(reader).into();
    let of_pipe = start("io_getevents at a pipe", reader, 1);
    let signaled = signalfd(SIGNAL, 0);
    let of_signals = start("io_getevents at a signalfd", signaled, 128);
    let mut number = 0;
    move || {
        number += 1;
        expect(of_pipe.load(Ordering::SeqCst), number - 1, "it waits");
        must(writer.write_all(b"x"), "writing");
        comes_to(&of_pipe, number, "one that waits for a pipe");
        let own = u64::from(std::process::id());
        must(call(Sys::kill, [own, SIGNAL as u64]), "kill");
        comes_to(&of_signals, number, "one that waits for a signal");
    }
}

const BLOCKS: usize = 16;
const BLOCK: usize = 16 << 10;

#[repr(C, align(4096))]
struct Blocks([[u8; BLOCK]; BLOCKS]);

/// Transfers all `blocks`, each by a request of its own.
fn transfer(context: &Context, file: &File, opcode: u16, blocks: *mut Blocks) {
    let mut requests: Vec<Iocb> = (0..BLOCKS)
        .map(|at| {
            let buffer = blocks.cast::<u8>().wrapping_add(at * BLOCK);
            let request = Iocb::new(opcode, file.as_raw_fd(), at as u64);
            request.with(buffer, BLOCK, (at * BLOCK) as i64)
        })
        .collect();
    let count = BLOCKS as u64;
    expect(context.submit(&mut requests), Ok(count), "transfers");
    let events = must(context.events(BLOCKS as i64, BLOCKS, None), "io_getevents");
    let mut ends: Vec<_> = events.iter().map(|event| (event.data, event.res)).collect();
    ends.sort();
    let wanted: Vec<_> = (0..count).map(|at| (at, BLOCK as i64)).collect();
    expect(ends, wanted, "how the transfers end");
}

/// Has a thread that writes and reads all the while, past the page cache and
/// through it, and compares.
pub fn transfers(place: &str) -> impl FnMut() {
    let files = [("direct", O_DIRECT), ("cached", 0)].map(|(name, flags)| {
        let path = format!("{place}/{name}");
        drop(new(&path));
        let options = &mut File::options();
        open(&path, options.read(true).write(true).custom_flags(flags))
    });
    let count = Arc::new(AtomicU64::new(0));
    let rounds = count.clone();
    thread::spawn(move || {
        let context = Context::new(2 * BLOCKS as u32);
        let mut blocks = Box::new(Blocks([[0; BLOCK]; BLOCKS]));
        loop {
            let round = rounds.load(Ordering::SeqCst) + 1;
            for (at, block) in blocks.0.iter_mut().enumerate() {
                let word = (round << 8 | at as u64).to_ne_bytes();
                let (words, _) = block.as_chunks_mut::<8>();
                words.fill(word);
            }
            let written = blocks.0;
            for file in &files {
                blocks.0 = written;
                transfer(&context, file, PWRITE, &raw mut *blocks);
                let mut sync = Iocb::new(FSYNC, file.as_raw_fd(), round);
                expect(context.submit(slice::from_mut(&mut sync)), Ok(1), "fsync");
                expect(context.results(1), vec![(round, 0)], "how it ends");
                blocks.0 = [[0; BLOCK]; BLOCKS];
                transfer(&context, file, PREAD, &raw mut *blocks);
                expect(blocks.0 == written, true, "what was written");
            }
            rounds.store(round, Ordering::SeqCst);
        }
    });
    move || {
        let seen = count.load(Ordering::SeqCst);
        comes_to(&count, seen + 2, "a thread that writes and reads");
    }
}
