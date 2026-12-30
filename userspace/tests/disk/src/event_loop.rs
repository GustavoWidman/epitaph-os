//! Programs that wait at epolls go on together under one kernel after another.
//! One of them serves eight others all the while and hears of their requests
//! by an epoll. Others wait at an epoll for what comes only after the last
//! kernel. The first process has an epoll with files in each state, and looks
//! under each kernel whether it tells of the same ones.

use std::fs::{self, File};
use std::io::{PipeReader, PipeWriter, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, IntoRawFd};
use std::os::unix::net::UnixStream;
use std::thread;
use std::time::Duration;

use cases::aio::{Context, Iocb, POLL};
use cases::ev::{
    epoll_ctl, epoll_events, EpollEvent, EPOLLET, EPOLLHUP, EPOLLIN, EPOLLONESHOT, EPOLLOUT,
    EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD,
};
use cases::fail;
use cases::identity::{expect, must};
use cases::raw::{call, Sys, EEXIST, ELOOP, ENOENT};
use cases::sys::{self, Pid};
use disk::next::{self, say, with_proc, Next, INIT};
use disk::objects::{
    add, epoll, eventfd, file, keep_only, new_pipe, number, poll, read, read_count, set, signalfd,
    timerfd, watch, write, EFD_SEMAPHORE, IN, O_NONBLOCK,
};
use disk::together::{
    at, now, send, timeout, timespec, Answer, Timed, Waiter, Words, Worker, MONOTONIC,
};

/// How many kernels they go on under.
const KERNELS: u32 = 6;
const EPOLLEXCLUSIVE: u32 = 1 << 28;

fn main() {
    match std::env::args().next().as_deref() {
        Some(INIT) => go_on(),
        _ => next::start_again(),
    }
}

/// `epoll_ctl` that may fail.
fn control(epoll: &File, op: i32, file: &impl AsRawFd, events: u32, data: u64) -> Result<(), i32> {
    let mut event = EpollEvent { events, data };
    // SAFETY: the event is one, and is there until the call returns.
    let failed = unsafe { epoll_ctl(epoll.as_raw_fd(), op, file.as_raw_fd(), &mut event) };
    match failed {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0)),
    }
}

/// Another descriptor of the same open file, the lowest that is free.
fn duplicate(of: &impl AsRawFd) -> File {
    const F_DUPFD: u64 = 0;
    file(call(Sys::fcntl, [number(of), F_DUPFD, 0]), "F_DUPFD")
}

/// Waits without a timeout for one file, whose data is [`DATA`], and returns
/// its events.
fn wait(epoll: &impl AsRawFd) -> Answer {
    match epoll_events(epoll.as_raw_fd(), -1)[..] {
        [(events, DATA)] => Ok(events.into()),
        ref events => fail(format!("an epoll tells of {events:x?}")),
    }
}

/// What no kernel makes up.
const DATA: u64 = 0x0123_4567_89ab_cdef;

fn waiters() -> Vec<Waiter> {
    let mut all = Vec::new();
    let mut push = |waiter| all.push(waiter);

    for (name, events) in [
        ("epoll_wait at a pipe", EPOLLIN),
        ("epoll_wait at a pipe by its edge", EPOLLIN | EPOLLET),
        ("epoll_wait at a pipe once", EPOLLIN | EPOLLONESHOT),
        ("epoll_wait at a pipe with others", EPOLLIN | EPOLLEXCLUSIVE),
    ] {
        let (epoll, (reader, writer)) = (epoll(), new_pipe());
        watch(&epoll, &reader, events, DATA);
        let waits = || {
            keep_only(&[number(&epoll), number(&reader)]);
            wait(&epoll)
        };
        push(Waiter::new(name, Ok(IN), waits, move |_| {
            expect(write(&writer, b"yes"), Ok(3), "a write to a pipe");
            writer
        }));
    }

    let (at_end, (reader, writer)) = (epoll(), new_pipe());
    watch(&at_end, &reader, EPOLLIN, DATA);
    let waits = || {
        keep_only(&[number(&at_end), number(&reader)]);
        wait(&at_end)
    };
    let name = "epoll_wait until the end of a pipe";
    push(Waiter::new(name, Ok(EPOLLHUP.into()), waits, move |_| {
        drop(writer);
    }));

    // Each knows only the next one.
    let [outer, middle, inner] = [(); 3].map(|()| epoll());
    let count = eventfd(0, 0);
    watch(&outer, &middle, EPOLLIN, DATA);
    watch(&middle, &inner, EPOLLIN | EPOLLET, 1);
    watch(&inner, &count, EPOLLIN, 2);
    let polled = count.as_raw_fd();
    let kept = [&outer, &middle, &inner, &count].map(number);
    let waits = || {
        keep_only(&kept);
        expect(wait(&outer), Ok(IN), "the outer epoll");
        let inner = epoll_events(inner.as_raw_fd(), 0);
        expect(inner, vec![(EPOLLIN, 2)], "the inner epoll");
        read_count(&polled)
    };
    push(Waiter::new(
        "epoll_wait at an epoll in an epoll",
        Ok(5),
        waits,
        move |_| {
            expect(add(&count, 5), Ok(8), "a write to an eventfd");
        },
    ));

    let (polled, count) = (epoll(), eventfd(0, 0));
    watch(&polled, &count, EPOLLIN, DATA);
    let kept = [&polled, &count].map(number);
    let waits = || {
        keep_only(&kept);
        poll(&polled, IN)
    };
    push(Waiter::new("poll of an epoll", Ok(IN), waits, move |_| {
        expect(add(&count, 5), Ok(8), "a write to an eventfd");
    }));

    let (at_timer, timer) = (epoll(), timerfd(MONOTONIC));
    watch(&at_timer, &timer, EPOLLIN, DATA);
    let kept = [&at_timer, &timer].map(number);
    let waits = || {
        keep_only(&kept);
        wait(&at_timer)
    };
    let name = "epoll_wait at a timer that is off";
    push(Waiter::new(name, Ok(IN), waits, move |_| {
        set(&timer, 0, Duration::from_millis(1), Duration::ZERO);
    }));

    let listener = must(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)), "bind");
    let address = must(listener.local_addr(), "getsockname");
    let at_listener = epoll();
    watch(&at_listener, &listener, EPOLLIN, DATA);
    let kept = [number(&at_listener), number(&listener)];
    let waits = || {
        keep_only(&kept);
        wait(&at_listener)
    };
    let name = "epoll_wait at a listener";
    push(Waiter::new(name, Ok(IN), waits, move |_| {
        let client = must(TcpStream::connect(address), "connect");
        (listener, client)
    }));

    let signal = sys::SIGUSR1 as u64;
    let waits = || {
        keep_only(&[]);
        let (epoll, signals) = (epoll(), signalfd(sys::SIGUSR1, 0));
        watch(&epoll, &signals, EPOLLIN, DATA);
        wait(&epoll)
    };
    let name = "epoll_wait at a signalfd";
    push(Waiter::new(name, Ok(IN), waits, move |pid| {
        send(pid, signal);
    }));

    let (reader, writer) = new_pipe();
    let waits = || {
        keep_only(&[number(&reader)]);
        at_ring(&reader)
    };
    let name = "io_getevents at a pipe";
    push(Waiter::new(name, Ok(IN), waits, move |_| {
        expect(write(&writer, b"yes"), Ok(3), "a write to a pipe");
        writer
    }));

    let waits = || {
        keep_only(&[]);
        at_ring(&signalfd(sys::SIGUSR1, 0))
    };
    let name = "io_getevents at a signalfd";
    push(Waiter::new(name, Ok(IN), waits, move |pid| {
        send(pid, signal);
    }));

    let waits = || {
        keep_only(&[]);
        at_many()
    };
    let name = "epoll_wait at one of many";
    push(Waiter::new(name, Ok(IN), waits, move |pid| {
        send(pid, signal);
    }));

    let waits = || {
        keep_only(&[]);
        at_many_sockets()
    };
    let name = "epoll_wait with many sockets";
    push(Waiter::new(name, Ok(IN), waits, move |pid| {
        send(pid, signal);
    }));
    all
}

/// Waits for `file` by a request of `io_submit`, and returns its events.
fn at_ring(file: &impl AsRawFd) -> Answer {
    let context = Context::new(1);
    let request = Iocb::new(POLL, file.as_raw_fd(), DATA);
    let request = Iocb { buf: IN, ..request };
    expect(context.submit(&mut [request]), Ok(1), "io_submit");
    let events = context.events(1, 1, None)?;
    expect((events.len(), events[0].data), (1, DATA), "the event");
    Ok(events[0].res as u64)
}

/// Lets this program have `count` descriptors.
fn allow_descriptors(count: u64) {
    const NOFILE: u64 = 7;
    let limits = [count; 2];
    let args = [0, NOFILE, at(&limits), 0];
    must(call(Sys::prlimit64, args), "RLIMIT_NOFILE");
}

/// So many sockets that the lists of them take more memory than a block has.
/// The next kernel reads each list into a buffer that moves as it grows, and
/// has the addresses that one left for another.
fn at_many_sockets() -> Answer {
    const PAIRS: u64 = 17_000;
    allow_descriptors(2 * PAIRS + 100);
    let pair = |number: u64| {
        let (mut from, to) = must(UnixStream::pair(), "a pair of sockets");
        must(from.write_all(&number.to_ne_bytes()), "a write to a socket");
        (from, to)
    };
    let mut pairs: Vec<_> = (0..PAIRS).map(pair).collect();
    let (epoll, signals) = (epoll(), signalfd(sys::SIGUSR1, 0));
    watch(&epoll, &signals, EPOLLIN, DATA);
    let events = wait(&epoll)?;
    for (number, (_, to)) in (0..).zip(&mut pairs) {
        let mut bytes = [0; 8];
        must(to.read_exact(&mut bytes), "a read from a socket");
        expect(u64::from_ne_bytes(bytes), number, "what a socket had");
    }
    Ok(events)
}

/// More files than one section of a record has room for. All but the signalfd
/// have nothing to tell.
fn at_many() -> Answer {
    const MANY: u64 = 60_000;
    allow_descriptors(MANY + 100);
    let epoll = epoll();
    let mut pipes = Vec::new();
    // As a list of 60000 at one file would take long to go through.
    while pipes.len() < 60 {
        let ends = new_pipe();
        watch(&epoll, &ends.0, EPOLLIN, 0);
        for _ in 1..MANY / 60 {
            let again = duplicate(&ends.0).into_raw_fd();
            watch(&epoll, &again, EPOLLIN, 0);
        }
        pipes.push(ends);
    }
    let signals = signalfd(sys::SIGUSR1, 0);
    watch(&epoll, &signals, EPOLLIN, DATA);
    wait(&epoll)
}

/// Those whose time runs out while the next kernel starts.
fn timed(words: &mut Words) -> Vec<Timed> {
    let milliseconds = timeout().as_millis() as i32;
    vec![
        Timed::new("epoll_wait with a timeout", Ok(0), words, || {
            keep_only(&[]);
            Ok(epoll_events(epoll().as_raw_fd(), milliseconds).len() as u64)
        }),
        Timed::new("epoll_pwait2 with a timeout", Ok(0), words, || {
            keep_only(&[]);
            let (time, mut event) = (timespec(timeout()), [0u64; 2]);
            let events = &raw mut event as u64;
            call(
                Sys::epoll_pwait2,
                [number(&epoll()), events, 1, at(&time), 0, 0],
            )
        }),
        Timed::new("io_getevents with a timeout", Ok(0), words, || {
            keep_only(&[]);
            let events = Context::new(1).events(1, 1, Some(timeout()))?;
            Ok(events.len() as u64)
        }),
        Timed::new("epoll_wait at a timer", Ok(IN), words, || {
            keep_only(&[]);
            let (epoll, timer) = (epoll(), timerfd(MONOTONIC));
            watch(&epoll, &timer, EPOLLIN, DATA);
            set(&timer, 0, timeout(), Duration::ZERO);
            wait(&epoll)
        }),
    ]
}

/// A program that answers the others, each of which waits for its answer
/// before it asks again.
struct Service {
    server: Pid,
    clients: Vec<Worker>,
    stop: File,
}

impl Service {
    const CLIENTS: usize = 8;
    const STOP: u64 = 99;

    fn new(words: &mut Words) -> Self {
        let stop = eventfd(0, 0);
        let pairs: [_; Self::CLIENTS] = std::array::from_fn(|_| (new_pipe(), new_pipe()));
        let clients = pairs.iter().map(|((_, ask), (answers, _))| {
            let mut last = 0u64;
            Worker::new("asked a server", words, move || {
                last += 1;
                expect(write(ask, &last.to_ne_bytes()), Ok(8), "a request");
                let mut answer = [0; 8];
                expect(read(answers, &mut answer), Ok(8), "an answer");
                expect(u64::from_ne_bytes(answer), !last, "the answer");
            })
        });
        let clients = clients.collect();
        let server = sys::spawn(|| {
            let ends = pairs.each_ref();
            serve(
                &stop,
                ends.map(|((requests, _), (_, answer))| (requests, answer)),
            );
            0
        });
        Self {
            server,
            clients,
            stop,
        }
    }

    fn end(self) {
        self.clients.into_iter().for_each(Worker::end);
        expect(add(&self.stop, 1), Ok(8), "a write to an eventfd");
        expect(sys::wait(self.server), 0, "how the server ended");
    }
}

/// Answers requests until `stop` has a count. It waits for one kind of file by
/// its level and for the other by its edge, so it takes all there is of that.
fn serve(stop: &File, clients: [(&PipeReader, &PipeWriter); Service::CLIENTS]) {
    let epoll = epoll();
    watch(&epoll, stop, EPOLLIN, Service::STOP);
    for (place, (requests, _)) in clients.iter().enumerate() {
        let by_edge = if place % 2 == 0 { 0 } else { EPOLLET };
        watch(&epoll, *requests, EPOLLIN | by_edge, place as u64);
    }
    loop {
        for (events, place) in epoll_events(epoll.as_raw_fd(), -1) {
            expect(events, EPOLLIN, "the events of a server");
            if place == Service::STOP {
                return;
            }
            let (requests, answer) = clients[place as usize];
            // An edge may be told once more, without a request.
            if poll_now(requests) {
                let mut request = [0; 8];
                expect(read(requests, &mut request), Ok(8), "a request");
                let answered = !u64::from_ne_bytes(request);
                let answered = write(answer, &answered.to_ne_bytes());
                expect(answered, Ok(8), "an answer");
            }
        }
    }
}

/// Whether there is something to read.
fn poll_now(file: &impl AsRawFd) -> bool {
    let mut polled = [file.as_raw_fd(), IN as i32];
    let (polled, none) = (&raw mut polled as u64, [0u64; 2]);
    must(call(Sys::ppoll, [polled, 1, at(&none), 0, 0]), "ppoll") == 1
}

/// The epoll of the first process. The data of each file is its name here.
struct Kept {
    epoll: File,
    outer: File,
    level: (PipeReader, PipeWriter),
    edge: (PipeReader, PipeWriter),
    once: File,
    /// Its first descriptor is closed, and another file has that number.
    moved: File,
    new: File,
    shown: Vec<String>,
}

const LEVEL: u64 = 1;
const EDGE: u64 = 2;
const ONCE: u64 = 3;
const MOVED: u64 = 4;
const NEW: u64 = 5;

impl Kept {
    fn new() -> Self {
        let [epoll, outer] = [(); 2].map(|()| epoll());
        watch(&outer, &epoll, EPOLLIN, DATA);
        let [level, edge] = [(); 2].map(|()| new_pipe());
        for (_, writer) in [&level, &edge] {
            expect(write(writer, b"here"), Ok(4), "a write to a pipe");
        }
        watch(&epoll, &level.0, EPOLLIN, LEVEL);
        watch(&epoll, &edge.0, EPOLLIN | EPOLLET, EDGE);
        let once = eventfd(5, 0);
        watch(&epoll, &once, EPOLLIN | EPOLLONESHOT, ONCE);

        let first = eventfd(1, 0);
        watch(&epoll, &first, EPOLLIN, MOVED);
        let moved = duplicate(&first);
        let closed = first.as_raw_fd();
        drop(first);
        let new = eventfd(0, EFD_SEMAPHORE | O_NONBLOCK as u64);
        expect(new.as_raw_fd(), closed, "the lowest free descriptor");
        watch(&epoll, &new, EPOLLIN, NEW);

        let kept = Self {
            shown: with_proc(|| shown(&epoll)),
            epoll,
            outer,
            level,
            edge,
            once,
            moved,
            new,
        };
        kept.tells(&[LEVEL, EDGE, ONCE, MOVED], "at first");
        kept.tells(&[LEVEL, MOVED], "of what stays");
        // It is off by now, which shows.
        let shown = with_proc(|| shown(&kept.epoll));
        Self { shown, ..kept }
    }

    /// The epoll tells of these files.
    fn tells(&self, wanted: &[u64], when: &str) {
        let mut found: Vec<u64> = epoll_events(self.epoll.as_raw_fd(), 0)
            .into_iter()
            .map(|(events, data)| match events {
                EPOLLIN => data,
                _ => fail(format!("{data} has the events {events:x}")),
            })
            .collect();
        found.sort_unstable();
        expect(&found[..], wanted, &format!("what an epoll tells {when}"));
    }

    fn look(&self) {
        let shown = with_proc(|| shown(&self.epoll));
        expect(&shown, &self.shown, "what /proc has on an epoll");
        expect(poll(&self.outer, IN), Ok(IN), "an epoll around it");
        // The next kernel tells of an edge once more.
        self.tells(&[LEVEL, EDGE, MOVED], "under the next kernel");
        self.tells(&[LEVEL, MOVED], "after that");

        expect(write(&self.edge.1, b"!"), Ok(1), "a write to a pipe");
        self.tells(&[LEVEL, EDGE, MOVED], "after a write");
        self.tells(&[LEVEL, MOVED], "of what stays");
        let once = EPOLLIN | EPOLLONESHOT;
        let changed = control(&self.epoll, EPOLL_CTL_MOD, &self.once, once, ONCE);
        expect(changed, Ok(()), "EPOLL_CTL_MOD");
        self.tells(&[LEVEL, ONCE, MOVED], "of one that is on again");
        self.tells(&[LEVEL, MOVED], "of that a second time");
        expect(add(&self.new, 1), Ok(8), "a write to an eventfd");
        self.tells(&[LEVEL, MOVED, NEW], "of a new file");
        expect(read_count(&self.new), Ok(1), "a new eventfd");
        self.tells(&[LEVEL, MOVED], "once nothing is left");

        let again = control(&self.epoll, EPOLL_CTL_ADD, &self.level.0, EPOLLOUT, 0);
        expect(again, Err(EEXIST), "watching a file twice");
        let circle = control(&self.epoll, EPOLL_CTL_ADD, &self.outer, EPOLLIN, 0);
        expect(circle, Err(ELOOP), "an epoll in a circle");
        let unknown = control(&self.epoll, EPOLL_CTL_DEL, &self.moved, 0, 0);
        expect(unknown, Err(ENOENT), "a file by another descriptor");
    }

    /// A file leaves the epoll once nobody has it open.
    fn end(mut self) {
        self.moved = eventfd(0, 0);
        self.tells(&[LEVEL], "once a file is closed");
        let deleted = control(&self.epoll, EPOLL_CTL_DEL, &self.level.0, 0, 0);
        expect(deleted, Ok(()), "EPOLL_CTL_DEL");
        self.tells(&[], "of nothing");
    }
}

/// The lines on files of what `/proc` has on `epoll`, sorted.
fn shown(epoll: &File) -> Vec<String> {
    let path = format!("/proc/self/fdinfo/{}", epoll.as_raw_fd());
    let text = must(fs::read_to_string(path), "an epoll under /proc");
    let lines = text.lines().filter(|line| line.starts_with("tfd:"));
    let mut lines: Vec<String> = lines.map(str::to_string).collect();
    lines.sort_unstable();
    expect(lines.len(), 5, "how many files an epoll has");
    lines
}

fn go_on() -> ! {
    let next = Next::found();
    let mut words = Words::shared();
    let mut waiters = waiters();
    let mut service = Service::new(&mut words);
    let kept = Kept::new();
    let used = words.used();
    for number in 1..=KERNELS {
        next.load(number);
        let timed = timed(&mut words);
        // They wait by the time that the next kernel starts.
        thread::sleep(Duration::from_millis(300));
        with_proc(|| waiters.iter_mut().for_each(|it| it.looks[0].take_asleep()));
        expect(next::reboot(), Ok(0), "starting the next kernel");
        let after = now();
        next::look_at_count(number);
        with_proc(|| waiters.iter_mut().for_each(|it| it.looks[1].take_asleep()));
        for waiter in &waiters {
            let [before, after] = &waiter.looks;
            before.compare(after);
        }
        kept.look();
        service.clients.iter_mut().for_each(Worker::look);
        timed.into_iter().for_each(|one| one.end(after));
        words.free(used);
        say(&format!("epolls go on under kernel {number}"));
    }
    Timed::all_went_on();
    // Its processes have the ends of the pipes of others open.
    service.end();
    waiters.into_iter().for_each(Waiter::end);
    kept.end();
    say(&format!("epolls went on under {KERNELS} kernels"));
    loop {
        thread::park();
    }
}
