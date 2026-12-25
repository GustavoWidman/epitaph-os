//! Programs that have pipes, eventfds, timers and signalfds between them go on
//! together under one kernel after another. A stream of bytes runs through
//! three of them all the while. Others wait in a call at one of those objects,
//! and what they wait for comes only after the last kernel: each of them hears
//! of it only if it waits at the new object. The first process has more of
//! them, each in another state, and looks under each kernel whether they are as
//! it left them.

use std::any::Any;
use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{pipe, PipeReader, PipeWriter, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::{expect, must};
use cases::raw::{call, Sys, CWD, EAGAIN, EBUSY, ECANCELED, EPIPE};
use cases::sys::{self, Pid};
use disk::next::{self, say, with_proc, Next, INIT};
use disk::together::{
    at, now, out, send, timespec, Answer, Timed, Waiter, Words, MONOTONIC, TIMEOUT,
};
use disk::written::{Rng, PAGE};

/// How many kernels they go on under.
const KERNELS: u32 = 6;

const REALTIME: u64 = 0;
const O_NONBLOCK: i32 = 0o4000;
const F_GETFD: u64 = 1;
const F_GETFL: u64 = 3;
const F_SETFL: u64 = 4;
const F_SETOWN: u64 = 8;
const F_SETPIPE_SZ: u64 = 1031;
const F_GETPIPE_SZ: u64 = 1032;
const FIONREAD: u64 = 0x541b;
const EFD_SEMAPHORE: u64 = 1;
const ABSOLUTE: u64 = 1;
const CANCEL_ON_SET: u64 = 2;
const IN: u64 = 1;
const OUT: u64 = 4;
const ERR: u64 = 8;
const HUP: u64 = 0x10;
const SIGUSR2: i32 = 12;
/// How many bytes a new pipe has room for.
const ROOM: usize = 1 << 16;

fn main() {
    match std::env::args().next().as_deref() {
        Some(INIT) => go_on(),
        _ => next::start_again(),
    }
}

fn number<T: AsRawFd>(file: &T) -> u64 {
    file.as_raw_fd() as u64
}

/// A file for the descriptor that a call returned.
fn file(made: Answer, what: &str) -> File {
    let descriptor = must(made, what) as i32;
    // SAFETY: the call made it for the caller alone.
    unsafe { OwnedFd::from_raw_fd(descriptor) }.into()
}

fn read(file: &impl AsRawFd, into: &mut [u8]) -> Answer {
    call(Sys::read, [number(file), out(into), into.len() as u64])
}

fn write(file: &impl AsRawFd, bytes: &[u8]) -> Answer {
    call(Sys::write, [number(file), at(bytes), bytes.len() as u64])
}

/// The 64 bits that an eventfd or a timerfd has.
fn read_count(file: &impl AsRawFd) -> Answer {
    let mut count = [0; 8];
    expect(read(file, &mut count)?, 8, "the length of a count");
    Ok(u64::from_ne_bytes(count))
}

fn add(eventfd: &impl AsRawFd, count: u64) -> Answer {
    write(eventfd, &count.to_ne_bytes())
}

/// Waits for `events`, and returns those that came.
fn poll(file: &impl AsRawFd, events: u64) -> Answer {
    let mut polled = [file.as_raw_fd(), events as i32];
    let count = call(Sys::ppoll, [out(&mut polled), 1, 0, 0, 0])?;
    expect(count, 1, "how many files are ready");
    Ok(polled[1] as u64 >> 16)
}

fn eventfd(count: u64, flags: u64) -> File {
    let made = file(call(Sys::eventfd2, [0, flags]), "eventfd2");
    if count > 0 {
        expect(add(&made, count), Ok(8), "a write to an eventfd");
    }
    made
}

fn timerfd(clock: u64) -> File {
    let flags = O_NONBLOCK as u64;
    file(call(Sys::timerfd_create, [clock, flags]), "timerfd_create")
}

/// Sets `timer` to `value`, and then every `interval`.
fn set(timer: &File, flags: u64, value: Duration, interval: Duration) {
    let [[a, b], [c, d]] = [interval, value].map(timespec);
    let setting = [a, b, c, d];
    let args = [number(timer), flags, at(&setting), 0];
    must(call(Sys::timerfd_settime, args), "timerfd_settime");
}

/// The time that `timer` has left, and its interval.
fn setting(timer: &File) -> [Duration; 2] {
    let mut found = [0; 4];
    let args = [number(timer), out(&mut found)];
    must(call(Sys::timerfd_gettime, args), "timerfd_gettime");
    let [a, b, c, d] = found;
    [(c, d), (a, b)].map(|(secs, nanos)| Duration::new(secs, nanos as u32))
}

fn realtime() -> Duration {
    let mut now = [0; 2];
    must(
        call(Sys::clock_gettime, [REALTIME, out(&mut now)]),
        "the time",
    );
    Duration::new(now[0], now[1] as u32)
}

/// Sets the wall clock to what it says.
fn set_clock() {
    let now = timespec(realtime());
    must(
        call(Sys::clock_settime, [REALTIME, at(&now)]),
        "clock_settime",
    );
}

fn signalfd(signal: i32, flags: i32) -> File {
    let set = 1u64 << (signal - 1);
    must(call(Sys::rt_sigprocmask, [0, at(&set), 0, 8]), "the mask");
    let made = call(Sys::signalfd4, [u64::MAX, at(&set), 8, flags as u64]);
    file(made, "signalfd4")
}

fn read_signal(signals: &File) -> Answer {
    let mut info = [0; 128];
    expect(read(signals, &mut info)?, 128, "the length of a signal");
    Ok(info[0].into())
}

fn new_pipe() -> (PipeReader, PipeWriter) {
    must(pipe(), "pipe")
}

fn full_pipe() -> (PipeReader, PipeWriter) {
    let (reader, writer) = new_pipe();
    expect(write(&writer, &[7; ROOM]), Ok(ROOM as u64), "a full pipe");
    (reader, writer)
}

fn read_all(mut reader: &PipeReader, count: usize) -> Vec<u8> {
    let mut bytes = vec![0; count];
    must(reader.read_exact(&mut bytes), "reading a pipe");
    bytes
}

/// Closes all but the first three descriptors and `kept`. The end of a pipe
/// comes only once nobody has the other side.
fn keep_only(kept: &[u64]) {
    for descriptor in (3..200).filter(|one| !kept.contains(one)) {
        let _ = call(Sys::close, [descriptor]);
    }
}

fn waiters() -> Vec<Waiter> {
    let mut all = at_pipes();
    all.extend(at_counts());
    all
}

fn at_pipes() -> Vec<Waiter> {
    let mut all = Vec::new();
    let mut add = |waiter| all.push(waiter);

    let (reader, writer) = new_pipe();
    let wait = || {
        keep_only(&[number(&reader)]);
        let mut bytes = [0; 8];
        let count = read(&reader, &mut bytes);
        expect(&bytes[..3], b"yes", "what comes through a pipe");
        count
    };
    add(Waiter::new(
        "read of an empty pipe",
        Ok(3),
        wait,
        move |_| {
            expect(write(&writer, b"yes"), Ok(3), "a write to a pipe");
            writer
        },
    ));

    let (reader, writer) = new_pipe();
    let wait = || {
        keep_only(&[number(&reader)]);
        poll(&reader, IN)
    };
    add(Waiter::new(
        "poll of an empty pipe",
        Ok(IN),
        wait,
        move |_| {
            expect(write(&writer, b"yes"), Ok(3), "a write to a pipe");
            writer
        },
    ));

    let (reader, writer) = full_pipe();
    let wait = || {
        keep_only(&[number(&writer)]);
        write(&writer, &[9])
    };
    add(Waiter::new(
        "write to a full pipe",
        Ok(1),
        wait,
        move |_| {
            expect(read_all(&reader, ROOM), vec![7; ROOM], "a full pipe");
            expect(read_all(&reader, 1), vec![9], "what had no room");
            reader
        },
    ));

    let (reader, writer) = full_pipe();
    let wait = || {
        keep_only(&[number(&writer)]);
        poll(&writer, OUT)
    };
    add(Waiter::new(
        "poll of a full pipe",
        Ok(OUT),
        wait,
        move |_| {
            expect(read_all(&reader, ROOM), vec![7; ROOM], "a full pipe");
            reader
        },
    ));

    // It has written a part, and goes on with the rest.
    const LONG: usize = 5 * ROOM / 2 + 1;
    let bytes = Rng(1).bytes(LONG);
    let (reader, writer) = new_pipe();
    let wait = || {
        keep_only(&[number(&writer)]);
        write(&writer, &bytes)
    };
    let wanted = bytes.clone();
    let name = "write of more than a pipe has room for";
    add(Waiter::new(name, Ok(LONG as u64), wait, move |_| {
        let is_same = read_all(&reader, LONG) == wanted;
        expect(is_same, true, "a write in pieces");
        reader
    }));

    let (reader, writer) = new_pipe();
    let wait = || {
        keep_only(&[number(&reader)]);
        read(&reader, &mut [0; 8])
    };
    let name = "read until the end of a pipe";
    add(Waiter::new(name, Ok(0), wait, move |_| drop(writer)));

    let (reader, writer) = new_pipe();
    let wait = || {
        keep_only(&[number(&reader)]);
        poll(&reader, IN)
    };
    let name = "poll until the end of a pipe";
    add(Waiter::new(name, Ok(HUP), wait, move |_| drop(writer)));

    let (reader, writer) = full_pipe();
    let wait = || {
        keep_only(&[number(&writer)]);
        write(&writer, &[9])
    };
    let name = "write until nobody reads";
    add(Waiter::new(name, Err(EPIPE), wait, move |_| drop(reader)));

    let (reader, writer) = full_pipe();
    let wait = || {
        keep_only(&[number(&writer)]);
        poll(&writer, 0)
    };
    let name = "poll until nobody reads";
    add(Waiter::new(name, Ok(ERR), wait, move |_| drop(reader)));

    let ((from, writer), (reader, to)) = (new_pipe(), new_pipe());
    let wait = || {
        keep_only(&[number(&from), number(&to)]);
        call(Sys::splice, [number(&from), 0, number(&to), 0, 100, 0])
    };
    add(Waiter::new("splice", Ok(3), wait, move |_| {
        expect(write(&writer, b"yes"), Ok(3), "a write to a pipe");
        expect(read_all(&reader, 3), b"yes".to_vec(), "what splice moved");
        (writer, reader)
    }));
    all
}

/// At what has a count.
fn at_counts() -> Vec<Waiter> {
    /// The most that an eventfd has.
    const MOST: u64 = u64::MAX - 1;
    let mut all = Vec::new();
    let mut push = |waiter| all.push(waiter);

    let empty = eventfd(0, 0);
    let own = empty.as_raw_fd();
    let wait = || {
        keep_only(&[number(&own)]);
        read_count(&own)
    };
    push(Waiter::new("read of an eventfd", Ok(5), wait, move |_| {
        expect(add(&empty, 5), Ok(8), "a write to an eventfd");
    }));
    let polled = eventfd(0, 0);
    let own = polled.as_raw_fd();
    let wait = || {
        keep_only(&[number(&own)]);
        poll(&own, IN)
    };
    push(Waiter::new("poll of an eventfd", Ok(IN), wait, move |_| {
        expect(add(&polled, 5), Ok(8), "a write to an eventfd");
    }));
    let full = eventfd(MOST, 0);
    let own = full.as_raw_fd();
    let wait = || {
        keep_only(&[number(&own)]);
        add(&own, 3)
    };
    push(Waiter::new("write to an eventfd", Ok(8), wait, move |_| {
        expect(read_count(&full), Ok(MOST), "a full eventfd");
        expect(read_count(&full), Ok(3), "what had no room");
    }));
    let full = eventfd(MOST, 0);
    let own = full.as_raw_fd();
    let wait = || {
        keep_only(&[number(&own)]);
        poll(&own, OUT)
    };
    push(Waiter::new(
        "poll of a full eventfd",
        Ok(OUT),
        wait,
        move |_| {
            expect(read_count(&full), Ok(MOST), "a full eventfd");
        },
    ));

    let soon = Duration::from_millis(1);
    let timer = file(call(Sys::timerfd_create, [MONOTONIC, 0]), "timerfd_create");
    let own = timer.as_raw_fd();
    let wait = || {
        keep_only(&[number(&own)]);
        read_count(&own)
    };
    let name = "read of a timer that is off";
    push(Waiter::new(name, Ok(1), wait, move |_| {
        set(&timer, 0, soon, Duration::ZERO);
    }));
    let timer = timerfd(MONOTONIC);
    let own = timer.as_raw_fd();
    let wait = || {
        keep_only(&[number(&own)]);
        poll(&own, IN)
    };
    let name = "poll of a timer that is off";
    push(Waiter::new(name, Ok(IN), wait, move |_| {
        set(&timer, 0, soon, Duration::ZERO);
    }));

    let wanted = sys::SIGUSR1 as u64;
    let wait = || {
        keep_only(&[]);
        read_signal(&signalfd(sys::SIGUSR1, 0))
    };
    push(Waiter::new(
        "read of a signalfd",
        Ok(wanted),
        wait,
        move |pid| {
            send(pid, wanted);
        },
    ));
    let wait = || {
        keep_only(&[]);
        let signals = signalfd(sys::SIGUSR1, 0);
        expect(poll(&signals, IN), Ok(IN), "a signalfd");
        read_signal(&signals)
    };
    push(Waiter::new(
        "poll of a signalfd",
        Ok(wanted),
        wait,
        move |pid| {
            send(pid, wanted);
        },
    ));
    all
}

/// Those whose timers run out at their time.
fn timed(words: &mut Words) -> Vec<Timed> {
    let blocking = |clock| {
        keep_only(&[]);
        file(call(Sys::timerfd_create, [clock, 0]), "timerfd_create")
    };
    vec![
        Timed::new("read of a timerfd", Ok(1), words, || {
            let timer = blocking(MONOTONIC);
            set(&timer, 0, TIMEOUT, Duration::ZERO);
            read_count(&timer)
        }),
        Timed::new("poll of a timerfd", Ok(IN), words, || {
            let timer = blocking(MONOTONIC);
            set(&timer, 0, TIMEOUT, Duration::from_secs(1));
            poll(&timer, IN)
        }),
        Timed::new("read of a timerfd by the wall clock", Ok(1), words, || {
            let timer = blocking(REALTIME);
            set(&timer, ABSOLUTE, realtime() + TIMEOUT, Duration::ZERO);
            read_count(&timer)
        }),
    ]
}

/// Bytes that two programs make alike, in pieces of any length.
struct Stream {
    bytes: Rng,
    left: VecDeque<u8>,
}

impl Stream {
    fn new() -> Self {
        Self {
            bytes: Rng(0x5eed),
            left: VecDeque::new(),
        }
    }

    fn next(&mut self, count: usize) -> Vec<u8> {
        while self.left.len() < count {
            self.left.extend(self.bytes.bytes(ROOM));
        }
        self.left.drain(..count).collect()
    }
}

/// The first of three programs writes a stream into a pipe, the second changes
/// each byte and writes it into another, and the third looks whether all of
/// it comes.
struct Pipeline {
    pids: [Pid; 3],
    is_over: &'static AtomicU64,
    written: &'static AtomicU64,
    read: &'static AtomicU64,
}

const CHANGE: u8 = 0x5a;

impl Pipeline {
    fn new(words: &mut Words) -> Self {
        let [is_over, written, read] = [(); 3].map(|()| words.take());
        let ((from, writer), (reader, to)) = (new_pipe(), new_pipe());
        // Each write into this one has to wait, and many end in the middle of
        // it.
        let size = call(Sys::fcntl, [number(&to), F_SETPIPE_SZ, PAGE as u64]);
        expect(size, Ok(PAGE as u64), "F_SETPIPE_SZ");
        let [from_end, reader_end] = [&from, &reader].map(number);
        let [writer_end, to_end] = [&writer, &to].map(number);
        let first = sys::spawn(|| {
            keep_only(&[writer_end]);
            let (mut stream, mut lengths) = (Stream::new(), Rng(1));
            while is_over.load(Ordering::Relaxed) == 0 {
                let piece = stream.next(1 + lengths.below(3 * ROOM));
                let count = piece.len() as u64;
                expect(write(&writer, &piece), Ok(count), "a write that waits");
                written.fetch_add(count, Ordering::Relaxed);
            }
            0
        });
        let second = sys::spawn(|| {
            keep_only(&[from_end, to_end]);
            let mut lengths = Rng(2);
            loop {
                let mut piece = vec![0; 1 + lengths.below(ROOM)];
                if lengths.below(2) == 0 {
                    must(poll(&from, IN), "poll");
                }
                let count = must(read_from(&from, &mut piece), "a read");
                if count == 0 {
                    return 0;
                }
                let piece = &mut piece[..count];
                piece.iter_mut().for_each(|byte| *byte ^= CHANGE);
                expect(write(&to, piece), Ok(count as u64), "a write that waits");
            }
        });
        let third = sys::spawn(|| {
            keep_only(&[reader_end]);
            let (mut stream, mut lengths) = (Stream::new(), Rng(3));
            loop {
                let mut piece = vec![0; 1 + lengths.below(2 * PAGE)];
                let count = must(read_from(&reader, &mut piece), "a read");
                if count == 0 {
                    return 0;
                }
                let wanted = stream.next(count);
                let is_same = piece.iter().zip(&wanted).all(|(a, b)| *a == b ^ CHANGE);
                expect(is_same, true, "the bytes of the stream");
                read.fetch_add(count as u64, Ordering::Relaxed);
            }
        });
        Self {
            pids: [first, second, third],
            is_over,
            written,
            read,
        }
    }

    /// The stream still runs.
    fn look(&self) {
        let start = Instant::now();
        let wanted = self.read.load(Ordering::Relaxed) + 4 * ROOM as u64;
        while self.read.load(Ordering::Relaxed) < wanted {
            if start.elapsed() > Duration::from_secs(20) {
                fail("the stream does not run on");
            }
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn end(self) {
        self.is_over.store(1, Ordering::Relaxed);
        for (pid, name) in self.pids.into_iter().zip(["first", "second", "third"]) {
            let name = format!("how the {name} program of the stream ended");
            expect(sys::wait(pid), 0, &name);
        }
        let [written, read] = [self.written, self.read].map(|it| it.load(Ordering::Relaxed));
        expect(read, written, "the length of the stream");
        say(&format!("{read} bytes came through two pipes"));
    }
}

fn read_from(from: &PipeReader, piece: &mut [u8]) -> Result<usize, i32> {
    read(from, piece).map(|count| count as usize)
}

/// What the first process has open itself.
struct Kept {
    /// A small pipe that is never empty, and what is in it.
    turning: (PipeReader, PipeWriter),
    inside: VecDeque<u8>,
    bytes: Rng,
    /// A pipe of 1 MiB that is full, and where its first byte is in the same
    /// bytes again and again.
    large: (PipeReader, PipeWriter),
    first: usize,
    /// One that nobody writes to any more, and one that nobody reads.
    ended: PipeReader,
    broken: PipeWriter,
    /// One that is open once, to read and to write.
    both: File,
    inode: [u64; 4],
    /// The numbers of all pipes and eventfds that were there.
    seen: Vec<u64>,
    counted: File,
    count: u64,
    timers: Timers,
    signals: File,
}

struct Timers {
    /// It ran out once before the first change, and nobody read that.
    spent: File,
    /// It runs out again and again, and nobody reads that.
    periodic: File,
    since: Duration,
    /// Setting the wall clock cancels the first, and did so to the second.
    far: File,
    canceled: File,
    last_left: Duration,
}

impl Timers {
    const PERIOD: Duration = Duration::from_millis(10);
    const FAR: Duration = Duration::from_secs(100_000);

    fn new() -> Self {
        let [spent, periodic] = [(); 2].map(|()| timerfd(MONOTONIC));
        let [far, canceled] = [(); 2].map(|()| timerfd(REALTIME));
        set(&spent, 0, Duration::from_nanos(1), Duration::ZERO);
        let until = realtime() + Self::FAR;
        set(&canceled, ABSOLUTE | CANCEL_ON_SET, until, Duration::ZERO);
        set_clock();
        set(
            &far,
            ABSOLUTE | CANCEL_ON_SET,
            until,
            Duration::from_secs(5),
        );
        let since = now();
        set(&periodic, ABSOLUTE, since + Self::PERIOD, Self::PERIOD);
        expect(poll(&spent, IN), Ok(IN), "a timer that ran out");
        Self {
            spent,
            periodic,
            since,
            far,
            canceled,
            last_left: Self::FAR,
        }
    }

    fn look(&mut self) {
        let zero = [Duration::ZERO; 2];
        expect(setting(&self.spent), zero, "a timer that ran out");
        let [left, interval] = setting(&self.far);
        expect(interval, Duration::from_secs(5), "an interval");
        if left >= self.last_left || self.last_left - left > Duration::from_secs(60) {
            let last = self.last_left;
            fail(format!("a timer has {left:?} left after {last:?}"));
        }
        self.last_left = left;
    }

    fn end(self) {
        expect(read_count(&self.spent), Ok(1), "a timer that ran out");
        expect(read_count(&self.spent), Err(EAGAIN), "the same once more");
        let times =
            |now: Duration| ((now - self.since).as_nanos() / Self::PERIOD.as_nanos()) as u64;
        let least = times(now());
        let count = must(read_count(&self.periodic), "a timer with a period");
        let most = times(now());
        if !(least..=most).contains(&count) {
            fail(format!(
                "a timer ran out {count} times, not {least} to {most}"
            ));
        }
        expect(poll(&self.canceled, IN), Ok(IN), "a canceled timer");
        let canceled = Err(ECANCELED);
        expect(read_count(&self.canceled), canceled, "a canceled timer");
        expect(
            read_count(&self.canceled),
            Err(EAGAIN),
            "the same once more",
        );
        expect(read_count(&self.far), Err(EAGAIN), "a timer that runs");
        set_clock();
        expect(
            read_count(&self.far),
            canceled,
            "a timer that setting cancels",
        );
    }
}

/// The inode number, mode, user and group of `file`.
fn inode(file: &impl AsRawFd) -> [u64; 4] {
    use std::os::unix::fs::MetadataExt;
    let path = format!("/proc/self/fd/{}", file.as_raw_fd());
    let data = must(fs::metadata(path), "a pipe under /proc");
    [
        data.ino(),
        data.mode().into(),
        data.uid().into(),
        data.gid().into(),
    ]
}

/// What `/proc` calls `eventfd`.
fn identity(eventfd: &File) -> u64 {
    let path = format!("/proc/self/fdinfo/{}", eventfd.as_raw_fd());
    let text = must(fs::read_to_string(path), "an eventfd under /proc");
    let id = text
        .lines()
        .find_map(|line| line.strip_prefix("eventfd-id: "));
    must(
        id.unwrap_or_default().trim().parse(),
        "the number of an eventfd",
    )
}

/// Far from those of eventfds.
const INODES: u64 = 1 << 32;

impl Kept {
    const SMALL: usize = 2 * PAGE;
    const LARGE: usize = 1 << 20;
    const COUNT: u64 = 100;

    fn new() -> Self {
        let turning = new_pipe();
        let size = Self::SMALL as u64;
        let sized = call(Sys::fcntl, [number(&turning.0), F_SETPIPE_SZ, size]);
        expect(sized, Ok(size), "F_SETPIPE_SZ");
        let own = number(&turning.0);
        must(call(Sys::fchown, [own, 12, 34]), "fchown");
        must(call(Sys::fchmod, [own, 0o640]), "fchmod");
        must(
            call(Sys::fcntl, [own, F_SETFL, O_NONBLOCK as u64]),
            "F_SETFL",
        );
        let mut bytes = Rng(4);
        let first = bytes.bytes(6000);
        expect(write(&turning.1, &first), Ok(6000), "a write to a pipe");

        let large = new_pipe();
        let size = Self::LARGE as u64;
        let sized = call(Sys::fcntl, [number(&large.0), F_SETPIPE_SZ, size]);
        expect(sized, Ok(size), "F_SETPIPE_SZ");
        expect(write(&large.1, &pattern(0, Self::LARGE)), Ok(size), "1 MiB");

        let (ended, writer) = new_pipe();
        expect(write(&writer, b"last words"), Ok(10), "a write to a pipe");
        drop(writer);
        let (_, broken) = new_pipe();
        let (reader, _writer) = new_pipe();
        let path = format!("/proc/self/fd/{}", reader.as_raw_fd());
        let mut options = OpenOptions::new();
        let options = options.read(true).write(true);
        let both = with_proc(|| must(options.open(path), "a pipe under /proc"));
        Self {
            inode: with_proc(|| inode(&turning.0)),
            turning,
            inside: first.into(),
            bytes,
            large,
            first: 0,
            ended,
            broken,
            both,
            seen: Vec::new(),
            counted: eventfd(Self::COUNT, EFD_SEMAPHORE | O_NONBLOCK as u64),
            count: Self::COUNT,
            timers: Timers::new(),
            signals: signalfd(SIGUSR2, O_NONBLOCK),
        }
    }

    fn look(&mut self) {
        let (reader, writer) = &self.turning;
        with_proc(|| {
            expect(inode(reader), self.inode, "the inode of a pipe");
            let fresh = (new_pipe(), eventfd(0, 0));
            let all = [
                inode(&fresh.0 .0)[0] + INODES,
                self.inode[0] + INODES,
                identity(&fresh.1),
                identity(&self.counted),
            ];
            for (place, own) in all.iter().enumerate() {
                // Those of the old ones come again and again.
                let is_twice = place % 2 == 0 && self.seen.contains(own);
                if is_twice || all[..place].contains(own) {
                    fail(format!("two have the number {own}"));
                }
            }
            self.seen.extend(all);
        });
        let ask = |command| call(Sys::fcntl, [number(reader), command, 0]);
        expect(
            ask(F_GETPIPE_SZ),
            Ok(Self::SMALL as u64),
            "the room of a pipe",
        );
        expect(ask(F_GETFL), Ok(O_NONBLOCK as u64), "the flags of a pipe");
        expect(ask(F_GETFD), Ok(1), "FD_CLOEXEC of a pipe");
        let mut waiting = 0u32;
        let args = [number(reader), FIONREAD, out(&mut waiting)];
        must(call(Sys::ioctl, args), "FIONREAD");
        expect(waiting as usize, self.inside.len(), "what is in a pipe");
        // Its bytes go around the end of the pipe's pages.
        let mut out = vec![0; 3000];
        expect(read(reader, &mut out), Ok(3000), "a read of a pipe");
        let wanted: Vec<u8> = self.inside.drain(..3000).collect();
        expect(out == wanted, true, "the bytes of a pipe");
        let more = self.bytes.bytes(3000);
        expect(write(writer, &more), Ok(3000), "a write to a pipe");
        self.inside.extend(more);

        let (reader, writer) = &self.large;
        let size = call(Sys::fcntl, [number(reader), F_GETPIPE_SZ]);
        expect(size, Ok(Self::LARGE as u64), "the room of a large pipe");
        expect(self.first_of_large(5000), true, "the bytes of a large pipe");
        let end = self.first + Self::LARGE;
        expect(
            write(writer, &pattern(end, 5000)),
            Ok(5000),
            "a write to it",
        );
        self.first += 5000;

        expect(write(&self.broken, b"x"), Err(EPIPE), "a write to nobody");
        expect(write(&self.both, b"self"), Ok(4), "a write to itself");
        let mut own = [0; 5];
        expect(read(&self.both, &mut own), Ok(4), "a read from itself");
        expect(&own, b"self\0", "what it wrote");
        expect(
            read_count(&self.counted),
            Ok(1),
            "an eventfd that counts down",
        );
        self.count -= 1;
        expect(
            read_signal(&self.signals),
            Err(EAGAIN),
            "a signal nobody sent",
        );
        self.timers.look();
    }

    /// Whether the next bytes of the large pipe are those that it had.
    fn first_of_large(&self, count: usize) -> bool {
        read_all(&self.large.0, count) == pattern(self.first, count)
    }

    fn end(mut self) {
        let mut rest = Vec::new();
        must(self.ended.read_to_end(&mut rest), "a pipe that ended");
        expect(rest, b"last words".to_vec(), "what was left in it");
        expect(
            self.first_of_large(Self::LARGE),
            true,
            "all of a large pipe",
        );
        for left in (0..self.count).rev() {
            expect(read_count(&self.counted), Ok(1), &format!("one of {left}"));
        }
        expect(read_count(&self.counted), Err(EAGAIN), "a count of 0");
        send(1, SIGUSR2 as u64);
        let signal = read_signal(&self.signals);
        expect(signal, Ok(SIGUSR2 as u64), "a signal");
        self.timers.end();
    }
}

fn pattern(first: usize, count: usize) -> Vec<u8> {
    let byte = |at: usize| (at.wrapping_mul(0x9e37_79b9) >> 16) as u8;
    (first..first + count).map(byte).collect()
}

/// With such a file open they cannot go on, and all stays as it is.
fn refuse() {
    type Open = fn() -> Box<dyn Any>;
    let cases: [(&str, Open); 4] = [
        ("a FIFO", || {
            const FIFO: u64 = 0o010_600;
            let node = [CWD, c"/fifo".as_ptr() as u64, FIFO, 0];
            must(call(Sys::mknodat, node), "a FIFO");
            let mut options = OpenOptions::new();
            let options = options.read(true).write(true);
            let fifo = must(options.open("/fifo"), "a FIFO");
            must(fs::remove_file("/fifo"), "removing a FIFO");
            Box::new(fifo)
        }),
        ("a pipe that signals somebody", || {
            let ends = new_pipe();
            must(call(Sys::fcntl, [number(&ends.0), F_SETOWN, 1]), "F_SETOWN");
            Box::new(ends)
        }),
        ("sockets", || {
            Box::new(must(UnixStream::pair(), "two sockets"))
        }),
        ("an epoll", || {
            Box::new(file(call(Sys::epoll_create1, [0]), "epoll_create1"))
        }),
    ];
    for (name, open) in cases {
        let held = open();
        expect(next::reboot(), Err(EBUSY), name);
        drop(held);
    }
}

fn go_on() -> ! {
    let next = Next::found();
    let mut words = Words::shared();
    let mut waiters = waiters();
    let pipeline = Pipeline::new(&mut words);
    let mut kept = Kept::new();
    let used = words.used();
    for number in 1..=KERNELS {
        next.load(number);
        if number == 1 {
            refuse();
        }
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
        pipeline.look();
        timed.into_iter().for_each(|one| one.end(after));
        words.free(used);
        say(&format!("pipes go on under kernel {number}"));
    }
    waiters.into_iter().for_each(Waiter::end);
    pipeline.end();
    kept.end();
    say(&format!("pipes went on under {KERNELS} kernels"));
    loop {
        thread::park();
    }
}
