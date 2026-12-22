// standalone: Checks for reuse of an unmapped address in /proc/self/maps.
//! Linux AIO: contexts and their rings, the events of reads, writes, syncs
//! and polls, what the calls refuse, and what becomes of requests whose
//! thread ends, whose program is replaced or whose context is destroyed.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use cases::aio::{Context, Iocb, FDSYNC, FSYNC, POLL, PREAD, PREADV, PWRITE, PWRITEV};

use cases::identity::{expect, must};
use cases::memory::{Region, MAP_PRIVATE, PAGE};
use cases::raw::{call, Sys, EAGAIN, EBADF, EFAULT, EINPROGRESS, EINTR, EINVAL, EOPNOTSUPP};
use cases::{cpu, ev, sys};

const POLLIN: u64 = 1;
const POLLOUT: u64 = 4;
const POLLHUP: i64 = 0x10;
const NOW: Option<Duration> = Some(Duration::ZERO);

fn pipe() -> (File, File) {
    let (read, write) = sys::pipe_pair();
    // SAFETY: both are new descriptors.
    unsafe { (File::from_raw_fd(read), File::from_raw_fd(write)) }
}

fn eventfd() -> File {
    // SAFETY: it returns a new descriptor.
    unsafe { File::from(OwnedFd::from_raw_fd(ev::eventfd(0, 0))) }
}

fn count(eventfd: &mut File) -> u64 {
    let mut value = [0; 8];
    must(eventfd.read_exact(&mut value), "read an eventfd");
    u64::from_ne_bytes(value)
}

fn poll(file: &File, events: u64, data: u64) -> Iocb {
    Iocb {
        buf: events,
        ..Iocb::new(POLL, file.as_raw_fd(), data)
    }
}

/// Waits for a poll to end and says which, if it found something to read.
fn readable(context: &Context) -> Vec<u64> {
    // Linux may also report events that nobody asked for.
    let results = context.results(1).into_iter();
    results
        .filter(|&(_, events)| events & POLLIN as i64 != 0)
        .map(|(data, _)| data)
        .collect()
}

fn file(name: &str) -> File {
    let mut options = OpenOptions::new();
    let options = options.read(true).write(true).create(true).truncate(true);
    must(options.open(name), "open")
}

fn contexts() {
    let mut taken = 1u64;
    let at = &raw mut taken as u64;
    expect(call(Sys::io_setup, [8, at]), Err(EINVAL), "a used context");
    expect(Context::create(0).err(), Some(EINVAL), "no requests");
    expect(
        call(Sys::io_setup, [8, 8]),
        Err(EFAULT),
        "nowhere to put it",
    );
    expect(
        Context::create(1 << 20).err(),
        Some(EAGAIN),
        "a million requests",
    );
    expect(Context::create(u32::MAX).err(), Some(EINVAL), "too many");

    let used = || {
        let text = must(std::fs::read_to_string("/proc/sys/fs/aio-nr"), "aio-nr");
        must(text.trim().parse::<u32>(), "a number")
    };
    let before = used();
    let context = Context::new(100);
    expect(used(), before + 100, "aio-nr counts the requests");
    let ring = context.ring();
    expect(
        (
            ring.magic,
            ring.compat_features,
            ring.incompat_features,
            ring.header_length,
        ),
        (0xa10a10a1, 1, 0, 32),
        "the head of the ring",
    );
    expect(ring.nr >= 100, true, "the ring has room for them");
    let maps = must(std::fs::read_to_string("/proc/self/maps"), "maps");
    let start = format!("{:08x}-", context.0);
    let line = maps.lines().find(|line| line.starts_with(&start));
    expect(
        line.is_some_and(|line| line.contains(" rw-s ") && line.contains("/[aio]")),
        true,
        "the ring is mapped",
    );
    expect(context.destroy(), Ok(0), "io_destroy");
    expect(context.destroy(), Err(EINVAL), "io_destroy again");
    expect(context.submit(&mut []), Err(EINVAL), "a destroyed context");
    expect(context.events(0, 1, NOW), Err(EINVAL), "its events");
    let maps = must(std::fs::read_to_string("/proc/self/maps"), "maps");
    let gone = !maps.lines().any(|line| line.starts_with(&start));
    expect(gone, true, "the ring is unmapped");
}

fn transfers() {
    let context = Context::new(8);
    let file = file("/tmp/aio");
    let fd = file.as_raw_fd();
    let (text, more) = (b"asynchronous", [&b" or"[..], b" not"]);
    let vectors = more.map(|part| (part.as_ptr() as u64, part.len() as u64));
    let mut iocbs = [
        Iocb::new(PWRITE, fd, 1).with(text.as_ptr(), text.len(), 0),
        Iocb::new(PWRITEV, fd, 2).with(vectors.as_ptr().cast(), 2, text.len() as i64),
        Iocb::new(FSYNC, fd, 3),
        Iocb::new(FDSYNC, fd, 4),
    ];
    iocbs[0].key = 7;
    expect(context.submit(&mut iocbs), Ok(4), "four requests");
    expect(iocbs[0].key, 0, "the key of a request it took");
    let events = must(context.events(4, 8, None), "io_getevents");
    expect(events.len(), 4, "an event for each");
    let write = events
        .iter()
        .find(|event| event.data == 1)
        .expect("its event");
    expect(
        write.obj,
        &raw const iocbs[0] as u64,
        "the iocb of an event",
    );
    let mut results: Vec<_> = events.iter().map(|event| (event.data, event.res)).collect();
    results.sort();
    expect(results, vec![(1, 12), (2, 7), (3, 0), (4, 0)], "results");

    let (mut whole, mut one, mut two) = ([0u8; 64], [0u8; 4], [0u8; 4]);
    let vectors = [
        (one.as_mut_ptr() as u64, 4u64),
        (two.as_mut_ptr() as u64, 4u64),
    ];
    let mut iocbs = [
        Iocb::new(PREAD, fd, 1).with(whole.as_mut_ptr(), whole.len(), 0),
        Iocb::new(PREADV, fd, 2).with(vectors.as_ptr().cast(), 2, 2),
        Iocb::new(PREAD, fd, 3).with(whole.as_mut_ptr(), 1, 1000),
        Iocb::new(PREAD, fd, 4).with(8 as *const u8, 1, 0),
    ];
    expect(context.submit(&mut iocbs), Ok(4), "four reads");
    expect(
        context.results(4),
        vec![(1, 19), (2, 8), (3, 0), (4, -i64::from(EFAULT))],
        "what the reads got",
    );
    expect(&whole[..19], b"asynchronous or not", "a read");
    expect((&one, &two), (b"ynch", b"rono"), "a read into vectors");

    let (out, mut into) = pipe();
    must(into.write_all(b"stream"), "write");
    let mut iocbs = [Iocb::new(PREAD, out.as_raw_fd(), 5).with(whole.as_mut_ptr(), 64, 99)];
    expect(context.submit(&mut iocbs), Ok(1), "a read of a pipe");
    expect(context.results(1), vec![(5, 6)], "what the pipe had");
    expect(context.destroy(), Ok(0), "io_destroy");
}

/// What `io_submit` itself fails with.
fn refusals() {
    let context = Context::new(4);
    let file = file("/tmp/aio-refused");
    let fd = file.as_raw_fd();
    let read_only = must(File::open("/tmp/aio-refused"), "open");
    let byte = [0u8];
    let read = Iocb::new(PREAD, fd, 1).with(byte.as_ptr(), 1, 0);
    let refuse = |what: &str, errno, iocb: Iocb| {
        expect(context.submit(&mut [iocb]), Err(errno), what);
    };
    refuse(
        "a reserved field",
        EINVAL,
        Iocb {
            reserved: 1,
            ..read
        },
    );
    refuse("an unknown command", EINVAL, Iocb { opcode: 99, ..read });
    refuse("no file", EBADF, Iocb { fd: 999, ..read });
    let write = Iocb {
        opcode: PWRITE,
        fd: read_only.as_raw_fd() as u32,
        ..read
    };
    refuse("a file open to read", EBADF, write);
    refuse("a negative offset", EINVAL, Iocb { offset: -1, ..read });
    refuse(
        "a negative length",
        EINVAL,
        Iocb {
            nbytes: 1 << 63,
            ..read
        },
    );
    refuse(
        "unknown flags",
        EOPNOTSUPP,
        Iocb {
            rw_flags: 1 << 30,
            ..read
        },
    );
    refuse("no eventfd", EINVAL, read.signals(fd));
    refuse("no eventfd at all", EBADF, read.signals(999));
    let vectors = Iocb {
        opcode: PREADV,
        buf: 8,
        ..read
    };
    refuse("vectors nowhere", EFAULT, vectors);
    let sync = Iocb::new(FSYNC, fd, 1);
    refuse("an fsync of a range", EINVAL, Iocb { nbytes: 1, ..sync });
    let (out, _into) = pipe();
    refuse(
        "an fsync of a pipe",
        EINVAL,
        Iocb::new(FSYNC, out.as_raw_fd(), 1),
    );
    let wide = poll(&out, 1 << 16, 1);
    refuse("events past 16 bits", EINVAL, wide);
    refuse("a file never hangs up", EINVAL, poll(&file, 0, 1));

    expect(context.submit_at(&[8]), Err(EFAULT), "an iocb nowhere");
    let mut good = read;
    let one = &raw mut good as u64;
    expect(context.submit_at(&[one, 8]), Ok(1), "one of two");
    let args = [context.0, -1i64 as u64, 0];
    expect(call(Sys::io_submit, args), Err(EINVAL), "-1 requests");
    expect(call(Sys::io_submit, [1, 0, 0]), Err(EINVAL), "no context");
    expect(context.submit(&mut []), Ok(0), "no requests");
    expect(context.results(1), vec![(1, 0)], "only one was taken");

    expect(context.events(-1, 1, NOW), Err(EINVAL), "at least -1");
    expect(
        context.events(2, 1, NOW),
        Err(EINVAL),
        "at least more than most",
    );
    expect(context.events(0, 1, NOW), Ok(vec![]), "nothing left");
    let begun = Instant::now();
    let short = Some(Duration::from_millis(30));
    expect(context.events(1, 1, short), Ok(vec![]), "a timeout");
    expect(
        begun.elapsed() >= Duration::from_millis(30),
        true,
        "it waited that long",
    );
    expect(context.destroy(), Ok(0), "io_destroy");
}

/// A program takes events from the ring itself, and the ring never holds
/// more than it has room for.
fn ring() {
    let context = Context::new(1);
    let file = file("/tmp/aio-ring");
    let byte = [7u8];
    let room = context.ring().nr - 1;
    let write = |data| Iocb::new(PWRITE, file.as_raw_fd(), data).with(byte.as_ptr(), 1, 0);
    for data in 0..u64::from(room) {
        expect(context.submit(&mut [write(data)]), Ok(1), "a request");
    }
    expect(context.submit(&mut [write(0)]), Err(EAGAIN), "a full ring");
    for data in 0..u64::from(room) {
        let event = context.take().map(|event| (event.data, event.res));
        expect(event, Some((data, 1)), "an event in the ring");
    }
    expect(context.take(), None, "an empty ring");
    for data in 0..u64::from(room) * 2 {
        expect(context.submit(&mut [write(data)]), Ok(1), "a request");
        let event = context.take().map(|event| event.data);
        expect(event, Some(data), "events around the end of the ring");
    }
    // Whatever the program writes there, the kernel stays in the ring.
    for head in [context.ring().nr, u32::MAX] {
        context.ring().head.store(head, Ordering::Relaxed);
        let _ = context.submit(&mut [write(0)]);
        let _ = context.events(0, 64, NOW);
    }
    expect(context.destroy(), Ok(0), "io_destroy");
}

/// A call takes no more events than the ring has, also while another thread
/// sets the head back again and again.
fn repeated_events() {
    let context = Context::new(4096);
    let (_reader, writer) = pipe();
    let mut polls = vec![poll(&writer, POLLOUT, 1); 4096];
    expect(context.submit(&mut polls), Ok(4096), "io_submit");
    let slots = context.ring().nr as usize;
    let is_over = AtomicBool::new(false);
    thread::scope(|scope| {
        scope.spawn(|| {
            while !is_over.load(Ordering::Relaxed) {
                context.ring().head.store(0, Ordering::Relaxed);
                thread::yield_now();
            }
        });
        let mut most = 0;
        let mut calls = 0;
        while calls < 100 {
            let taken = must(context.events(0, 16 * slots, NOW), "io_getevents").len();
            most = most.max(taken);
            calls += u32::from(taken > 0);
            thread::yield_now();
        }
        is_over.store(true, Ordering::Relaxed);
        expect(most <= slots, true, &format!("{most} events of {slots}"));
    });
    expect(context.destroy(), Ok(0), "io_destroy");
}

/// Rings that the program moves or unmaps.
fn moved_rings() {
    const MAYMOVE_FIXED: u64 = 3;
    let source = must(File::open("/proc/self/exe"), "open a file");
    let mut back = [0u8; 4];
    let read = Iocb::new(PREAD, source.as_raw_fd(), 5).with(back.as_mut_ptr(), 4, 0);
    let target = Region::anonymous(1, MAP_PRIVATE);
    let target = target.at as u64;
    let old = Context::new(8);
    let size = PAGE as u64;
    let args = [old.0, size, size, MAYMOVE_FIXED, target];
    expect(call(Sys::mremap, args), Ok(target), "move a ring");
    expect(old.submit(&mut [read]), Err(EINVAL), "its old address");
    let new = Context(target);
    expect(new.submit(&mut [read]), Ok(1), "its new one");
    expect(new.results(1), vec![(5, 4)], "what it read");

    // One ring takes the place of another that was unmapped, whose requests
    // end with the program.
    let in_use = || {
        let text = must(std::fs::read_to_string("/proc/sys/fs/aio-nr"), "aio-nr");
        must(text.trim().parse::<u32>(), "a number")
    };
    let (reader, _writer) = pipe();
    let before = in_use();
    // SAFETY: the child only makes calls and leaves.
    let child = unsafe { sys::fork() };
    if child == 0 {
        for _ in 0..4 {
            let context = Context::new(8);
            expect(
                context.submit(&mut [poll(&reader, POLLIN, 1)]),
                Ok(1),
                "poll",
            );
            must(call(Sys::munmap, [context.0, size]), "munmap");
        }
        expect(in_use() >= before + 32, true, "they are there");
        std::process::exit(0);
    }
    expect(sys::wait(child), 0, "the child");
    let start = Instant::now();
    while in_use() != before && start.elapsed() < Duration::from_secs(5) {
        thread::sleep(Duration::from_millis(1));
    }
    expect(in_use(), before, "requests of contexts that are gone");
}

fn polls() {
    let context = Context::new(8);
    let (out, mut into) = pipe();
    let mut signal = eventfd();
    let mut iocbs = [
        poll(&out, POLLIN, 1).signals(signal.as_raw_fd()),
        poll(&into, POLLOUT, 2),
    ];
    expect(context.submit(&mut iocbs), Ok(2), "two polls");
    expect(context.results(1), vec![(2, 4)], "the one that is ready");
    expect(context.events(0, 1, NOW), Ok(vec![]), "the other waits");
    let writer = thread::spawn(move || {
        thread::sleep(Duration::from_millis(20));
        must(into.write_all(b"x"), "write");
        into
    });
    expect(readable(&context), vec![1], "once there is something");
    expect(count(&mut signal), 1, "the eventfd heard of it");
    let into = writer.join().expect("the writer");
    must((&out).read_exact(&mut [0]), "read");

    let mut iocbs = [poll(&out, POLLIN, 3), poll(&out, POLLIN, 4)];
    expect(context.submit(&mut iocbs), Ok(2), "two polls of a pipe");
    let called_off = &raw const iocbs[0] as u64;
    expect(context.cancel(called_off), Err(EINPROGRESS), "io_cancel");
    expect(context.results(1), vec![(3, 0)], "the one called off");
    expect(context.cancel(called_off), Err(EINVAL), "called off twice");
    expect(context.cancel(8), Err(EFAULT), "an iocb nowhere");
    drop(into);
    expect(context.results(1), vec![(4, POLLHUP)], "the writer is gone");

    let always = file("/tmp/aio-polled");
    let submitted = context.submit(&mut [poll(&always, POLLIN, 5)]);
    expect(submitted, Ok(1), "a poll of a file");
    expect(context.results(1), vec![(5, 1)], "which is always ready");

    let (out, _into) = pipe();
    expect(
        context.submit(&mut [poll(&out, POLLIN, 6)]),
        Ok(1),
        "a poll that never ends",
    );
    expect(context.destroy(), Ok(0), "io_destroy calls it off");
}

extern "C" fn ignore(_signal: i32) {}

/// Signals and timeouts while a thread waits for events.
fn interruptions() {
    let context = Context::new(8);
    let (out, _into) = pipe();
    expect(
        context.submit(&mut [poll(&out, POLLIN, 1)]),
        Ok(1),
        "a poll",
    );
    sys::set_handler(sys::SIGUSR1, ignore as *const () as usize, sys::SA_RESTART);
    let parent = std::process::id() as i32;
    let child = sys::spawn(|| {
        thread::sleep(Duration::from_millis(30));
        // SAFETY: a plain call.
        unsafe { sys::kill(parent, sys::SIGUSR1) }
    });
    expect(context.events(1, 1, None), Err(EINTR), "a signal");
    sys::wait(child);

    // SIGUSR1 stays blocked outside the call.
    let (blocked, none) = (1u64 << (sys::SIGUSR1 - 1), 0u64);
    let mask = |mask: &u64| {
        const SIG_SETMASK: u64 = 2;
        let args = [SIG_SETMASK, mask as *const u64 as u64, 0, 8];
        must(call(Sys::rt_sigprocmask, args), "rt_sigprocmask");
    };
    mask(&blocked);
    // SAFETY: a plain call.
    unsafe { sys::kill(parent, sys::SIGUSR1) };
    let wait = |open: &u64| {
        let mut event = [0u64; 4];
        let time = [0u64, 20_000_000];
        let open = [open as *const u64 as u64, 8];
        let args = [
            context.0,
            1,
            1,
            event.as_mut_ptr() as u64,
            time.as_ptr() as u64,
            open.as_ptr() as u64,
        ];
        call(Sys::io_pgetevents, args)
    };
    expect(wait(&blocked), Ok(0), "a signal that stays blocked");
    expect(wait(&none), Err(EINTR), "a signal the call lets in");
    expect(wait(&none), Ok(0), "which was taken");
    mask(&none);
    expect(context.destroy(), Ok(0), "io_destroy");
}

/// Requests outlive the thread that made them, and not their context.
fn ends() {
    let context = Context::new(8);
    let (out, mut into) = pipe();
    let id = context.0;
    let mut iocb = poll(&out, POLLIN, 1);
    let at = &raw mut iocb as u64;
    let submitted = thread::spawn(move || Context(id).submit_at(&[at])).join();
    expect(submitted.expect("the thread"), Ok(1), "from another thread");
    expect(context.events(0, 1, NOW), Ok(vec![]), "it is not over");
    must(into.write_all(b"x"), "write");
    expect(readable(&context), vec![1], "it ends without its thread");

    let waiter = thread::spawn(move || Context(id).events(1, 1, None));
    thread::sleep(Duration::from_millis(20));
    expect(context.destroy(), Ok(0), "io_destroy");
    let waited = waiter.join().expect("the waiter");
    expect(waited, Err(EINVAL), "waiting for a context that goes");

    // A child of fork has the mapping, but not the context.
    let context = Context::new(8);
    let child = sys::spawn(|| match context.events(0, 1, NOW) {
        Err(EINVAL) => 0,
        _ => 1,
    });
    expect(sys::exit_code(sys::wait(child)), Some(0), "a child");

    // One that exits or runs a program with requests waiting.
    for replaced in [false, true] {
        let child = sys::spawn(|| {
            let context = Context::new(8);
            let (out, _into) = pipe();
            let polls = [1, 2, 3].map(|data| poll(&out, POLLIN, data));
            expect(context.submit(&mut polls.clone()), Ok(3), "polls");
            if replaced {
                use std::os::unix::process::CommandExt;
                let error = std::process::Command::new("/bin/true").exec();
                cases::fail(format!("exec: {error}"));
            }
            0
        });
        expect(sys::exit_code(sys::wait(child)), Some(0), "its end");
    }
    expect(context.destroy(), Ok(0), "io_destroy");
}

fn main() {
    contexts();
    transfers();
    refusals();
    // Linux keeps room in the ring back for the CPUs that submitted before.
    let pinned = thread::spawn(|| {
        cpu::pin(0);
        ring();
    });
    must(pinned.join().map_err(|_| "a panic"), "a full ring");
    repeated_events();
    moved_rings();
    polls();
    interruptions();
    ends();
}
