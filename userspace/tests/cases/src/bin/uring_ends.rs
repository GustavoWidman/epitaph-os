// standalone: Executes itself through /proc/self/exe, and as a copy that is set-user-ID.
//! What becomes of requests when their ring is closed, their thread or
//! process ends, the program is replaced or forks, on every CPU at once.

use std::ffi::{c_int, CString};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::time::{Duration, Instant};

use cases::aio::{Context, Iocb, FSYNC};
use cases::identity::{become_user, expect, install, must, Identity};
use cases::net::{PollFd, POLLERR};
use cases::raw::{self, call, Sys, EEXIST, EINTR};
use cases::sys;
use cases::turns::is_epitaph;
use cases::uring::{enter, register, setup, sqe, Op, Params, Ring, Sqe, Time};

const ETIME: i32 = 62;
const ECANCELED: i32 = 125;
/// A set-user-ID copy of this program.
const PROGRAM: &str = "/tmp/uring-ends-program";
const POLL_IN: u32 = 1;
const SIGKILL: c_int = 9;
const TIMEOUT_MULTISHOT: u32 = 1 << 6;

extern "C" {
    fn dup2(old: c_int, new: c_int) -> c_int;
}

fn pipe() -> (File, File) {
    let (read, write) = sys::pipe_pair();
    // SAFETY: both are new descriptors.
    unsafe { (File::from_raw_fd(read), File::from_raw_fd(write)) }
}

/// Whether every reader of `writer` is gone, which takes a moment.
fn is_abandoned(writer: &File) -> bool {
    let mut fd = PollFd {
        fd: writer.as_raw_fd(),
        ..PollFd::default()
    };
    let time = Time::millis(5000);
    // The work that ends a request may interrupt the wait.
    loop {
        let args = [&raw mut fd as u64, 1, time.address(), 0, 0];
        match call(Sys::ppoll, args) {
            Err(EINTR) => {}
            Ok(found) => return found == 1 && fd.revents & POLLERR != 0,
            Err(error) => cases::fail(format!("ppoll: errno {error}")),
        }
    }
}

/// A read of `reader` that waits for good, in memory that is never freed.
fn endless(reader: &File, flags: u8) -> Sqe {
    let buf = Box::leak(Box::new([0u8; 8]));
    Sqe::new(Op::READ, 1).on(reader).into(buf).with(flags)
}

/// Closing the last descriptor of a ring ends its requests, which let go of
/// their files.
fn closed() {
    for flags in [0, sqe::ASYNC] {
        let (reader, writer) = pipe();
        let ring = Ring::new(8);
        let copy = must(ring.fd.try_clone(), "dup");
        ring.start(&[endless(&reader, flags), endless(&reader, flags)]);
        let long = Time::millis(100_000);
        ring.start(&[Sqe::new(Op::TIMEOUT, 2).at(long.address(), 1)]);
        // A worker looks for the file only once it begins.
        std::thread::sleep(Duration::from_millis(if flags == 0 { 0 } else { 20 }));
        drop(reader);
        drop(ring);
        // SAFETY: the pipe is open.
        let written = (&writer).write(b"x");
        expect(written.is_ok(), true, "a copy of the ring keeps it");
        drop(copy);
        expect(is_abandoned(&writer), true, "the requests are gone");
    }
}

/// The end of a thread leaves what it asked for to be done.
fn threads() {
    let ring = Ring::new(8);
    let (reader, mut writer) = pipe();
    std::thread::scope(|scope| {
        scope.spawn(|| ring.start(&[endless(&reader, 0)]));
    });
    must(writer.write_all(b"left"), "write");
    let end = ring.wait();
    let known = [4, -ECANCELED];
    expect(
        known.contains(&end.res),
        true,
        "a read of a thread that ended",
    );
}

/// But what comes of it is for that thread alone to ask for, if the ring
/// defers its work: the results stay away.
fn issuers() {
    let ring = Ring::with(
        8,
        setup::SINGLE_ISSUER | setup::DEFER_TASKRUN | setup::R_DISABLED,
    );
    let (reader, mut writer) = pipe();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            must(ring.register(register::ENABLE_RINGS, 0, 0), "enable");
            ring.start(&[endless(&reader, 0)]);
        });
    });
    must(writer.write_all(b"left"), "write");
    std::thread::sleep(Duration::from_millis(20));
    expect(ring.ready(), 0, "a result");
    let asked = ring.enter(0, 1, enter::GETEVENTS);
    expect(asked, Err(EEXIST), "asking for it");
    drop(ring);
    drop(reader);
    expect(is_abandoned(&writer), true, "the request is gone");
}

/// A process that ends takes its requests along.
fn exits() {
    for flags in [0, sqe::ASYNC] {
        let (reader, writer) = pipe();
        let child = sys::spawn(|| {
            let ring = Ring::new(8);
            ring.start(&[endless(&reader, flags)]);
            std::mem::forget(ring);
            5
        });
        expect(sys::exit_code(sys::wait(child)), Some(5), "it ends");
        drop(reader);
        expect(is_abandoned(&writer), true, "its request is gone");
    }
}

/// Nor can requests that keep every worker busy for good hold up what AIO is
/// to finish first.
fn behind_workers() {
    let path = "/tmp/uring-ends-fifo";
    let name = CString::new(path).expect("no zero in it");
    let fifo = [raw::CWD, raw::at(&name), 0o010644, 0];
    must(call(Sys::mknodat, fifo), "mkfifo");
    for kills in [false, true] {
        let child = sys::spawn(|| {
            let ring = Ring::new(64);
            let open = Sqe::new(Op::OPENAT, 1).fd(-100).at(raw::at(&name), 0);
            ring.start(&[open.with(sqe::ASYNC); 64]);
            std::thread::sleep(Duration::from_millis(20));
            let file = must(File::create("/tmp/uring-ends-synced"), "create");
            let context = Context::new(8);
            let sync = &mut [Iocb::new(FSYNC, file.as_raw_fd(), 1)];
            expect(context.submit(sync), Ok(1), "fsync");
            if kills {
                std::process::abort();
            }
            std::mem::forget(ring);
            3
        });
        let status = sys::wait(child);
        let ended = (sys::exit_code(status), sys::term_signal(status));
        let want = if kills {
            (None, Some(6))
        } else {
            (Some(3), None)
        };
        expect(ended, want, "it ends");
    }
    must(std::fs::remove_file(path), "remove");
}

/// So does one that becomes another program.
fn execs() {
    let (reader, mut writer) = pipe();
    let child = sys::spawn(|| {
        let ring = Ring::new(8);
        ring.start(&[endless(&reader, 0), endless(&reader, sqe::ASYNC)]);
        let error = Command::new("/proc/self/exe").arg("sleep").exec();
        eprintln!("exec: {error}");
        1
    });
    drop(reader);
    expect(
        is_abandoned(&writer),
        true,
        "the new program has no requests",
    );
    let _ = writer.write_all(b"x");
    expect(sys::exit_code(sys::wait(child)), Some(6), "it runs");
}

/// Timeouts that run out again and again do not keep a process from its end,
/// also while another that has the ring takes all that they say. Each runs out
/// once more there without it, and is over.
fn ends_amid_timeouts() {
    const COUNT: usize = 32;
    let params = Params {
        cq_entries: 32_768,
        ..Params::flags(setup::CQSIZE)
    };
    let ring = must(Ring::create(COUNT as u32, params), "make a ring");
    // Linux does what is due until nothing is, before it looks at a signal.
    let nsec = if is_epitaph() { 1 } else { 100_000 };
    let often = Time { sec: 0, nsec };
    let again = Sqe::new(Op::TIMEOUT, 3).at(often.address(), 1);
    let again = again.op_flags(TIMEOUT_MULTISHOT);
    // More run out while it does what is to be done for one.
    let child = sys::spawn(|| {
        ring.start(&[again; COUNT]);
        0
    });
    let start = Instant::now();
    let (mut taken, mut over) = (0, 0);
    let mut status = 0;
    // SAFETY: `status` is a valid out pointer.
    while unsafe { sys::waitpid(child, &mut status, sys::WNOHANG) } == 0 {
        let Some(end) = ring.peek() else {
            std::thread::yield_now();
            continue;
        };
        over += usize::from(!end.has_more());
        taken += 1;
        if taken == 1000 {
            // SAFETY: the child is not waited for yet.
            unsafe { sys::kill(child, SIGKILL) };
        }
        let is_late = start.elapsed() > Duration::from_secs(5);
        expect(is_late, false, "it goes on after SIGKILL");
    }
    let left = (0..ring.ready()).filter_map(|_| ring.peek());
    over += left.filter(|end| !end.has_more()).count();
    while over < COUNT {
        let end = ring.wait();
        expect(
            (end.res, end.has_more()),
            (-ETIME, false),
            "a timeout of a process that is gone",
        );
        over += 1;
    }
}

/// Runs `submit` as another user in a child that then becomes the set-user-ID
/// program [`PROGRAM`]. Returns once that runs, with what it waits for the end
/// of before it ends.
fn leaves_behind(submit: impl FnOnce()) -> (sys::Pid, File) {
    let (waits, ends) = pipe();
    let (mut begun, begins) = pipe();
    let child = sys::spawn(|| {
        become_user(1000, 1000, &[]);
        submit();
        // SAFETY: all are descriptors of this process, two of which become the
        // standard ones of the program.
        unsafe {
            dup2(waits.as_raw_fd(), 0);
            dup2(begins.as_raw_fd(), 1);
            sys::close(ends.as_raw_fd());
        }
        let error = Command::new(PROGRAM).arg("hold").exec();
        eprintln!("exec: {error}");
        1
    });
    drop((waits, begins));
    let mut user = [0; 1];
    must(begun.read_exact(&mut user), "wait for the program");
    expect(user, *b"0", "whose privileges the program has");
    (child, ends)
}

/// A wait for something to read in `file`.
fn poll(file: &File) -> Sqe {
    Sqe::new(Op::POLL_ADD, 1).on(file).op_flags(POLL_IN)
}

/// What is linked to a request that ends as the thread runs another program,
/// or waits for others to be over, is not made by the new program.
fn execs_in_a_chain() {
    let kinds = [
        0,
        setup::COOP_TASKRUN,
        setup::SINGLE_ISSUER | setup::DEFER_TASKRUN,
    ];
    for flags in kinds {
        let params = Params {
            cq_entries: 4096,
            ..Params::flags(flags | setup::R_DISABLED | setup::CQSIZE)
        };
        let ring = must(Ring::create(16, params), "make a ring");
        let (first, _kept) = pipe();
        let (second, mut opens) = pipe();
        let (mut said, says) = pipe();
        let period = Time {
            sec: 0,
            nsec: 20_000,
        };
        let (child, ends) = leaves_behind(|| {
            must(ring.register(register::ENABLE_RINGS, 0, 0), "enable");
            let say = Sqe::new(Op::WRITE, 2).on(&says).from(b"x");
            let again = Sqe::new(Op::TIMEOUT, 3).at(period.address(), 1);
            // The first ends as the program does, and only then does the
            // second begin to wait.
            ring.start(&[
                poll(&first).with(sqe::IO_HARDLINK),
                poll(&second).with(sqe::IO_LINK),
                say,
                again.op_flags(TIMEOUT_MULTISHOT),
                say.with(sqe::IO_DRAIN),
            ]);
        });
        drop(says);
        must(opens.write_all(b"now"), "let the second go on");
        std::thread::sleep(Duration::from_millis(20));
        let ready = ring.ready();
        std::thread::sleep(Duration::from_millis(20));
        expect(ring.ready(), ready, "results after the program began");
        drop(ends);
        expect(sys::exit_code(sys::wait(child)), Some(7), "the program");
        let mut bytes = Vec::new();
        must(said.read_to_end(&mut bytes), "read");
        expect(bytes, vec![], "what the new program wrote");
    }
}

/// And so nobody who shares the ring has a program with more privileges open a
/// file for them.
fn execs_with_privileges() {
    let secret = "/tmp/uring-ends-secret";
    must(std::fs::write(secret, b"secret"), "write the file");
    let mode = std::fs::Permissions::from_mode(0o600);
    must(std::fs::set_permissions(secret, mode), "chmod");
    let name = raw::text(secret);
    let ring = Ring::new(8);
    let empty = [-1i32; 1];
    must(ring.register_all(register::FILES, &empty), "make a table");
    let (first, _kept) = pipe();
    let (second, mut opens) = pipe();
    let (child, ends) = leaves_behind(|| {
        // It may not open the file itself.
        let refused = File::open(secret).err().and_then(|err| err.raw_os_error());
        expect(refused, Some(raw::EACCES), "open");
        let open = Sqe::new(Op::OPENAT, 2).fd(-100).at(raw::at(&name), 0);
        ring.start(&[
            poll(&first).with(sqe::IO_HARDLINK),
            poll(&second).with(sqe::IO_HARDLINK),
            open.file_index(1),
        ]);
    });
    must(opens.write_all(b"now"), "let the second go on");
    std::thread::sleep(Duration::from_millis(20));
    let mut bytes = [0u8; 8];
    let read = Sqe::new(Op::READ, 3).slot(0).into(&mut bytes);
    ring.catch_up();
    ring.start(&[read]);
    let ended = loop {
        let end = ring.wait();
        if end.user_data == 3 {
            break end.res;
        }
    };
    expect(ended, -raw::EBADF, "a read of the file");
    drop(ends);
    expect(sys::exit_code(sys::wait(child)), Some(7), "the program");
    must(std::fs::remove_file(secret), "remove");
}

/// The requests of a ring stay with the process that made them after a fork,
/// and the child may use the ring by itself.
fn forks() {
    let ring = Ring::new(8);
    let (reader, mut writer) = pipe();
    ring.start(&[endless(&reader, 0)]);
    let child = sys::spawn(|| {
        ring.start(&[Sqe::nop(2)]);
        0
    });
    expect(sys::exit_code(sys::wait(child)), Some(0), "the child");
    expect(ring.wait().user_data, 2, "what the child submitted");
    must(writer.write_all(b"parent"), "write");
    expect(ring.wait().res, 6, "what the parent did");
}

/// A thread waits in a ring that another closes.
fn closed_while_waiting() {
    let ring = Ring::new(8);
    let (reader, mut writer) = pipe();
    ring.start(&[endless(&reader, 0)]);
    let fd = ring.as_raw_fd();
    std::thread::scope(|scope| {
        let waiter = scope.spawn(|| ring.enter(0, 1, enter::GETEVENTS));
        std::thread::sleep(Duration::from_millis(20));
        // SAFETY: the descriptor is closed here alone.
        unsafe { sys::close(fd) };
        must(writer.write_all(b"late"), "write");
        let waited = waiter.join().unwrap_or(Ok(9));
        expect(waited, Ok(0), "the wait goes on without a descriptor");
    });
    std::mem::forget(ring);
}

/// Rings made, used and closed on every CPU at once, with requests in every
/// state: some are over, some are called off, some are a worker's.
fn races() {
    let until = Instant::now() + Duration::from_millis(600);
    std::thread::scope(|scope| {
        for seed in 0..4u64 {
            scope.spawn(move || {
                let mut random = seed + 1;
                while Instant::now() < until {
                    random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
                    race(random >> 33);
                }
            });
        }
    });
}

fn race(random: u64) {
    let flags = match random % 4 {
        0 => setup::SINGLE_ISSUER | setup::DEFER_TASKRUN,
        1 => setup::COOP_TASKRUN,
        2 => setup::SQPOLL,
        _ => 0,
    };
    let ring = Ring::with(16, flags);
    let (reader, mut writer) = pipe();
    let mut bufs = [[0u8; 8]; 4];
    let reads: Vec<Sqe> = bufs
        .iter_mut()
        .map(|buf| Sqe::new(Op::READ, 1).on(&reader).into(buf))
        .collect();
    let short = Time {
        sec: 0,
        nsec: 20_000,
    };
    let timeout = Sqe::new(Op::TIMEOUT, 2).at(short.address(), 1);
    let limit = Sqe::new(Op::LINK_TIMEOUT, 3).at(short.address(), 1);
    ring.push_all(&[
        reads[0],
        reads[1].with(sqe::ASYNC),
        timeout,
        reads[2].with(sqe::IO_LINK),
        limit,
        Sqe::nop(4).with(sqe::IO_DRAIN),
        reads[3],
    ]);
    let _ = ring.enter(7, 0, enter::SQ_WAKEUP);
    std::thread::scope(|scope| {
        if random & 16 != 0 {
            scope.spawn(|| writer.write_all(b"some text"));
        }
        if random & 32 != 0 {
            let all = Sqe::new(Op::ASYNC_CANCEL, 9).op_flags(4);
            ring.push(all);
            let _ = ring.enter(1, 1, enter::GETEVENTS | enter::SQ_WAKEUP);
        }
    });
    // The buffers live on until nothing can write to them.
    let cancel = Sqe::new(Op::ASYNC_CANCEL, 9).op_flags(4);
    if random & 64 != 0 {
        ring.push(cancel);
        let _ = ring.enter(1, 0, enter::SQ_WAKEUP);
    }
    drop((ring, reader));
    must(
        match is_abandoned(&writer) {
            true => Ok(()),
            false => Err("a request holds the pipe"),
        },
        "close a busy ring",
    );
}

/// The set-user-ID program: says whose privileges it has, and makes calls,
/// with which the work left for it gets done, until its input ends.
fn hold() -> ! {
    let user = Identity::own().uids[1];
    must(sys::write_all(1, user.to_string().as_bytes()), "say");
    let mut input = Vec::new();
    must(std::io::stdin().read_to_end(&mut input), "wait");
    std::process::exit(7);
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("hold") {
        hold();
    }
    if std::env::args().nth(1).is_some() {
        let mut none = [0; 1];
        let _ = File::open("/dev/null").and_then(|mut f| f.read(&mut none));
        std::process::exit(6);
    }
    sys::set_handler(sys::SIGPIPE, sys::SIG_IGN, 0);
    closed();
    threads();
    issuers();
    exits();
    behind_workers();
    execs();
    install(PROGRAM, 0, 0, 0o4755);
    ends_amid_timeouts();
    execs_in_a_chain();
    execs_with_privileges();
    must(std::fs::remove_file(PROGRAM), "remove");
    forks();
    closed_while_waiting();
    races();
}
