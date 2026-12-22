//! What operations cost through a ring beside the plain calls: nothing at
//! all, 32 of that in a chain, a cached read of 4 KiB, one at a time and 32 to a
//! call, the same made by workers, a read and a poll that wait until there is
//! something, and a round trip over a socket. The numbers are not judged: the
//! test passes whenever it runs to the end.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::os::unix::net::UnixStream;

use cases::bench::{self, least_micros_per};
use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use cases::uring::{enter, register, setup, sqe, Op, Ring, Sqe};

const BLOCK: usize = 4096;
const BLOCKS: u64 = 64;
const CALLS: u32 = 16_000;
/// Fewer calls, so that slow requests fit the time of the test on an emulated
/// CPU.
const SLOW_CALLS: u32 = 2000;
const BATCH: u32 = 32;
const PATH: &str = "/tmp/uring-bench";

fn main() {
    let mut report = bench::report();
    let mut nanos = |name: &str, micros: f64| report(name, micros * 1e3, "ns");

    let none = [0u64; 0];
    let null = least_micros_per(CALLS, || {
        let _ = call(Sys::getppid, none);
    });
    nanos("uring_plain_null", null);
    let nop = |at: u64| Sqe::nop(at);
    for batch in [1, BATCH] {
        nanos(
            &format!("uring_nop_batch_{batch}"),
            through(CALLS, batch, nop),
        );
    }
    let link = |at: u64| match (at + 1) % u64::from(BATCH) {
        0 => nop(at),
        _ => nop(at).with(sqe::IO_LINK),
    };
    nanos(
        &format!("uring_nop_chain_{BATCH}"),
        through(CALLS, BATCH, link),
    );

    must(std::fs::write(PATH, vec![7; BLOCK * BLOCKS as usize]), PATH);
    let file = must(File::open(PATH), PATH);
    let mut bufs = vec![[0u8; BLOCK]; BATCH as usize];
    let mut at = 0;
    let plain = least_micros_per(CALLS, || {
        let offset = at % BLOCKS * BLOCK as u64;
        let got = must(file.read_at(&mut bufs[0], offset), "pread");
        expect(got, BLOCK, "pread");
        at += 1;
    });
    nanos("uring_plain_read_4kib", plain);
    let fd = file.as_raw_fd();
    let address = bufs.as_mut_ptr() as u64;
    let read = |at: u64| {
        let buf = address + at % u64::from(BATCH) * BLOCK as u64;
        let offset = at % BLOCKS * BLOCK as u64;
        let sqe = Sqe::new(Op::READ, at).fd(fd);
        sqe.at(buf, BLOCK as u32).off(offset)
    };
    for batch in [1, BATCH] {
        let name = format!("uring_read_4kib_batch_{batch}");
        nanos(&name, through(CALLS, batch, read));
        let job = |at| read(at).with(sqe::ASYNC);
        let name = format!("uring_job_4kib_batch_{batch}");
        nanos(&name, through(SLOW_CALLS, batch, job));
    }
    must(std::fs::remove_file(PATH), "remove");

    nanos("uring_woken_read", woken(false));
    nanos("uring_woken_poll", woken(true));
    nanos("uring_plain_echo", plain_echo());
    nanos("uring_echo", echo());
}

/// Microseconds per request over `calls` of them, `batch` to a call.
fn through(calls: u32, batch: u32, sqe: impl Fn(u64) -> Sqe) -> f64 {
    let ring = Ring::with(batch, setup::SINGLE_ISSUER | setup::DEFER_TASKRUN);
    let mut at = 0;
    let per_call = least_micros_per(calls / batch, || {
        for _ in 0..batch {
            ring.push(sqe(at));
            at += 1;
        }
        let taken = ring.enter(batch, batch, enter::GETEVENTS);
        expect(taken, Ok(batch), "io_uring_enter");
        for _ in 0..batch {
            let cqe = ring.peek();
            expect(cqe.is_some_and(|cqe| cqe.res >= 0), true, "a completion");
        }
    });
    per_call / f64::from(batch)
}

/// Microseconds for a read of an empty pipe, or a poll of it, to be made, to
/// wait, and to end once something is written.
fn woken(is_poll: bool) -> f64 {
    const POLL_IN: u32 = 1;
    let (mut reader, mut writer) = must(std::io::pipe(), "pipe");
    let ring = Ring::with(8, setup::SINGLE_ISSUER | setup::DEFER_TASKRUN);
    let mut buf = [0; MESSAGE];
    let waits = match is_poll {
        true => Sqe::new(Op::POLL_ADD, 1).on(&reader).op_flags(POLL_IN),
        false => Sqe::new(Op::READ, 1).on(&reader).into(&mut buf),
    };
    let mut taken = [0; MESSAGE];
    least_micros_per(SLOW_CALLS, || {
        ring.push(waits);
        expect(ring.enter(1, 0, 0), Ok(1), "io_uring_enter");
        must(writer.write_all(&[1; MESSAGE]), "write");
        must(ring.enter(0, 1, enter::GETEVENTS), "wait");
        let cqe = ring.peek();
        expect(cqe.is_some_and(|cqe| cqe.res > 0), true, "it is woken");
        if is_poll {
            must(reader.read_exact(&mut taken), "read");
        }
    })
}

/// Runs `client` with the end of a socket whose other end `server` has in a
/// thread of its own until the socket closes.
fn with_server(server: fn(UnixStream), client: impl FnOnce(UnixStream) -> f64) -> f64 {
    let (near, far) = must(UnixStream::pair(), "socketpair");
    let server = std::thread::spawn(move || server(far));
    let cost = client(near);
    if server.join().is_err() {
        cases::fail("the server panicked");
    }
    cost
}

const MESSAGE: usize = 64;
const TRIPS: u32 = 4000;

fn plain_echo() -> f64 {
    let server = |mut socket: UnixStream| {
        let mut buf = [0; MESSAGE];
        while must(socket.read(&mut buf), "read") != 0 {
            must(socket.write_all(&buf), "write");
        }
    };
    with_server(server, |mut socket| {
        let mut buf = [1; MESSAGE];
        least_micros_per(TRIPS, || {
            must(socket.write_all(&buf), "write");
            must(socket.read_exact(&mut buf), "read");
        })
    })
}

/// The same with a ring at each end: one call sends and waits for what
/// comes back.
fn echo() -> f64 {
    let server = |socket: UnixStream| {
        let ring = Ring::with(8, setup::SINGLE_ISSUER | setup::DEFER_TASKRUN);
        must(
            ring.register_all(register::FILES, &[socket.as_raw_fd()]),
            "register the socket",
        );
        let mut buf = [0; MESSAGE];
        let recv = Sqe::new(Op::RECV, 0).slot(0).into(&mut buf);
        let send = Sqe::new(Op::SEND, 1).slot(0).from(&buf);
        ring.push(recv);
        loop {
            let submit = ring.unsubmitted();
            must(ring.enter(submit, 1, enter::GETEVENTS), "enter");
            while let Some(cqe) = ring.peek() {
                match (cqe.user_data, cqe.res) {
                    (0, 0) => return,
                    (0, _) => ring.push_all(&[send, recv]),
                    (_, res) => expect(res, MESSAGE as i32, "send"),
                }
            }
        }
    };
    with_server(server, |socket| {
        let ring = Ring::with(8, setup::SINGLE_ISSUER | setup::DEFER_TASKRUN);
        let mut buf = [1; MESSAGE];
        let recv = Sqe::new(Op::RECV, 0).on(&socket).into(&mut buf);
        let send = Sqe::new(Op::SEND, 1).on(&socket).from(&buf);
        least_micros_per(TRIPS, || {
            ring.push_all(&[send, recv]);
            must(ring.enter(2, 2, enter::GETEVENTS), "enter");
            for _ in 0..2 {
                let cqe = ring.peek();
                expect(cqe.map(|cqe| cqe.res), Some(MESSAGE as i32), "a trip");
            }
        })
    })
}
