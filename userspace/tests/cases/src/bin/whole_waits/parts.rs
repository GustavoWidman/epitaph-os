//! Calls that end when they have done a part, which their answer tells: the
//! other end breaks, a handler runs or the time is over.

use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::thread::{sleep, spawn, JoinHandle};
use std::time::{Duration, Instant};

use cases::identity::{expect, must};
use cases::net::{get_int, set_int, set_opt, SOL_SOCKET, SO_ERROR, SO_LINGER, SO_SNDBUF};
use cases::raw::{call, Sys, EINTR};
use cases::{fail, pty, sys};

use super::{
    at, at_time, bulk, drain, drain_slowly, given, is_late, memfd, out, pattern, send_signal,
    socket_pair, take_signal, tcp_pair, timespec, Answer, Case, BULK, MSG_WAITALL, PIECE, TIMEOUT,
};

const ECONNRESET: i32 = 104;
const SO_RCVLOWAT: i32 = 18;
const SO_SNDTIMEO: i32 = 21;
/// The offset of `preadv2` that stands for the file's own position.
const OWN_POSITION: u64 = u64::MAX;
/// More than there is room for on a connection whose other end reads nothing.
const LONG: usize = 8 << 20;
/// What a read waits for, which comes slowly.
const FEW: usize = 12 * PIECE;
const BETWEEN_FEW: Duration = Duration::from_millis(25);
/// How much a call may be late.
const LATE: Duration = Duration::from_millis(400);

pub fn all() -> Vec<Case> {
    let (read_end, write_end) = sys::pipe_pair();
    let (socket, other) = socket_pair();
    // Made before any case starts: the first store to that much memory can take
    // longer than a case may.
    let long: &[u8] = Box::leak(vec![7u8; LONG].into_boxed_slice());
    vec![
        given(
            "a sleep that a handler ends",
            Err(EINTR),
            sleep_on,
            send_signal,
        ),
        at_time("a recvfrom that a reset ends", Ok(0), receive_until_reset),
        at_time("a write that a reset ends", Ok(0), move || {
            write_until_reset(long)
        }),
        at_time("a write that the reader leaves", Ok(0), move || {
            write_until_left(long)
        }),
        given(
            "pwritev2 at the position of the file",
            Ok(BULK as u64),
            move || {
                let mut bytes = bulk();
                move_vectors(Sys::pwritev2, write_end, &mut bytes, OWN_POSITION)
            },
            move |_| drain(read_end),
        ),
        given(
            "preadv2 at the position of the file",
            Ok(FEW as u64),
            move || receive_vectors(socket),
            move |_| {
                for piece in bulk()[..FEW].chunks(PIECE) {
                    must(sys::write_all(other, piece), "write of the other end");
                    sleep(BETWEEN_FEW);
                }
            },
        ),
        given("a long preadv", Ok(RANDOM as u64), read_random, |_| ()),
        at_time("a read of a terminal with VTIME", Ok(0), read_in_time),
        at_time("io_getevents with a timeout", Ok(0), || {
            wait_for_events(Sys::io_getevents)
        }),
        at_time("io_pgetevents with a timeout", Ok(0), || {
            wait_for_events(Sys::io_pgetevents)
        }),
        given("a sendfile whose time ends", Ok(0), send_in_time, |_| ()),
        given(
            "a sendfile with a time for each part",
            Ok(BULK as u64),
            send_slowly,
            |_| (),
        ),
    ]
}

/// What is left of the sleep has to be right when the handler runs, which is
/// long before the sleep is over.
fn sleep_on() -> Answer {
    take_signal();
    const LONG: Duration = Duration::from_secs(20);
    let (time, mut left) = (timespec(LONG), [0u64; 2]);
    let start = Instant::now();
    let answer = call(Sys::nanosleep, [at(&time), out(&mut left)]);
    let sum = start.elapsed() + Duration::new(left[0], left[1] as u32);
    if sum < LONG || is_late(sum, LONG + LATE) {
        fail(format!("a sleep and what was left of it took {sum:?}"));
    }
    answer
}

fn owned(fd: i32) -> OwnedFd {
    // SAFETY: the caller has no other use for it.
    unsafe { OwnedFd::from_raw_fd(fd) }
}

/// Resets the connection of `socket` once the time is over.
fn reset_later(socket: OwnedFd) -> JoinHandle<()> {
    must(
        set_opt(&socket, SOL_SOCKET, SO_LINGER, &[1, 0]),
        "SO_LINGER",
    );
    leave_later(socket)
}

fn leave_later(socket: OwnedFd) -> JoinHandle<()> {
    spawn(move || {
        sleep(TIMEOUT);
        drop(socket);
    })
}

fn end_at_sigpipe() {
    const DEFAULT: usize = 0;
    sys::set_handler(sys::SIGPIPE, DEFAULT, 0);
}

/// The error waits for the next call.
fn expect_reset(socket: &OwnedFd) {
    let error = must(get_int(socket, SOL_SOCKET, SO_ERROR), "SO_ERROR");
    expect(error, ECONNRESET, "the error of the connection");
}

fn receive_until_reset() -> Answer {
    let (one, other) = tcp_pair();
    let (one, other) = (owned(one), owned(other));
    must(sys::write_all(other.as_raw_fd(), &bulk()[..PIECE]), "write");
    let resets = reset_later(other);
    let mut got = vec![0u8; BULK];
    let args = [
        one.as_raw_fd() as u64,
        out(&mut got[..]),
        BULK as u64,
        MSG_WAITALL,
        0,
        0,
    ];
    let count = call(Sys::recvfrom, args);
    expect(count, Ok(PIECE as u64), "what came before the reset");
    expect(got[..PIECE] == bulk()[..PIECE], true, "the bytes");
    expect_reset(&one);
    must(resets.join().map_err(|_| "it failed"), "the reset");
    Ok(0)
}

/// Writes `bytes`, for which there is no room, until the other end is no more.
fn write_a_part(socket: &OwnedFd, bytes: &[u8]) {
    end_at_sigpipe();
    must(
        set_int(socket, SOL_SOCKET, SO_SNDBUF, 16 * PIECE as i32),
        "SO_SNDBUF",
    );
    let length = bytes.len() as u64;
    let args = [socket.as_raw_fd() as u64, at(bytes), length];
    let count = must(call(Sys::write, args), "a write that ends early");
    if !(1..length).contains(&count) {
        fail(format!("a write that ends early wrote {count} bytes"));
    }
}

fn write_until_reset(bytes: &[u8]) -> Answer {
    let (one, other) = tcp_pair();
    let one = owned(one);
    let resets = reset_later(owned(other));
    write_a_part(&one, bytes);
    expect_reset(&one);
    must(resets.join().map_err(|_| "it failed"), "the reset");
    Ok(0)
}

fn write_until_left(bytes: &[u8]) -> Answer {
    let (one, other) = socket_pair();
    let leaves = leave_later(owned(other));
    write_a_part(&owned(one), bytes);
    must(leaves.join().map_err(|_| "it failed"), "the end");
    Ok(0)
}

/// Has `call` move `bytes`, which are in three vectors.
fn move_vectors(which: Sys, fd: i32, bytes: &mut [u8], offset: u64) -> Answer {
    let vectors = super::batches::vectors(bytes);
    call(which, [fd as u64, at(&vectors), 3, offset, 0, 0])
}

/// A read of a stream goes on until it has as much as the socket is to wait
/// for.
fn receive_vectors(socket: i32) -> Answer {
    let own = owned(socket);
    must(
        set_int(&own, SOL_SOCKET, SO_RCVLOWAT, FEW as i32),
        "SO_RCVLOWAT",
    );
    let mut bytes = vec![0u8; FEW];
    let answer = move_vectors(Sys::preadv2, socket, &mut bytes, OWN_POSITION);
    let wrong = (0..FEW).find(|&place| bytes[place] != pattern(place));
    expect(wrong, None, "where preadv2 has something else");
    answer
}

const RANDOM: usize = 64 << 20;

fn read_random() -> Answer {
    let file = must(File::open("/dev/urandom"), "/dev/urandom");
    let mut bytes = vec![0u8; RANDOM];
    let answer = move_vectors(Sys::preadv, file.as_raw_fd(), &mut bytes, 0);
    let empty = bytes.chunks(PIECE).position(|piece| piece == [0; PIECE]);
    expect(empty, None, "where a long preadv has nothing");
    answer
}

/// Nobody types anything.
fn read_in_time() -> Answer {
    const VTIME: usize = 5;
    const VMIN: usize = 6;
    let (_master, slave) = pty::pair();
    pty::make_raw(slave);
    let mut termios = pty::termios(slave);
    termios.cc[VMIN] = 0;
    // In tenths of a second.
    termios.cc[VTIME] = (TIMEOUT.as_millis() / 100) as u8;
    must(pty::set_termios(slave, termios), "TCSETS");
    super::read_into(slave, &mut [0; 8])
}

fn wait_for_events(which: Sys) -> Answer {
    const EVENT: usize = 4;
    let mut context = 0u64;
    must(call(Sys::io_setup, [1, out(&mut context)]), "io_setup");
    let (mut events, time) = ([0u64; EVENT], timespec(TIMEOUT));
    call(which, [context, 1, 1, out(&mut events), at(&time), 0])
}

/// Sends the first `length` bytes of `file` to `socket`, no part of which may
/// wait for longer than [`TIMEOUT`].
fn send_file(socket: i32, file: u64, length: usize) -> Answer {
    let timeout = [TIMEOUT.as_secs(), TIMEOUT.subsec_micros().into()];
    let option = [
        socket as u64,
        SOL_SOCKET as u64,
        SO_SNDTIMEO as u64,
        at(&timeout),
        16,
    ];
    must(call(Sys::setsockopt, option), "SO_SNDTIMEO");
    let mut start = 0u64;
    let args = [socket as u64, file, out(&mut start), length as u64];
    call(Sys::sendfile, args)
}

/// Nobody takes anything. The part that finds room for some of it ends the call
/// or has it try once more.
fn send_in_time() -> Answer {
    let (one, _other) = tcp_pair();
    let one = owned(one);
    let room = 16 * PIECE as i32;
    must(set_int(&one, SOL_SOCKET, SO_SNDBUF, room), "SO_SNDBUF");
    let file = File::from(owned(memfd() as i32));
    must(file.set_len(LONG as u64), "set_len");
    let start = Instant::now();
    let count = must(
        send_file(one.as_raw_fd(), file.as_raw_fd() as u64, LONG),
        "sendfile",
    );
    let took = start.elapsed();
    expect(
        count > 0 && count < LONG as u64,
        true,
        "that it sent a part",
    );
    if took < TIMEOUT || is_late(took, 2 * TIMEOUT + LATE) {
        fail(format!("a sendfile whose time ends took {took:?}"));
    }
    Ok(0)
}

/// All parts together take longer than any of them may.
fn send_slowly() -> Answer {
    let (one, other) = socket_pair();
    let takes = spawn(move || drain_slowly(other, Duration::from_millis(20)));
    let answer = send_file(one, memfd(), BULK);
    // The other end waits for all of it.
    expect(answer, Ok(BULK as u64), "how much sendfile sent");
    must(takes.join().map_err(|_| "it failed"), "the other end");
    answer
}
