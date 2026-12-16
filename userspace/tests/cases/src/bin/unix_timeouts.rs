//! How long calls on a Unix socket wait, and for how many bytes.

use cases::net::*;
use cases::raw::{call, Sys, EDOM};
use cases::sys;
use cases::unix::*;
use std::fmt::Debug;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::{Duration, Instant};

const SO_RCVLOWAT: i32 = 18;
const TIMEOUT: Duration = Duration::from_millis(50);
/// Linux rounds up to ticks of 4 ms.
const TICK: Duration = Duration::from_millis(5);

fn main() {
    for kind in KINDS {
        let [a, b] = pair(kind);
        values(&a);
        limit(&a, SO_SNDTIMEO);
        limit(&b, SO_RCVTIMEO);
        times_out(|| recv(&b, &mut [0], 0));
        while send(&a, &[0; 4096], MSG_DONTWAIT).is_ok() {}
        times_out(|| send(&a, &[0; 4096], 0));
    }
    connections();
    whole_buffer();
    low_water();
}

fn limit(socket: &impl AsRawFd, option: i32) {
    set_opt(socket, SOL_SOCKET, option, &Timeval::of(TIMEOUT)).unwrap();
}

fn times_out<T: Debug>(call: impl FnOnce() -> io::Result<T>) {
    let start = Instant::now();
    must_fail(call(), EAGAIN, "a call that waits too long");
    let took = start.elapsed();
    assert!(took + TICK >= TIMEOUT, "gave up after {took:?}");
}

fn values(socket: &OwnedFd) {
    for option in [SO_RCVTIMEO, SO_SNDTIMEO] {
        let get = || get_opt::<Timeval>(socket, SOL_SOCKET, option).unwrap();
        let set = |sec, usec| set_opt(socket, SOL_SOCKET, option, &Timeval { sec, usec });
        assert_eq!(get(), Timeval::default());
        set(7, 500_000).unwrap();
        assert_eq!((get().sec, get().usec), (7, 500_000));
        must_fail(set(0, 1_000_000), EDOM, "a second of microseconds");
        must_fail(set(0, -1), EDOM, "microseconds below zero");
        // So long is forever, and less than nothing is not at all.
        for sec in [i64::MAX, -1, 0] {
            set(sec, 0).unwrap();
            assert_eq!(get(), Timeval::default());
        }
    }
    let [a, b] = pair(SOCK_STREAM);
    set_opt(&b, SOL_SOCKET, SO_RCVTIMEO, &Timeval { sec: -1, usec: 0 }).unwrap();
    must_fail(
        recv(&b, &mut [0], 0),
        EAGAIN,
        "a wait for less than nothing",
    );
    drop(a);
}

/// `accept` waits as a receive does, and `connect` as a send.
fn connections() {
    let name = Name {
        family: AF_UNIX as u16,
        path: *b"\0timeouts",
    };
    let connect = |socket: &OwnedFd| {
        let args = [
            socket.as_raw_fd() as u64,
            (&raw const name) as u64,
            size_of::<Name>() as u64,
        ];
        call(Sys::connect, args).map_err(io::Error::from_raw_os_error)
    };
    let new = || socket(AF_UNIX, SOCK_STREAM).unwrap();
    let listener = new();
    bind_raw(&listener, &name).unwrap();
    listen(&listener, 0).unwrap();
    limit(&listener, SO_RCVTIMEO);
    let accept = [listener.as_raw_fd() as u64, 0, 0, 0];
    times_out(|| call(Sys::accept4, accept).map_err(io::Error::from_raw_os_error));
    let [first, second] = [new(), new()];
    connect(&first).unwrap();
    limit(&second, SO_SNDTIMEO);
    times_out(|| connect(&second));
}

#[repr(C)]
struct Name {
    family: u16,
    path: [u8; 9],
}

/// The timeout is for all of the buffer, and what came meanwhile is kept.
fn whole_buffer() {
    let [a, b] = pair(SOCK_STREAM);
    limit(&b, SO_RCVTIMEO);
    let child = sys::spawn(|| {
        for _ in 0..10 {
            send(&a, b"x", 0).unwrap();
            std::thread::sleep(TIMEOUT / 4);
        }
        0
    });
    let start = Instant::now();
    let count = recv(&b, &mut [0; 64], MSG_WAITALL).unwrap();
    let took = start.elapsed();
    assert!((1..10).contains(&count), "{count} bytes");
    assert!(
        took + TICK >= TIMEOUT && took < TIMEOUT * 2,
        "took {took:?}"
    );
    assert_eq!(sys::exit_code(sys::wait(child)), Some(0));
}

fn low_water() {
    let [a, b] = pair(SOCK_STREAM);
    let get = || get_int(&b, SOL_SOCKET, SO_RCVLOWAT).unwrap();
    for (set, got) in [(0, 1), (-1, i32::MAX), (3, 3)] {
        set_int(&b, SOL_SOCKET, SO_RCVLOWAT, set).unwrap();
        assert_eq!(get(), got);
    }
    send(&a, b"ab", 0).unwrap();
    let child = sys::spawn(|| {
        std::thread::sleep(Duration::from_millis(20));
        send(&a, b"cd", 0).unwrap();
        0
    });
    let mut data = [0; 8];
    assert_eq!(recv(&b, &mut data, 0).unwrap(), 4);
    assert_eq!(&data[..4], b"abcd");
    assert_eq!(sys::exit_code(sys::wait(child)), Some(0));
    // Less than it asks for is what a short buffer, the end of the wait or
    // of the connection give.
    send(&a, b"abc", 0).unwrap();
    assert_eq!(recv(&b, &mut data[..2], 0).unwrap(), 2);
    assert_eq!(recv(&b, &mut data, MSG_DONTWAIT).unwrap(), 1);
    send(&a, b"x", 0).unwrap();
    drop(a);
    assert_eq!(recv(&b, &mut data, 0).unwrap(), 1);
}
