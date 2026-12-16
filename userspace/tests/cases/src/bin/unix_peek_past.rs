//! A peek at an offset waits for what comes after it, passes over empty
//! messages once, and stops where the offset cannot grow with a full buffer.

use cases::net::*;
use cases::sys;
use cases::unix::*;

const SO_PEEK_OFF: i32 = 42;
const PEEK: i32 = MSG_PEEK | MSG_DONTWAIT;

fn main() {
    for kind in KINDS {
        waits(kind);
        ends(kind);
    }
    for kind in [SOCK_DGRAM, SOCK_SEQPACKET] {
        empty(kind);
    }
    odd();
}

fn offset(socket: &std::os::fd::OwnedFd) -> i32 {
    get_int(socket, SOL_SOCKET, SO_PEEK_OFF).unwrap()
}

/// What is there has been peeked at: the peek sleeps until more comes.
fn waits(kind: i32) {
    let [a, b] = pair(kind);
    set_int(&b, SOL_SOCKET, SO_PEEK_OFF, 0).unwrap();
    send(&a, b"abc", 0).unwrap();
    let mut data = [0; 8];
    assert_eq!(recv(&b, &mut data, PEEK).unwrap(), 3);
    let child = sys::spawn(|| {
        std::thread::sleep(std::time::Duration::from_millis(20));
        send(&a, b"de", 0).unwrap();
        0
    });
    assert_eq!(recv(&b, &mut data, MSG_PEEK).unwrap(), 2);
    assert_eq!(&data[..2], b"de");
    assert_eq!(offset(&b), 5);
    assert_eq!(sys::exit_code(sys::wait(child)), Some(0));
    assert_eq!(
        recv(&b, &mut data, MSG_DONTWAIT).unwrap(),
        if kind == SOCK_STREAM { 5 } else { 3 }
    );
    assert_eq!(offset(&b), if kind == SOCK_STREAM { 0 } else { 2 });
}

/// Past the end of a connection there is nothing.
fn ends(kind: i32) {
    let [a, b] = pair(kind);
    send(&a, b"abc", 0).unwrap();
    set_int(&b, SOL_SOCKET, SO_PEEK_OFF, 3).unwrap();
    let mut data = [0; 8];
    drop(a);
    let got = recv(&b, &mut data, PEEK);
    match kind {
        SOCK_DGRAM => must_fail(got, EAGAIN, "a peek past a datagram"),
        _ => assert_eq!(got.unwrap(), 0),
    }
}

fn empty(kind: i32) {
    let [a, b] = pair(kind);
    set_int(&b, SOL_SOCKET, SO_PEEK_OFF, 0).unwrap();
    send(&a, b"", 0).unwrap();
    send(&a, b"ab", 0).unwrap();
    let mut data = [0; 8];
    assert_eq!(recv(&b, &mut data, PEEK).unwrap(), 0);
    assert_eq!(recv(&b, &mut data, PEEK).unwrap(), 2);
    must_fail(recv(&b, &mut data, PEEK), EAGAIN, "a peek past both");
    assert_eq!(offset(&b), 2);
    assert_eq!(recv(&b, &mut data, MSG_DONTWAIT).unwrap(), 0);
    assert_eq!(recv(&b, &mut data, MSG_DONTWAIT).unwrap(), 2);
    assert_eq!(offset(&b), 0);
}

/// Every number is taken, and those below zero all turn it off.
fn odd() {
    let [a, b] = pair(SOCK_STREAM);
    send(&a, b"abc", 0).unwrap();
    for wanted in [-7, i32::MIN, i32::MAX] {
        set_int(&b, SOL_SOCKET, SO_PEEK_OFF, wanted).unwrap();
        assert_eq!(offset(&b), wanted);
        let got = recv(&b, &mut [0; 2], PEEK);
        match wanted {
            i32::MAX => must_fail(got, EAGAIN, "a peek far past the end"),
            _ => assert_eq!(got.unwrap(), 2),
        }
        assert_eq!(offset(&b), wanted);
    }
}
