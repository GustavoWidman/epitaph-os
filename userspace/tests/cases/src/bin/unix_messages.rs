//! Message boundaries of AF_UNIX datagram and sequenced-packet sockets,
//! MSG_PEEK, MSG_DONTWAIT, MSG_TRUNC, sendto and recvfrom on names, and
//! epoll readiness of a socket pair.

use std::os::unix::net::UnixDatagram;

use cases::ev::*;
use cases::fail;

const AF_UNIX: i32 = 1;
const SOCK_STREAM: i32 = 1;
const SOCK_SEQPACKET: i32 = 5;
const MSG_PEEK: i32 = 2;
const MSG_TRUNC: i32 = 0x20;
const MSG_DONTWAIT: i32 = 0x40;
const MSG_NOSIGNAL: i32 = 0x4000;
const SHUT_WR: i32 = 1;
const EPIPE: i32 = 32;

extern "C" {
    fn socketpair(domain: i32, kind: i32, protocol: i32, fds: *mut [i32; 2]) -> i32;
    fn send(fd: i32, buf: *const u8, len: usize, flags: i32) -> isize;
    fn recv(fd: i32, buf: *mut u8, len: usize, flags: i32) -> isize;
    fn shutdown(fd: i32, how: i32) -> i32;
}

fn pair(kind: i32) -> (i32, i32) {
    let mut fds = [0; 2];
    // SAFETY: `fds` has room for two descriptors.
    must(
        unsafe { socketpair(AF_UNIX, kind, 0, &mut fds) } as isize,
        "socketpair",
    );
    (fds[0], fds[1])
}

fn send_bytes(fd: i32, data: &[u8], flags: i32) -> isize {
    // SAFETY: `data` is valid for its length.
    unsafe { send(fd, data.as_ptr(), data.len(), flags) }
}

fn recv_bytes(fd: i32, buf: &mut [u8], flags: i32) -> isize {
    // SAFETY: `buf` is valid for its length.
    unsafe { recv(fd, buf.as_mut_ptr(), buf.len(), flags) }
}

fn main() {
    datagrams();
    seqpacket();
    named_datagrams();
    pair_readiness();
    measured();
    shut_alone();
}

/// A socket whose peer has gone may be shut down like one that has it.
fn shut_alone() {
    for kind in [SOCK_STREAM, SOCK_SEQPACKET] {
        let (a, b) = pair(kind);
        // SAFETY: the descriptor is the test's own.
        must(unsafe { close(b) } as isize, "close");
        // SAFETY: it takes no pointers.
        must(unsafe { shutdown(a, SHUT_WR) } as isize, "shutdown");
        must_fail(send_bytes(a, b"late", MSG_NOSIGNAL), EPIPE, "a send");
        let n = must(recv_bytes(a, &mut [0; 4], 0), "recv");
        if n != 0 {
            fail(format!("type {kind}: {n} bytes from nobody"));
        }
    }
}

/// A receive without room for a byte waits for a message like any other,
/// and tells with MSG_TRUNC how long the next one is.
fn measured() {
    for kind in [SOCK_STREAM, SOCK_SEQPACKET] {
        let (a, b) = pair(kind);
        let early = recv_bytes(b, &mut [], MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT);
        must_fail(early, EAGAIN, "a receive of nothing from an empty socket");
        must(send_bytes(a, b"seven b", 0), "send");
        let length = must(recv_bytes(b, &mut [], MSG_PEEK | MSG_TRUNC), "a peek");
        let whole = if kind == SOCK_STREAM { 0 } else { 7 };
        if length != whole {
            fail(format!("type {kind}: a peek without room gave {length}"));
        }
        let mut buf = [0u8; 16];
        let n = must(recv_bytes(b, &mut buf, 0), "recv") as usize;
        if &buf[..n] != b"seven b" {
            fail(format!("type {kind}: read {:?} after the peek", &buf[..n]));
        }
    }
}

/// Each send is one message: reads never join or split them, a short
/// buffer cuts the message, and MSG_TRUNC reports its real length.
fn boundaries(kind: &str, a: i32, b: i32) {
    for message in [&b"one"[..], b"two two", b"three three three"] {
        must(send_bytes(a, message, 0), "send");
    }
    let mut buf = [0u8; 64];
    let n = must(recv_bytes(b, &mut buf, MSG_PEEK), "recv with MSG_PEEK") as usize;
    if &buf[..n] != b"one" {
        fail(format!("{kind}: peek read {:?}", &buf[..n]));
    }
    let n = must(recv_bytes(b, &mut buf, 0), "recv") as usize;
    if &buf[..n] != b"one" {
        fail(format!("{kind}: the first message read as {:?}", &buf[..n]));
    }
    let mut short = [0u8; 3];
    let n = must(recv_bytes(b, &mut short, MSG_TRUNC), "recv with MSG_TRUNC");
    if n != 7 || &short != b"two" {
        fail(format!("{kind}: a cut message gave {n} and {short:?}"));
    }
    let n = must(recv_bytes(b, &mut buf, 0), "recv") as usize;
    if &buf[..n] != b"three three three" {
        fail(format!("{kind}: the last message read as {:?}", &buf[..n]));
    }
    must_fail(
        recv_bytes(b, &mut buf, MSG_DONTWAIT),
        EAGAIN,
        "recv with MSG_DONTWAIT on an empty socket",
    );
}

fn datagrams() {
    let (a, b) = UnixDatagram::pair().unwrap_or_else(|err| fail(err));
    use std::os::fd::AsRawFd;
    boundaries("datagram", a.as_raw_fd(), b.as_raw_fd());
}

fn seqpacket() {
    let (a, b) = pair(SOCK_SEQPACKET);
    boundaries("seqpacket", a, b);
    // SAFETY: closes a descriptor this test owns.
    unsafe { close(a) };
    let mut buf = [0u8; 8];
    let n = must(recv_bytes(b, &mut buf, 0), "recv after the peer closed");
    if n != 0 {
        fail(format!(
            "a closed seqpacket peer read {n} bytes, not end of file"
        ));
    }
}

fn named_datagrams() {
    let (server_path, client_path) = ("/tmp/dgram-server.sock", "/tmp/dgram-client.sock");
    let _ = std::fs::remove_file(server_path);
    let _ = std::fs::remove_file(client_path);
    let server = UnixDatagram::bind(server_path).unwrap_or_else(|err| fail(err));
    let client = UnixDatagram::bind(client_path).unwrap_or_else(|err| fail(err));
    client
        .send_to(b"question", server_path)
        .unwrap_or_else(|err| fail(err));
    let mut buf = [0u8; 16];
    let (n, from) = server.recv_from(&mut buf).unwrap_or_else(|err| fail(err));
    if &buf[..n] != b"question" || from.as_pathname() != Some(std::path::Path::new(client_path)) {
        fail(format!("the server got {:?} from {from:?}", &buf[..n]));
    }
    server
        .send_to(b"answer", client_path)
        .unwrap_or_else(|err| fail(err));
    let n = client.recv(&mut buf).unwrap_or_else(|err| fail(err));
    if &buf[..n] != b"answer" {
        fail(format!("the client got {:?}", &buf[..n]));
    }
    let _ = std::fs::remove_file(server_path);
    let _ = std::fs::remove_file(client_path);
}

/// Level- and edge-triggered epoll on a stream socket pair, and the hangup
/// a closed peer causes.
fn pair_readiness() {
    let (a, b) = pair(1);
    // SAFETY: plain call.
    let level = must(unsafe { epoll_create1(0) } as isize, "epoll_create1") as i32;
    // SAFETY: plain call.
    let edge = must(unsafe { epoll_create1(0) } as isize, "epoll_create1") as i32;
    epoll_add(level, b, EPOLLIN | EPOLLRDHUP, 1);
    epoll_add(edge, b, EPOLLIN | EPOLLET, 2);
    if !epoll_events(level, 0).is_empty() || !epoll_events(edge, 0).is_empty() {
        fail("an idle socket polls readable");
    }
    send_bytes(a, b"x", 0);
    for _ in 0..2 {
        if epoll_events(level, 0) != [(EPOLLIN, 1)] {
            fail("level-triggered epoll lost the unread byte");
        }
    }
    if epoll_events(edge, 0) != [(EPOLLIN, 2)] || !epoll_events(edge, 0).is_empty() {
        fail("edge-triggered epoll did not report the byte once");
    }
    let mut buf = [0u8; 1];
    recv_bytes(b, &mut buf, 0);
    if !epoll_events(level, 0).is_empty() {
        fail("a drained socket polls readable");
    }
    // SAFETY: closes a descriptor this test owns.
    unsafe { close(a) };
    let events = epoll_events(level, 0);
    if events != [(EPOLLIN | EPOLLRDHUP | EPOLLHUP, 1)] {
        fail(format!("a closed peer polls as {events:x?}"));
    }
}
