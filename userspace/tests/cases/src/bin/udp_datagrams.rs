//! UDP datagrams over 127.0.0.1, then over ::1: boundaries kept for every
//! size up to the largest, truncation reported by `MSG_TRUNC`, `MSG_PEEK`,
//! the sender's address, `sendmmsg` and `recvmmsg`, the port-unreachable
//! error a connected socket reports, also behind a datagram of a `recvmmsg`,
//! `EINVAL` for an iovec whose length is negative as an `ssize_t`, sockets
//! that send to everybody or are bound to the address of everybody, and those
//! that read no more.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::time::Duration;

use cases::ev::EINVAL;
use cases::fail;
use cases::identity::expect;
use cases::net::*;
use cases::raw::EACCES;
use cases::sys::errno;

/// The broadcast address of the loopback network.
const EVERYBODY: Ipv4Addr = Ipv4Addr::new(127, 255, 255, 255);

/// From 1 byte to the largest payload of a UDP datagram over IPv4.
const SIZES: [usize; 4] = [1, 100, 1472, 65507];
const BATCH: usize = 8;

fn cork(any: SocketAddr) {
    const UDP_CORK: i32 = 1;
    const UDP_SEGMENT: i32 = 103;
    const UDP: i32 = 17;
    const MSG_MORE: i32 = 0x8000;
    let bind = || must(UdpSocket::bind(any), "bind");
    let (sender, receiver, other) = (bind(), bind(), bind());
    must(sender.connect(addr_of(&receiver)), "connect");
    must(
        receiver.set_read_timeout(Some(Duration::from_secs(1))),
        "timeout",
    );
    let receive = || {
        let mut bytes = [0; 32];
        let n = must(receiver.recv(&mut bytes), "datagram");
        bytes[..n].to_vec()
    };
    let empty = || assert_eq!(poll_one(&receiver, POLLIN, 0).unwrap(), 0);
    must(send(&sender, b"one", MSG_MORE), "first piece");
    empty();
    must(
        sender.send_to(b"two", addr_of(&other)),
        "a different destination",
    );
    assert_eq!(receive(), b"onetwo");
    assert_eq!(poll_one(&other, POLLIN, 0).unwrap(), 0);
    must(set_int(&sender, UDP, UDP_CORK, 1), "cork");
    must(set_int(&sender, UDP, UDP_SEGMENT, 3), "segment size");
    must(sender.send(b"abcd"), "first piece");
    must(set_int(&sender, UDP, UDP_SEGMENT, 0), "change segment size");
    must(sender.send(b"ef"), "second piece");
    empty();
    must(set_int(&sender, UDP, UDP_CORK, 0), "uncork");
    assert_eq!(receive(), b"abc");
    assert_eq!(receive(), b"def");
    // The first message supplies the control data for all the pieces.
    must(set_int(&sender, UDP, UDP_CORK, 1), "cork again");
    let piece = |size: &[u8], data: &[u8]| {
        cases::networks::send_with(&sender, addr_of(&receiver), (UDP, UDP_SEGMENT), size, data)
    };
    must(piece(&2u16.to_ne_bytes(), b"abc"), "segment control");
    must(piece(&[1], b"d"), "ignore later control");
    must(set_int(&sender, UDP, UDP_CORK, 0), "uncork again");
    assert_eq!(receive(), b"ab");
    assert_eq!(receive(), b"cd");
    must(send(&sender, &[1; 100], MSG_MORE), "start");
    assert_eq!(
        sender.send(&vec![2; 65500]).unwrap_err().raw_os_error(),
        Some(90)
    );
    let most = match any.is_ipv4() {
        true => 65_507,
        false => 65_527,
    };
    let sent = sender.send(&vec![3; most + 1]);
    assert_eq!(sent.unwrap_err().raw_os_error(), Some(90));
    must(sender.send(b"new"), "send after an error");
    assert_eq!(receive(), b"new");
    must(send(&sender, b"lost", MSG_MORE), "start");
    drop(sender);
    empty();
}

/// A program can bind one socket before it knows it wants a second.
fn share_after_bind(any: SocketAddr) {
    let family = if any.is_ipv4() { AF_INET } else { AF_INET6 };
    for option in [SO_REUSEPORT, SO_REUSEADDR] {
        let first = must(UdpSocket::bind(any), "first bind");
        let second = must(socket(family, SOCK_DGRAM), "second socket");
        must(set_int(&second, SOL_SOCKET, option, 1), "reuse before bind");
        let addr = addr_of(&first);
        must_fail(bind(&second, addr), EADDRINUSE, "port still exclusive");
        must(set_int(&first, SOL_SOCKET, option, 1), "reuse after bind");
        must(bind(&second, addr), "sharing the port");
    }
}

fn main() {
    for any in [
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
    ] {
        share_after_bind(any);
        cork(any);
        let a = must(UdpSocket::bind(any), &format!("bind to {any}"));
        let b = must(UdpSocket::bind(any), &format!("bind to {any}"));
        // Room for the largest datagrams queued at once.
        must(set_int(&b, SOL_SOCKET, SO_RCVBUF, 1 << 20), "SO_RCVBUF");
        boundaries(&a, &b);
        truncation(&a, &b);
        peek(&a, &b);
        batches(&a, &b);
        refused(any);
        negative_length(&b);
    }
    refused_within_a_batch();
    everybody_as_peer();
    bound_to_everybody();
    read_no_more();
}

/// A socket that reads no more has nothing for who does not wait, and an end
/// for who does.
fn read_no_more() {
    let [a, b] = [(); 2].map(|()| must(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)), "bind"));
    must(a.connect(addr_of(&b)), "connect");
    must(b.connect(addr_of(&a)), "connect");
    must(b.send(b"one"), "send");
    must(shutdown(&a, SHUT_RD), "SHUT_RD");
    let mut data = [0; 8];
    must(a.set_nonblocking(true), "O_NONBLOCK");
    expect(must(a.recv(&mut data), "recv"), 3, "what came before");
    must_fail(a.recv(&mut data), EAGAIN, "a receive that does not wait");
    must(a.set_nonblocking(false), "O_NONBLOCK");
    expect(must(a.recv(&mut data), "recv"), 0, "the end");
}

/// An error that ends a `recvmmsg` behind the first datagram is for the next
/// call to tell.
fn refused_within_a_batch() {
    let [a, b] = [(); 2].map(|()| must(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)), "bind"));
    must(a.connect(addr_of(&b)), "connect");
    must(b.send_to(b"one", addr_of(&a)), "send");
    must(a.set_read_timeout(Some(Duration::from_secs(2))), "timeout");
    let receive = || {
        let mut bufs = [[0u8; 8]; 2];
        let mut iovs = bufs.each_mut().map(|buf| Iovec {
            base: buf.as_mut_ptr().cast(),
            len: buf.len(),
        });
        let mut messages = iovs.each_mut().map(|iov| MMsgHdr {
            hdr: MsgHdr::new(iov, None),
            len: 0,
        });
        // SAFETY: each header points at a live iovec.
        unsafe {
            let (fd, forever) = (a.as_raw_fd(), std::ptr::null_mut());
            raw::recvmmsg(fd, messages.as_mut_ptr(), 2, 0, forever)
        }
    };
    std::thread::scope(|scope| {
        let received = scope.spawn(receive);
        std::thread::sleep(Duration::from_millis(100));
        drop(b);
        must(a.send(b"two"), "a send to nobody");
        assert_eq!(received.join().unwrap(), 1);
    });
    must_fail(a.recv(&mut [0; 8]), ECONNREFUSED, "a receive after that");
}

/// Everybody is a peer only for a socket that may send to all.
fn everybody_as_peer() {
    let socket = must(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)), "bind");
    must_fail(
        socket.connect((EVERYBODY, 9)),
        EACCES,
        "a connect to everybody",
    );
    must(socket.set_broadcast(true), "SO_BROADCAST");
    must(
        socket.connect((EVERYBODY, 9)),
        "an allowed connect to everybody",
    );
}

/// A socket bound to the address of everybody hears what is sent to it, and
/// sends from an address of the machine.
fn bound_to_everybody() {
    let everybody = must(UdpSocket::bind((EVERYBODY, 0)), "bind to everybody");
    let one = must(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)), "bind");
    must(one.set_broadcast(true), "SO_BROADCAST");
    let receive = |socket: &UdpSocket| {
        let patience = Some(Duration::from_secs(1));
        must(socket.set_read_timeout(patience), "timeout");
        must(socket.recv_from(&mut [0; 8]), "a datagram").1
    };
    must(
        one.send_to(b"all", addr_of(&everybody)),
        "a send to everybody",
    );
    assert_eq!(receive(&everybody), addr_of(&one));

    let mut from = addr_of(&everybody);
    from.set_ip(Ipv4Addr::LOCALHOST.into());
    must(everybody.send_to(b"one", addr_of(&one)), "a send to one");
    assert_eq!(receive(&one), from);
    must(everybody.connect(addr_of(&one)), "a connect to one");
    must(everybody.send(b"one"), "a send to the peer");
    assert_eq!(receive(&one), from);
}

fn addr_of(socket: &UdpSocket) -> SocketAddr {
    must(socket.local_addr(), "getsockname")
}

fn boundaries(a: &UdpSocket, b: &UdpSocket) {
    let to = addr_of(b);
    for (n, size) in SIZES.into_iter().enumerate() {
        let sent = must(
            a.send_to(&pattern(n as u64, size), to),
            &format!("sendto of {size} bytes to {to}"),
        );
        if sent != size {
            fail(format!("sendto of {size} bytes to {to} sent {sent}"));
        }
    }
    let mut buf = vec![0u8; 1 << 17];
    for (n, size) in SIZES.into_iter().enumerate() {
        let (got, from) = must(b.recv_from(&mut buf), "recvfrom");
        if got != size || buf[..got] != pattern(n as u64, size)[..] {
            fail(format!(
                "{to}: datagram {n} of {size} bytes was received as {got} bytes{}",
                if got == size { " that differ" } else { "" }
            ));
        }
        if from != addr_of(a) {
            fail(format!(
                "recvfrom reported the sender {from}, expected {}",
                addr_of(a)
            ));
        }
    }
}

/// A datagram longer than the buffer loses its tail and says so.
fn truncation(a: &UdpSocket, b: &UdpSocket) {
    let to = addr_of(b);
    let message = pattern(100, 100);
    must(a.send_to(&message, to), "sendto");
    let mut short = [0u8; 10];
    let mut iov = Iovec {
        base: short.as_mut_ptr().cast(),
        len: short.len(),
    };
    let mut msg = MsgHdr::new(&mut iov, None);
    // SAFETY: `msg` points at one iovec over `short`.
    let got = unsafe { raw::recvmsg(b.as_raw_fd(), &mut msg, 0) };
    if got != 10 || msg.flags & MSG_TRUNC == 0 || short[..] != message[..10] {
        fail(format!(
            "recvmsg of a 100-byte datagram into 10 bytes returned {got} with msg_flags {:#x}, expected 10 with MSG_TRUNC {MSG_TRUNC:#x}",
            msg.flags
        ));
    }

    must(a.send_to(&message, to), "sendto");
    let got = must(recv(b, &mut short, MSG_TRUNC), "recv with MSG_TRUNC");
    if got != 100 || short[..] != message[..10] {
        fail(format!(
            "recv with MSG_TRUNC of a 100-byte datagram into 10 bytes returned {got}, expected 100"
        ));
    }
}

fn negative_length(b: &UdpSocket) {
    let mut buf = [0u8; 16];
    let mut iov = Iovec {
        base: buf.as_mut_ptr().cast(),
        len: 1 << 63,
    };
    let mut msg = MsgHdr::new(&mut iov, None);
    // SAFETY: the kernel refuses the iovec before it touches `buf`.
    let got = unsafe { raw::recvmsg(b.as_raw_fd(), &mut msg, MSG_DONTWAIT) };
    let err = errno();
    if got != -1 || err != EINVAL {
        fail(format!(
            "recvmsg into an iovec of 2^63 bytes returned {got} with errno {err}, expected EINVAL"
        ));
    }
}

fn peek(a: &UdpSocket, b: &UdpSocket) {
    must(a.send_to(b"peek me", addr_of(b)), "sendto");
    let mut buf = [0u8; 64];
    for (flags, what) in [(MSG_PEEK, "recv with MSG_PEEK"), (0, "recv after a peek")] {
        let got = must(recv(b, &mut buf, flags), what);
        if &buf[..got] != b"peek me" {
            fail(format!(
                "{what} read {:?}, expected \"peek me\"",
                &buf[..got]
            ));
        }
    }
    must_fail(
        recv(b, &mut buf, MSG_DONTWAIT),
        EAGAIN,
        "recv with MSG_DONTWAIT after the one datagram was read",
    );
}

/// Eight datagrams sent by one `sendmmsg` and received by one `recvmmsg`.
fn batches(a: &UdpSocket, b: &UdpSocket) {
    let messages: Vec<Vec<u8>> = (0..BATCH)
        .map(|n| pattern(200 + n as u64, 10 * (n + 1)))
        .collect();
    let mut to = Addr::new(addr_of(b));
    let mut send_iov: Vec<Iovec> = messages
        .iter()
        .map(|message| Iovec {
            base: message.as_ptr().cast_mut().cast(),
            len: message.len(),
        })
        .collect();
    let mut send_msgs: Vec<MMsgHdr> = send_iov
        .iter_mut()
        .map(|iov| MMsgHdr {
            hdr: MsgHdr::new(iov, Some(&mut to)),
            len: 0,
        })
        .collect();
    // SAFETY: each header points at a live iovec and address.
    let sent = unsafe { raw::sendmmsg(a.as_raw_fd(), send_msgs.as_mut_ptr(), BATCH as u32, 0) };
    if sent != BATCH as i32 {
        fail(format!(
            "sendmmsg of {BATCH} datagrams returned {sent}: {}",
            std::io::Error::last_os_error()
        ));
    }

    let mut bufs = vec![[0u8; 256]; BATCH];
    let mut names = vec![Addr::empty(); BATCH];
    let mut recv_iov: Vec<Iovec> = bufs
        .iter_mut()
        .map(|buf| Iovec {
            base: buf.as_mut_ptr().cast(),
            len: buf.len(),
        })
        .collect();
    let mut recv_msgs: Vec<MMsgHdr> = recv_iov
        .iter_mut()
        .zip(names.iter_mut())
        .map(|(iov, name)| MMsgHdr {
            hdr: MsgHdr::new(iov, Some(name)),
            len: 0,
        })
        .collect();
    // SAFETY: each header points at a live iovec and address.
    let got = unsafe {
        raw::recvmmsg(
            b.as_raw_fd(),
            recv_msgs.as_mut_ptr(),
            BATCH as u32,
            0,
            std::ptr::null_mut(),
        )
    };
    if got != BATCH as i32 {
        fail(format!(
            "recvmmsg of {BATCH} queued datagrams returned {got}: {}",
            std::io::Error::last_os_error()
        ));
    }
    for (n, msg) in recv_msgs.iter().enumerate() {
        let len = msg.len as usize;
        if bufs[n][..len] != messages[n][..] {
            fail(format!(
                "recvmmsg entry {n} holds {len} bytes, expected the {} of datagram {n}",
                messages[n].len()
            ));
        }
        let mut name = names[n];
        name.len = msg.hdr.namelen;
        if name.get() != Some(addr_of(a)) {
            fail(format!(
                "recvmmsg entry {n} names the sender {:?}, expected {}",
                name.get(),
                addr_of(a)
            ));
        }
    }
}

/// A connected socket that sends to a port nothing is bound to receives the
/// ICMP port unreachable as `ECONNREFUSED` on its next receive.
fn refused(any: SocketAddr) {
    let gone = {
        let socket = must(UdpSocket::bind(any), "bind");
        addr_of(&socket)
    };
    let socket = must(UdpSocket::bind(any), "bind");
    must(socket.connect(gone), &format!("connect to {gone}"));
    must(
        socket.set_read_timeout(Some(Duration::from_secs(2))),
        "SO_RCVTIMEO",
    );
    must(socket.send(b"anyone?"), &format!("send to {gone}"));
    let mut buf = [0u8; 16];
    must_fail(
        socket.recv(&mut buf),
        ECONNREFUSED,
        &format!("recv after a send to {gone}, where nothing is bound"),
    );
}
