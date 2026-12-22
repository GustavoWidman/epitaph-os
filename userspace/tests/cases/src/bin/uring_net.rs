//! Sockets through a ring: the whole life of a connection, requests that wait
//! for a peer, those that go on until told to stop, buffers out of a group,
//! and sends that tell when their buffer is free.

use std::fs::File;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;

use cases::identity::{expect, must};
use cases::net::{self, Addr, Iovec, MsgHdr};
use cases::raw::{EBADF, EINVAL, ESPIPE};
use cases::supervise::until;
use cases::uring::{cqe, register, setup, sqe, Cqe, Op, Ring, Sqe, ALLOC};

const ENOTSOCK: i32 = 88;
const ECANCELED: i32 = 125;
const ENOBUFS: i32 = 105;
const EOPNOTSUPP: i32 = 95;
const ECONNREFUSED: i32 = 111;

const POLL_FIRST: u16 = 1 << 0;
const RECV_MULTISHOT: u16 = 1 << 1;
const FIXED_BUF: u16 = 1 << 2;
const REPORT_USAGE: u16 = 1 << 3;
const ACCEPT_MULTISHOT: u16 = 1 << 0;
const ACCEPT_DONTWAIT: u16 = 1 << 1;
const MSG_WAITALL: u32 = 0x100;
const MSG_DONTWAIT: u32 = 0x40;

/// `SOCKET_URING_OP_*`
const SIOCINQ: u64 = 0;
const SIOCOUTQ: u64 = 1;
const GETSOCKOPT: u64 = 2;
const SETSOCKOPT: u64 = 3;
const GETSOCKNAME: u64 = 5;
const SOL_SOCKET: u64 = 1;
const SO_KEEPALIVE: u64 = 9;

fn listener() -> (TcpListener, SocketAddr) {
    let listener = must(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)), "bind");
    let address = must(listener.local_addr(), "getsockname");
    (listener, address)
}

fn pair() -> (TcpStream, TcpStream) {
    let (listener, address) = listener();
    let client = must(TcpStream::connect(address), "connect");
    let (server, _) = must(listener.accept(), "accept");
    (client, server)
}

fn recv(data: u64, socket: &impl AsRawFd, buf: &mut [u8]) -> Sqe {
    Sqe::new(Op::RECV, data).on(socket).into(buf)
}

fn send(data: u64, socket: &impl AsRawFd, bytes: &[u8]) -> Sqe {
    Sqe::new(Op::SEND, data).on(socket).from(bytes)
}

/// A server and a client made of nothing but requests.
fn connection(flags: u32) {
    let ring = &Ring::with(32, flags);
    let socket = Sqe::new(Op::SOCKET, 1)
        .fd(net::AF_INET)
        .off(net::SOCK_STREAM as u64);
    let server = ring.run(socket);
    let client = ring.run(socket);
    expect(server > 2 && client > 2, true, "two sockets");
    // SAFETY: both are new descriptors.
    let (server, client) = unsafe { (File::from_raw_fd(server), File::from_raw_fd(client)) };
    let wanted = Addr::new((Ipv4Addr::LOCALHOST, 0).into());
    let bind = Sqe::new(Op::BIND, 1)
        .on(&server)
        .at(wanted.as_ptr() as u64, 0)
        .off(wanted.len.into());
    expect(ring.run(bind), 0, "bind");
    expect(ring.run(bind), -EINVAL, "bind it twice");
    let listen = Sqe::new(Op::LISTEN, 1).on(&server).at(0, 5);
    expect(ring.run(listen), 0, "listen");
    let name = TcpListener::from(OwnedFd::from(must(server.try_clone(), "dup")));
    let address = Addr::new(must(name.local_addr(), "getsockname"));

    let mut peer = Addr::empty();
    let accept = Sqe::new(Op::ACCEPT, 1)
        .on(&server)
        .at(peer.as_mut_ptr() as u64, 0)
        .off(&raw mut peer.len as u64)
        .op_flags(net::SOCK_CLOEXEC as u32);
    ring.start(&[accept]);
    ring.expect_none("nobody has connected");
    let connect = Sqe::new(Op::CONNECT, 2)
        .on(&client)
        .at(address.as_ptr() as u64, 0)
        .off(address.len.into());
    ring.start(&[connect]);
    let seen = ring.results(2);
    expect(seen[1], (2, 0), "connect");
    expect(seen[0].1 > 2, true, "accept");
    // SAFETY: a new descriptor.
    let accepted = unsafe { File::from_raw_fd(seen[0].1) };
    let from = must(
        std::hint::black_box(&peer).get().ok_or("none"),
        "the address of a peer",
    );
    expect(from.ip().is_loopback(), true, "where it is");

    let mut buf = [0u8; 16];
    ring.start(&[recv(1, &accepted, &mut buf)]);
    ring.expect_none("nothing was sent");
    ring.start(&[send(2, &client, b"hello")]);
    expect(ring.results(2), vec![(1, 5), (2, 5)], "a message");
    expect(&std::hint::black_box(&buf)[..5], b"hello", "what it says");
    let shutdown = Sqe::new(Op::SHUTDOWN, 3).on(&client).at(0, 1);
    ring.start(&[recv(1, &accepted, &mut buf)]);
    expect(ring.run(shutdown), 0, "shutdown");
    expect(ring.wait().res, 0, "nothing more to come");
    expect(ring.run(send(2, &client, b"x")), -32, "send after that");

    // Nobody listens there.
    drop((server, name));
    let client = ring.run(socket);
    // SAFETY: a new descriptor.
    let client = unsafe { File::from_raw_fd(client) };
    expect(ring.run(connect.on(&client)), -ECONNREFUSED, "refused");
    let f = must(File::open("/proc/self/exe"), "open a file");
    expect(ring.run(recv(1, &f, &mut buf)), -ENOTSOCK, "not a socket");
    let closed = Sqe::new(Op::ACCEPT, 1).fd(999);
    expect(ring.run(closed), -EBADF, "accept from nothing");
}

fn waits(flags: u32) {
    let ring = &Ring::with(32, flags);
    let (mut client, server) = pair();
    let mut buf = [0u8; 8];
    let all = recv(1, &server, &mut buf).op_flags(MSG_WAITALL);
    ring.start(&[all]);
    must(client.write_all(b"1234"), "write");
    ring.expect_none("half of what is wanted");
    must(client.write_all(b"5678"), "write");
    expect(ring.wait().res, 8, "all of it");
    expect(std::hint::black_box(&buf), b"12345678", "both halves");
    let now = recv(1, &server, &mut buf).op_flags(MSG_DONTWAIT);
    expect(ring.run(now), -11, "not to wait");
    expect(ring.run(now.ioprio(POLL_FIRST)), -11, "nor to poll");
    let later = recv(1, &server, &mut buf).ioprio(POLL_FIRST);
    ring.start(&[later]);
    must(client.write_all(b"x"), "write");
    expect(ring.wait().res, 1, "to wait first");
    must(client.write_all(b"two lines"), "write");
    let cqe = ring.complete(recv(1, &server, &mut buf));
    let left = cqe.flags & cqe::SOCK_NONEMPTY != 0;
    expect((cqe.res, left), (8, true), "more is there");
    let cqe = ring.complete(recv(1, &server, &mut buf));
    let left = cqe.flags & cqe::SOCK_NONEMPTY != 0;
    expect((cqe.res, left), (1, false), "no more is there");

    // A send that does not fit waits for room.
    let big = vec![5u8; 8 << 20];
    ring.start(&[send(1, &server, &big).op_flags(MSG_WAITALL)]);
    let reader = std::thread::spawn(move || {
        let mut back = vec![0u8; 8 << 20];
        must(client.read_exact(&mut back), "read it all");
        (client, back)
    });
    expect(ring.wait().res, 8 << 20, "a send of 8 MiB");
    let (client, back) = must(reader.join().map_err(|_| "a panic"), "read");
    expect(back == big, true, "what came");
    let misplaced = Sqe::new(Op::READ, 1).on(&server).into(&mut buf);
    expect(ring.run(misplaced.off(7)), -ESPIPE, "a place in a socket");
    // The peer goes away.
    ring.start(&[recv(1, &server, &mut buf)]);
    drop(client);
    expect(ring.wait().res, 0, "the end");
}

fn messages(flags: u32) {
    let ring = &Ring::with(32, flags);
    let a = must(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)), "bind");
    let b = must(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)), "bind");
    let mut to = Addr::new(must(b.local_addr(), "getsockname"));
    let text = *b"datagram";
    let mut out = Iovec {
        base: text.as_ptr() as *mut _,
        len: text.len(),
    };
    let mut buf = [0u8; 32];
    let mut into = Iovec {
        base: buf.as_mut_ptr().cast(),
        len: buf.len(),
    };
    let mut from = Addr::empty();
    let mut got = MsgHdr::new(&mut into, Some(&mut from));
    let receive = Sqe::new(Op::RECVMSG, 1).on(&b).at(&raw mut got as u64, 1);
    ring.start(&[receive]);
    ring.expect_none("no datagram");
    let sent = MsgHdr::new(&mut out, Some(&mut to));
    let send_one = Sqe::new(Op::SENDMSG, 2)
        .on(&a)
        .at(&raw const sent as u64, 1);
    ring.start(&[send_one]);
    expect(ring.results(2), vec![(1, 8), (2, 8)], "a datagram");
    expect(
        &std::hint::black_box(&buf)[..8],
        b"datagram",
        "what it says",
    );
    from.len = std::hint::black_box(&got).namelen;
    let who = std::hint::black_box(&from).get();
    expect(who, a.local_addr().ok(), "who sent it");
    // A send to an address.
    let direct = Sqe {
        file_index: to.len,
        ..send(3, &a, b"here").off(to.as_ptr() as u64)
    };
    expect(ring.run(direct), 4, "send to an address");
    expect(ring.run(receive), 4, "a shorter one");
}

fn accepts(flags: u32) {
    let ring = &Ring::with(32, flags);
    let (listener, address) = listener();
    let accept = Sqe::new(Op::ACCEPT, 1)
        .on(&listener)
        .ioprio(ACCEPT_MULTISHOT);
    ring.start(&[accept]);
    let mut clients = Vec::new();
    for _ in 0..4 {
        clients.push(must(TcpStream::connect(address), "connect"));
        let cqe = ring.wait();
        expect(cqe.res > 2 && cqe.has_more(), true, "one of many");
        // SAFETY: a new descriptor.
        drop(unsafe { File::from_raw_fd(cqe.res) });
    }
    let cancel = Sqe::new(Op::ASYNC_CANCEL, 2).at(1, 0);
    ring.start(&[cancel]);
    let mut last = ring.collect(2);
    last.sort_by_key(|cqe| cqe.user_data);
    expect(
        (last[0].res, last[0].has_more()),
        (-ECANCELED, false),
        "no more",
    );
    let now = Sqe::new(Op::ACCEPT, 1)
        .on(&listener)
        .ioprio(ACCEPT_DONTWAIT);
    expect(ring.run(now), -11, "nobody is there");

    // Into registered files.
    must(
        ring.register_all(register::FILES, &[-1i32, -1]),
        "two empty slots",
    );
    let direct = Sqe::new(Op::ACCEPT, 1).on(&listener).file_index(2);
    let mut client = must(TcpStream::connect(address), "connect");
    expect(ring.run(direct), 0, "into the second slot");
    let mut buf = [0u8; 4];
    let receive = Sqe::new(Op::RECV, 1).slot(1).into(&mut buf);
    must(client.write_all(b"slot"), "write");
    expect(ring.run(receive), 4, "from the slot");
    ring.start(&[accept.file_index(ALLOC)]);
    let client = must(TcpStream::connect(address), "connect");
    let cqe = ring.wait();
    expect((cqe.res, cqe.has_more()), (0, true), "a slot of its choice");
    let other = must(TcpStream::connect(address), "connect");
    let cqe = ring.wait();
    expect((cqe.res, cqe.has_more()), (-23, false), "no slot is left");
    must(
        ring.register(register::UNREGISTER_FILES, 0, 0),
        "unregister files",
    );
    drop((client, other));
}

/// A request that takes a connection says whether more are there.
fn more_to_accept() {
    let ring = &Ring::new(8);
    let (listener, address) = listener();
    let clients = [(); 2].map(|()| must(TcpStream::connect(address), "connect"));
    for has_more in [true, false] {
        let cqe = ring.complete(Sqe::new(Op::ACCEPT, 1).on(&listener));
        expect(cqe.res > 2, true, "accept");
        // SAFETY: a new descriptor.
        drop(unsafe { File::from_raw_fd(cqe.res) });
        let seen = cqe.flags & cqe::SOCK_NONEMPTY != 0;
        expect(seen, has_more, "whether more are there");
    }
    drop(clients);
}

/// The options and names of a socket that has no descriptor.
fn commands() {
    let ring = &Ring::new(8);
    let (client, mut server) = pair();
    let (here, there) = (client.local_addr(), client.peer_addr());
    must(
        ring.register_all(register::FILES, &[client.as_raw_fd()]),
        "register a socket",
    );
    drop(client);
    let option = |command: u64, name: u64, value: &mut u32, len: u32| Sqe {
        addr: SOL_SOCKET | name << 32,
        addr3: &raw mut *value as u64,
        file_index: len,
        ..Sqe::new(Op::URING_CMD, 1).slot(0).off(command)
    };
    let mut value = 0;
    let got = ring.run(option(GETSOCKOPT, SO_KEEPALIVE, &mut value, 4));
    expect((got, std::hint::black_box(value)), (4, 0), "an option");
    value = 1;
    let set = ring.run(option(SETSOCKOPT, SO_KEEPALIVE, &mut value, 4));
    expect(set, 0, "set it");
    value = 0;
    let got = ring.run(option(GETSOCKOPT, SO_KEEPALIVE, &mut value, 4));
    expect((got, std::hint::black_box(value)), (4, 1), "it is set");
    let short = ring.run(option(SETSOCKOPT, SO_KEEPALIVE, &mut value, 2));
    expect(short, -EINVAL, "half a value");
    let unknown = ring.run(option(99, SO_KEEPALIVE, &mut value, 4));
    expect(unknown, -EOPNOTSUPP, "no such command");

    for (peer, want) in [(0, here), (1, there)] {
        let mut name = Addr::empty();
        let ask = Sqe {
            addr: name.as_mut_ptr() as u64,
            addr3: &raw mut name.len as u64,
            file_index: peer,
            ..Sqe::new(Op::URING_CMD, 1).slot(0).off(GETSOCKNAME)
        };
        expect(ring.run(ask), 0, "a name");
        let name = std::hint::black_box(&name).get();
        expect(name, want.ok(), "the name");
    }
    let queued = |command: u64| Sqe::new(Op::URING_CMD, 1).slot(0).off(command);
    expect(ring.run(queued(SIOCINQ)), 0, "nothing to read");
    must(server.write_all(b"twelve bytes"), "write");
    until("all of it came", || ring.run(queued(SIOCINQ)) == 12);
    expect(ring.run(queued(SIOCOUTQ)), 0, "nothing is on its way");
    let (listening, _) = listener();
    let (unix, _other) = must(UnixStream::pair(), "socketpair");
    for command in [SIOCINQ, SIOCOUTQ] {
        let one = Sqe::new(Op::URING_CMD, 1).off(command);
        expect(ring.run(one.on(&listening)), -EINVAL, "one that listens");
        expect(ring.run(one.on(&unix)), -EOPNOTSUPP, "a Unix socket");
    }
    let f = must(File::open("/proc/self/exe"), "open a file");
    let of_file = Sqe::new(Op::URING_CMD, 1).on(&f);
    expect(ring.run(of_file), -EOPNOTSUPP, "a file has no commands");
    drop(server);
}

/// A group of buffers given one request at a time.
fn provide(ring: &Ring, memory: &mut [u8], size: usize, group: u16, first: u64) {
    let count = memory.len() / size;
    let provide = Sqe {
        fd: count as i32,
        buf_index: group,
        ..Sqe::new(Op::PROVIDE_BUFFERS, 77)
            .at(memory.as_mut_ptr() as u64, size as u32)
            .off(first)
    };
    expect(ring.run(provide), 0, "provide buffers");
}

fn until_told(flags: u32) {
    let ring = &Ring::with(32, flags);
    let (mut client, server) = pair();
    let mut memory = vec![0u8; 64 * 4];
    provide(ring, &mut memory, 64, 3, 10);
    let receive = Sqe::new(Op::RECV, 1)
        .on(&server)
        .ioprio(RECV_MULTISHOT)
        .select(3);
    ring.start(&[receive]);
    let mut taken = Vec::new();
    for text in ["one", "two", "three"] {
        must(client.write_all(text.as_bytes()), "write");
        let cqe = ring.wait();
        expect(cqe.res as usize, text.len(), "its length");
        expect(cqe.has_more(), true, "and more will come");
        let id = cqe.buffer().unwrap_or(0);
        let at = usize::from(id - 10) * 64;
        let got = &std::hint::black_box(&memory)[at..at + text.len()];
        expect(got, text.as_bytes(), "the text in its buffer");
        taken.push(id);
    }
    taken.sort();
    taken.dedup();
    expect(taken.len(), 3, "a buffer each");
    must(client.write_all(b"four"), "write");
    expect(ring.wait().has_more(), true, "the last buffer");
    ring.expect_none("nothing to put into another");
    must(client.write_all(b"five"), "write");
    let cqe = ring.wait();
    let got = (cqe.res, cqe.flags);
    expect(got, (-ENOBUFS, 0), "no buffer is left");
    provide(ring, &mut memory, 64, 3, 10);
    ring.start(&[receive]);
    expect(ring.wait().res, 4, "what waited");
    drop(client);
    let cqe = ring.wait();
    expect((cqe.res, cqe.flags & 3), (0, 0), "the end");

    let mut single = [0u8; 4];
    let wrong = recv(1, &server, &mut single).ioprio(RECV_MULTISHOT);
    expect(ring.run(wrong), -EINVAL, "many, without buffers");
    let empty = Sqe::new(Op::RECV, 1).on(&server).select(99);
    expect(ring.run(empty), -ENOBUFS, "no such group");
    let remove = Sqe {
        buf_index: 3,
        ..Sqe::new(Op::REMOVE_BUFFERS, 1).fd(100)
    };
    expect(ring.run(remove), 3, "remove what is left");
    expect(ring.run(remove), 0, "none is left");
}

/// `recvmsg` until told to stop, with a head in each buffer.
fn messages_until_told(flags: u32) {
    let ring = &Ring::with(32, flags);
    let a = must(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)), "bind");
    let b = must(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)), "bind");
    must(a.connect(b.local_addr().unwrap()), "connect");
    let mut memory = vec![0u8; 128 * 3];
    provide(ring, &mut memory, 128, 4, 0);
    let mut header = MsgHdr::new(std::ptr::null_mut(), None);
    header.iovlen = 0;
    header.namelen = 16;
    let receive = Sqe::new(Op::RECVMSG, 1)
        .on(&b)
        .ioprio(RECV_MULTISHOT)
        .at(&raw const header as u64, 1)
        .select(4);
    ring.start(&[receive]);
    for text in ["first", "second"] {
        must(a.send(text.as_bytes()), "send");
        let cqe = ring.wait();
        expect(cqe.has_more(), true, "and more will come");
        let at = usize::from(cqe.buffer().unwrap_or(0)) * 128;
        let buffer = &std::hint::black_box(&memory)[at..at + 128];
        let word = |at: usize| u32::from_ne_bytes(buffer[at..at + 4].try_into().unwrap());
        let head = [word(0), word(4), word(8), word(12)];
        expect(head, [16, 0, text.len() as u32, 0], "the head");
        expect(cqe.res as usize, 16 + 16 + text.len(), "head and all");
        expect(&buffer[32..32 + text.len()], text.as_bytes(), "the text");
        expect(buffer[16], net::AF_INET as u8, "who sent it");
    }
    ring.start(&[Sqe::new(Op::ASYNC_CANCEL, 2).at(1, 0)]);
    let mut seen = ring.collect(2);
    seen.sort_by_key(|cqe| cqe.user_data);
    expect(seen[0].res, -ECANCELED, "no more");
    let remove = Sqe {
        buf_index: 4,
        ..Sqe::new(Op::REMOVE_BUFFERS, 1).fd(100)
    };
    expect(ring.run(remove), 1, "remove what is left");
}

/// Splits completions of a send without a copy into its result and the notice
/// that its buffer is free.
fn zero_copy(flags: u32) {
    let ring = &Ring::with(32, flags);
    let (mut client, server) = pair();
    let text = vec![9u8; 5000];
    let send = Sqe::new(Op::SEND_ZC, 1).on(&server).from(&text);
    let ends = |seen: Vec<Cqe>| -> Vec<(i32, u32)> {
        seen.iter().map(|cqe| (cqe.res, cqe.flags)).collect()
    };
    ring.start(&[send]);
    let seen = ends(ring.collect(2));
    expect(seen, vec![(5000, cqe::MORE), (0, cqe::NOTIF)], "a send");
    let mut back = vec![0u8; 5000];
    must(client.read_exact(&mut back), "read it");
    expect(back == text, true, "what came");
    ring.start(&[send.ioprio(REPORT_USAGE)]);
    let seen = ring.collect(2);
    let is_notice = seen[1].flags == cqe::NOTIF && seen[1].res & 0x7fff_ffff == 0;
    expect(is_notice, true, "whether it was copied");
    must(client.read_exact(&mut back), "read it");
    let mut part = Iovec {
        base: text.as_ptr() as *mut _,
        len: 100,
    };
    let header = MsgHdr::new(&mut part, None);
    let message = Sqe::new(Op::SENDMSG_ZC, 1)
        .on(&server)
        .at(&raw const header as u64, 1);
    ring.start(&[message]);
    let seen = ends(ring.collect(2));
    expect(seen, vec![(100, cqe::MORE), (0, cqe::NOTIF)], "a message");
    let buffers = [cases::uring::Vector::of(&text)];
    must(
        ring.register_all(register::BUFFERS, &buffers),
        "register a buffer",
    );
    let fixed = send.ioprio(FIXED_BUF);
    ring.start(&[fixed]);
    let seen = ends(ring.collect(2));
    expect(
        seen,
        vec![(5000, cqe::MORE), (0, cqe::NOTIF)],
        "a fixed one",
    );
    must(
        ring.register(register::UNREGISTER_BUFFERS, 0, 0),
        "unregister it",
    );
    // A failure may be followed by a notice too.
    for wrong in [send.ioprio(1 << 9), send.with(sqe::CQE_SKIP_SUCCESS)] {
        let cqe = ring.complete(wrong);
        expect(cqe.res, -EINVAL, "what it cannot be asked");
        if cqe.has_more() {
            expect(ring.wait().flags, cqe::NOTIF, "the notice");
        }
    }
}

/// A ring going over a unix socket takes part in a cycle of references, so
/// none may.
fn passed() {
    let ring = Ring::new(4);
    let (a, _b) = must(UnixStream::pair(), "socketpair");
    let mut control = [0u64; 3];
    control[0] = 20;
    control[1] = 1 | 1 << 32;
    control[2] = ring.as_raw_fd() as u64;
    let text = *b"x";
    let mut part = Iovec {
        base: text.as_ptr() as *mut _,
        len: 1,
    };
    let mut header = MsgHdr::new(&mut part, None);
    header.control = control.as_mut_ptr().cast();
    header.controllen = 24;
    // SAFETY: the header and all that it points to live here.
    let sent = unsafe { sendmsg(a.as_raw_fd(), &header, 0) };
    let error = cases::sys::errno();
    expect((sent, error), (-1, EINVAL), "send a ring");
}

extern "C" {
    fn sendmsg(fd: i32, header: *const MsgHdr, flags: i32) -> isize;
}

fn main() {
    cases::sys::set_handler(cases::sys::SIGPIPE, cases::sys::SIG_IGN, 0);
    for flags in [0, setup::SINGLE_ISSUER | setup::DEFER_TASKRUN] {
        connection(flags);
        waits(flags);
        messages(flags);
        accepts(flags);
        until_told(flags);
        messages_until_told(flags);
        zero_copy(flags);
    }
    more_to_accept();
    commands();
    passed();
}
