//! `SO_ATTACH_BPF`: a loaded program decides how much of each packet a socket
//! gets. It sees the length, the kind, the ethertype and the interface of a
//! packet, loads its bytes, has five words for itself, and may write to maps.
//! And filters of either sort on UNIX sockets, which take whole messages; a
//! stream has none.

use std::ffi::c_int;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use cases::identity::expect;
use cases::ip_bpf::{element, instruction as i, load_for, map, ARRAY, EXIT};
use cases::net::*;
use cases::packet::*;
use cases::raw::{EACCES, EBADF, EINVAL, ENOENT, EPERM};
use cases::unix::{pair, SOCK_SEQPACKET};

const EFAULT: i64 = 14;

const SO_LOCK_FILTER: c_int = 44;
const SO_ATTACH_BPF: c_int = 50;
const FILTER: u32 = 1;
const SKB: u32 = 8;
const LOOKUP: u64 = 1;

type Code = Vec<[u8; 8]>;

fn main() {
    refusals();
    seen();
    missing();
    counted();
    local();
}

/// `r0 = value`
fn give(value: i32) -> [u8; 8] {
    i(0xb7, 0, 0, 0, value)
}

fn owned(fd: Result<i32, i32>, what: &str) -> OwnedFd {
    let fd = fd.unwrap_or_else(|error| panic!("{what}: error {error}"));
    // SAFETY: the call returned a new descriptor.
    unsafe { OwnedFd::from_raw_fd(fd) }
}

fn program(code: &[[u8; 8]]) -> OwnedFd {
    owned(load_for(FILTER, 0, code), "BPF_PROG_LOAD")
}

fn attach_loaded(socket: &OwnedFd, program: c_int) -> std::io::Result<()> {
    set_int(socket, SOL_SOCKET, SO_ATTACH_BPF, program)
}

/// Has `code` filter for `socket`, which alone keeps it.
fn filter(socket: &OwnedFd, code: &[[u8; 8]]) {
    must(
        attach_loaded(socket, program(code).as_raw_fd()),
        "SO_ATTACH_BPF",
    );
}

fn detach(fd: &OwnedFd) -> std::io::Result<()> {
    set_int(fd, SOL_SOCKET, SO_DETACH_FILTER, 0)
}

/// What `fd` has received.
fn next(fd: &OwnedFd) -> Option<Vec<u8>> {
    if must(poll_one(fd, POLLIN, 0), "poll") == 0 {
        return None;
    }
    let mut buf = [0; 2048];
    let n = must(recv(fd, &mut buf, MSG_DONTWAIT), "recv");
    Some(buf[..n].to_vec())
}

/// Two sockets of UDP, the first of which sends to the second.
fn datagrams(address: &str) -> (OwnedFd, OwnedFd, u16) {
    let address: SocketAddr = address.parse().expect("an address");
    let end = || {
        let family = if address.is_ipv6() { AF_INET6 } else { AF_INET };
        let fd = must(socket(family, SOCK_DGRAM), "socket");
        must(bind(&fd, address), "bind");
        fd
    };
    let (sender, receiver) = (end(), end());
    let to = must(local_addr(&receiver), "getsockname");
    must(connect(&sender, to), "connect");
    (sender, receiver, to.port())
}

fn put(socket: &OwnedFd, data: &[u8]) {
    expect(
        must(send(socket, data, 0), "send"),
        data.len(),
        "bytes sent",
    );
}

fn refusals() {
    let (_, socket, _) = datagrams("127.0.0.1:0");
    let good = program(&[give(-1), EXIT]);
    let skb = owned(load_for(SKB, 0, &[give(1), EXIT]), "another program");
    let fd = good.as_raw_fd();
    for (program, error) in [
        (-1, EBADF),
        (socket.as_raw_fd(), EINVAL),
        (skb.as_raw_fd(), EINVAL),
    ] {
        must_fail(attach_loaded(&socket, program), error, "a wrong program");
    }
    let long = set_opt(&socket, SOL_SOCKET, SO_ATTACH_BPF, &[fd, 0]);
    must_fail(long, EINVAL, "an option of eight bytes");
    must_fail(detach(&socket), ENOENT, "detaching nothing");
    must(attach_loaded(&socket, fd), "SO_ATTACH_BPF");
    let (mut length, mut value) = (8u32, [0u8; 64]);
    // SAFETY: the value has room for eight instructions.
    let read = unsafe {
        raw::getsockopt(
            socket.as_raw_fd(),
            SOL_SOCKET,
            SO_ATTACH_FILTER,
            value.as_mut_ptr().cast(),
            &mut length,
        )
    };
    let error = std::io::Error::last_os_error().raw_os_error();
    expect(
        (read, error),
        (-1, Some(EACCES)),
        "reading a loaded program",
    );
    // Each takes the other's place.
    must(attach(&socket, &[insn(RET_K, 0, 0, 9)]), "SO_ATTACH_FILTER");
    must(attach_loaded(&socket, fd), "SO_ATTACH_BPF");
    must(detach(&socket), "SO_DETACH_FILTER");
    must_fail(detach(&socket), ENOENT, "detaching twice");
    must(attach_loaded(&socket, fd), "SO_ATTACH_BPF");
    must(set_int(&socket, SOL_SOCKET, SO_LOCK_FILTER, 1), "a lock");
    must_fail(attach_loaded(&socket, fd), EPERM, "another program");
    must_fail(detach(&socket), EPERM, "detaching what is locked");

    let refused = |code: &[[u8; 8]]| load_for(FILTER, 0, code).err();
    // The end of the packet as a pointer, a store to its length, and a load
    // from it by another register than the sixth.
    let pointer = [i(0x61, 2, 1, 80, 0), give(0), EXIT];
    let store = [i(0x62, 1, 0, 0, 1), give(0), EXIT];
    let elsewhere = [i(0x28, 0, 0, 0, 0), EXIT];
    // Bytes that would lie past the end of the stack, none and fewer.
    let long = |length| {
        [
            i(0xb7, 2, 0, 0, 0),
            i(0xbf, 3, 10, 0, 0),
            i(0x07, 3, 0, 0, -4),
            i(0xb7, 4, 0, 0, length),
            i(0x85, 0, 0, 0, 26),
            EXIT,
        ]
    };
    expect(
        [&pointer[..], &store, &elsewhere].map(refused),
        [Some(EACCES); 3],
        "programs that reach too far",
    );
    expect(
        [8, 0, -1].map(|length| refused(&long(length))),
        [Some(EINVAL), Some(EACCES), Some(EACCES)],
        "programs that ask for too many bytes",
    );
}

/// `r0 = helper 26(packet, offset, end of the stack - 16, length)`
fn load_bytes(offset: i32, length: i32) -> [[u8; 8]; 6] {
    [
        i(0xbf, 1, 6, 0, 0),
        i(0xb7, 2, 0, 0, offset),
        i(0xbf, 3, 10, 0, 0),
        i(0x07, 3, 0, 0, -16),
        i(0xb7, 4, 0, 0, length),
        i(0x85, 0, 0, 0, 26),
    ]
}

/// A program that puts what each of `steps` leaves in register 0 into an entry
/// of `into`, and keeps `keep` bytes. The packet is in register 6.
fn noting(into: &OwnedFd, steps: &[Code], keep: i32) -> Code {
    let mut code = vec![i(0xbf, 6, 1, 0, 0)];
    for (at, step) in steps.iter().enumerate() {
        code.extend(step);
        code.extend([
            i(0xbf, 7, 0, 0, 0),
            i(0x62, 10, 0, -4, at as i32),
            i(0xbf, 2, 10, 0, 0),
            i(0x07, 2, 0, 0, -4),
            i(0x18, 1, 1, 0, into.as_raw_fd()),
            [0; 8],
            i(0x85, 0, 0, 0, 1),
            i(0x15, 0, 0, 1, 0),
            i(0x7b, 0, 7, 0, 0),
        ]);
    }
    code.extend([give(keep), EXIT]);
    code
}

fn noted(from: &OwnedFd, count: u32) -> Vec<i64> {
    let entry = |at| element(LOOKUP, from.as_raw_fd(), &[at], 0, 0);
    (0..count)
        .map(|at| entry(at).expect("an entry") as i64)
        .collect()
}

fn seen() {
    let lo = i64::from(if_index("lo"));
    for (address, ethertype) in [("127.0.0.1:0", 0x0800u16), ("[::1]:0", 0x86dd)] {
        let (sender, receiver, port) = datagrams(address);
        let field = |offset| vec![i(0x61, 0, 6, offset, 0)];
        let on_stack = |code| vec![i(code, 0, 10, -16, 0)];
        let steps = [
            field(0),
            field(4),
            field(16),
            field(20),
            field(40),
            // The port in the header, and a byte behind it.
            vec![i(0x28, 0, 0, 0, 2)],
            vec![i(0xb7, 8, 0, 0, 1), i(0x50, 0, 8, 0, 8)],
            vec![i(0x20, 0, 0, 0, 8)],
            load_bytes(8, 4).to_vec(),
            on_stack(0x61),
            // More than there is, which leaves zeros.
            load_bytes(8, 8).to_vec(),
            on_stack(0x79),
            vec![i(0x62, 6, 0, 52, 77), i(0x61, 0, 6, 52, 0)],
            field(56),
        ];
        let want = [
            13,
            PACKET_HOST.into(),
            ethertype.to_be().into(),
            0,
            lo,
            port.into(),
            b'e'.into(),
            u32::from_be_bytes(*b"hell").into(),
            0,
            u32::from_ne_bytes(*b"hell").into(),
            -EFAULT,
            0,
            77,
            0,
        ];
        let notes = owned(map(ARRAY, 4, want.len() as u32), "an array");
        filter(&receiver, &noting(&notes, &steps, 8 + 3));
        // The second finds its own words empty again.
        for _ in 0..2 {
            put(&sender, b"hello");
            expect(
                noted(&notes, want.len() as u32),
                want.to_vec(),
                "what it saw",
            );
            expect(next(&receiver), Some(b"hel".to_vec()), "what is left");
        }
    }
}

/// A load of what a packet does not have ends the program, which keeps
/// nothing then.
fn missing() {
    let (sender, receiver, _) = datagrams("127.0.0.1:0");
    let notes = owned(map(ARRAY, 4, 2), "an array");
    let steps = [vec![give(5)], vec![i(0x30, 0, 0, 0, 8 + 5)]];
    filter(&receiver, &noting(&notes, &steps, -1));
    put(&sender, b"hello");
    expect(next(&receiver), None, "a datagram that is too short");
    expect(noted(&notes, 2), vec![5, 0], "how far the program came");
    put(&sender, b"hello!");
    expect(next(&receiver), Some(b"hello!".to_vec()), "a longer one");
    expect(noted(&notes, 2), vec![5, b'!'.into()], "its last byte");
}

/// Counts the frames of a packet socket by the protocol in their IP header, as
/// the example in the documentation of Linux does.
fn counted() {
    let counts = owned(map(ARRAY, 4, 256), "an array");
    let code = [
        i(0xbf, 6, 1, 0, 0),
        i(0x30, 0, 0, 0, ETH_HEADER as i32 + 9),
        i(0x63, 10, 0, -4, 0),
        i(0xbf, 2, 10, 0, 0),
        i(0x07, 2, 0, 0, -4),
        i(0x18, 1, 1, 0, counts.as_raw_fd()),
        [0; 8],
        i(0x85, 0, 0, 0, 1),
        i(0x15, 0, 0, 2, 0),
        i(0xb7, 1, 0, 0, 1),
        i(0xdb, 0, 1, 0, 0),
        give(0),
        EXIT,
    ];
    let watcher = must(socket_of(AF_PACKET, SOCK_RAW, 0), "socket(AF_PACKET)");
    filter(&watcher, &code);
    bind_to(&watcher, ETH_P_IP, if_index("lo"));
    let count = |protocol| element(LOOKUP, counts.as_raw_fd(), &[protocol], 0, 0);
    let before = count(17).expect("a count");
    let (sender, _receiver, _) = datagrams("127.0.0.1:0");
    for _ in 0..3 {
        put(&sender, b"hello");
    }
    let after = count(17).expect("a count");
    // Another test may send some at the same time.
    expect(after >= before + 3, true, "the datagrams that it counted");
    expect(next(&watcher), None, "a frame that it dropped");
}

fn local() {
    let keep = |count: i32| [insn(RET_K, 0, 0, count as u32)];
    for kind in [SOCK_DGRAM, SOCK_SEQPACKET, SOCK_STREAM] {
        let is_filtered = kind != SOCK_STREAM;
        let [sender, receiver] = pair(kind);
        for count in [0, 3, 100] {
            for is_loaded in [false, true] {
                match is_loaded {
                    true => filter(&receiver, &[give(count), EXIT]),
                    false => must(attach(&receiver, &keep(count)), "SO_ATTACH_FILTER"),
                }
                put(&sender, b"hello");
                let left = match (is_filtered, count) {
                    (true, 0) => None,
                    (true, 3) => Some(b"hel".to_vec()),
                    _ => Some(b"hello".to_vec()),
                };
                let what = format!("kind {kind}, {count} bytes, loaded: {is_loaded}");
                expect(next(&receiver), left, &what);
            }
        }
        // It is only about what comes in.
        filter(&receiver, &[give(0), EXIT]);
        put(&receiver, b"back");
        expect(next(&sender), Some(b"back".to_vec()), "the other way");
        must(detach(&receiver), "SO_DETACH_FILTER");
        put(&sender, b"hello");
        expect(next(&receiver), Some(b"hello".to_vec()), "without a filter");
    }
    // The length and the bytes of a message are all that there is of it.
    let [sender, receiver] = pair(SOCK_DGRAM);
    let field = |offset| vec![i(0x61, 0, 6, offset, 0)];
    let steps = [
        field(0),
        field(4),
        field(16),
        field(40),
        vec![i(0x30, 0, 0, 0, 1)],
    ];
    let notes = owned(map(ARRAY, 4, 5), "an array");
    filter(&receiver, &noting(&notes, &steps, -1));
    put(&sender, b"hello");
    expect(noted(&notes, 5), vec![5, 0, 0, 0, b'e'.into()], "a message");
}
