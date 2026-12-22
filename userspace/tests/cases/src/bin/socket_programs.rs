//! Control group programs that see sockets made, bound, connected, sent from
//! and closed: which are taken, how links hold them, and what they change.

use std::{
    fs::File,
    io,
    net::{SocketAddr, TcpListener, TcpStream, UdpSocket},
    os::fd::AsRawFd,
};

use cases::groups::{spawn_in, Group};
use cases::identity::{become_user, expect, isolated, must};
use cases::ip_bpf::{instruction as i, *};
use cases::net::{socket_of, AF_INET, AF_INET6, SOCK_RAW};
use cases::raw::*;
use cases::supervise::{close, until};
use cases::sys;

const FILTER: u32 = 1;
const PACKET: u32 = 8;
const SOCKET: u32 = 9;
const ADDRESS: u32 = 18;

const CREATE: u32 = 2;
const RELEASE: u32 = 34;
const BIND4: u32 = 8;
const BIND6: u32 = 9;
const CONNECT4: u32 = 10;
const CONNECT6: u32 = 11;
const SEND4: u32 = 14;
const SEND6: u32 = 15;

const ATTACH: u64 = 8;
const DETACH: u64 = 9;
const FREEZE: u64 = 22;
const LINK_CREATE: u64 = 28;
const LINK_UPDATE: u64 = 29;
const LINK_BY_ID: u64 = 30;
const LINK_DETACH: u64 = 34;

const HASH: u32 = 1;
const NOT_BY_PROGRAMS: u32 = 1 << 7;
const ECONNREFUSED: i32 = 111;
const ENOLINK: i32 = 67;

fn main() {
    maps();
    refused();
    made();
    closed();
    bound();
    connected();
    sent();
    together();
    linked();
}

/// `r0 = value`
fn give(value: i32) -> [u8; 8] {
    i(0xb7, 0, 0, 0, value)
}

/// `*(u32 *)(context + offset) = value`
fn set(offset: i16, value: u32) -> [u8; 8] {
    i(0x62, 1, 0, offset, value as i32)
}

/// A port as contexts have it.
fn port(port: u16) -> u32 {
    port.to_be().into()
}

fn ip(bytes: [u8; 4]) -> u32 {
    u32::from_ne_bytes(bytes)
}

fn program(hook: u32, code: &[[u8; 8]]) -> i32 {
    let kind = match hook {
        CREATE | RELEASE => SOCKET,
        _ => ADDRESS,
    };
    must(load_for(kind, hook, code), "BPF_PROG_LOAD")
}

/// What `test` gives in `group`: 0 or an error.
fn within(group: &Group, test: impl Fn() -> io::Result<()>) -> i32 {
    let child = spawn_in(group, || match test() {
        Ok(()) => 0,
        Err(error) => error.raw_os_error().unwrap_or(255),
    });
    sys::wait(child) >> 8
}

fn holds(what: bool) -> io::Result<()> {
    match what {
        true => Ok(()),
        false => Err(io::Error::from_raw_os_error(254)),
    }
}

/// Runs `test` in a group whose sockets `code` sees at `hook`.
fn with(hook: u32, code: &[[u8; 8]], test: impl FnOnce(&Group)) {
    let group = Group::new("socket-program", "");
    let dir = group.open();
    let fd = program(hook, code);
    must(change(ATTACH, &dir, fd, hook, MULTI), "attach");
    test(&group);
    must(change(DETACH, &dir, fd, hook, 0), "detach");
    close(fd);
}

fn maps() {
    let hash = must(map(HASH, 12, 2), "a hash map");
    expect(info(hash)[0], HASH, "its type");
    let at = |key: u32| [key, 0, 9];
    let step = |command, key, value, flags| element(command, hash, &at(key), value, flags);
    expect(element(4, hash, &[], 0, 0), Err(ENOENT), "a key of none");
    expect(step(1, 1, 0, 0), Err(ENOENT), "what is not there");
    expect(step(2, 1, 5, 2), Err(ENOENT), "to replace nothing");
    expect(step(2, 1, 5, 1), Ok(5), "a new entry");
    expect(step(2, 1, 6, 1), Err(EEXIST), "a new entry again");
    expect(step(2, 1, 6, 2), Ok(6), "another value");
    expect(step(2, 2, 7, 0), Ok(7), "a second entry");
    expect(step(2, 3, 8, 0), Err(E2BIG), "a third of two");
    expect(step(1, 1, 0, 0), Ok(6), "the first");
    let first = must(element(4, hash, &[], 0, 0), "the first key") as u32;
    let second = must(step(4, first, 0, 0), "the key after it") as u32;
    expect(first + second, 3, "both keys");
    expect(step(4, second, 0, 0), Err(ENOENT), "a key after the last");
    expect(step(3, 1, 0, 0).is_ok(), true, "to delete");
    expect(step(3, 1, 0, 0), Err(ENOENT), "to delete again");
    close(hash);

    let array = must(map_with(ARRAY, 4, 1, NOT_BY_PROGRAMS), "a constant");
    expect(element(2, array, &[0], 1, 0), Ok(1), "its value");
    let store = [
        i(0x18, 2, 2, 0, array),
        [0; 8],
        i(0x7a, 2, 0, 0, 3),
        give(1),
        EXIT,
    ];
    let written = load_for(SOCKET, CREATE, &store);
    expect(written, Err(EACCES), "a program that writes to it");
    let mut a = [0; 36];
    a[0] = array as u32;
    expect(bpf(FREEZE, &mut a), Ok(0), "to freeze it");
    expect(bpf(FREEZE, &mut a), Err(EPERM), "to freeze it again");
    expect(element(2, array, &[0], 2, 0), Err(EPERM), "to change it");
    expect(element(1, array, &[0], 0, 0), Ok(1), "to read it");
    close(array);
}

fn refused() {
    let pass = [give(1), EXIT];
    let wrong = |kind, hook, code: &[[u8; 8]], want, what: &str| {
        expect(load_for(kind, hook, code), Err(want), what);
    };
    wrong(ADDRESS, 0, &pass, EINVAL, "addresses at no hook");
    wrong(ADDRESS, CREATE, &pass, EINVAL, "addresses of a new socket");
    wrong(SOCKET, BIND4, &pass, EINVAL, "a socket at an address");
    let two = [give(2), EXIT];
    wrong(ADDRESS, CONNECT4, &two, EINVAL, "a result with no meaning");
    close(program(BIND4, &two));
    let write = [set(0, 2), give(1), EXIT];
    wrong(ADDRESS, BIND4, &write, EACCES, "to change the family");
    let write = [set(8, 2), give(1), EXIT];
    wrong(ADDRESS, BIND4, &write, EACCES, "an IPv6 address in IPv4");
    let write = [set(40, 2), give(1), EXIT];
    wrong(
        ADDRESS,
        CONNECT4,
        &write,
        EACCES,
        "the source of a connection",
    );
    let read = [i(0x61, 2, 1, 24, 0), give(1), EXIT];
    wrong(SOCKET, CREATE, &read, EACCES, "the address of a new socket");
    let filter = must(load_for(FILTER, 0, &pass), "a socket filter");
    close(filter);

    let group = Group::new("socket-refused", "");
    let dir = group.open();
    let bind = program(BIND4, &pass);
    expect(info(bind)[0], ADDRESS, "the type of a program");
    let other = change(ATTACH, &dir, bind, BIND6, MULTI);
    expect(other, Err(EINVAL), "a program at the wrong hook");
    let packets = change(ATTACH, &dir, bind, OUT, MULTI);
    expect(packets, Err(EINVAL), "a program that sees no packets");
    close(bind);
    isolated(|| {
        become_user(1000, 100, &[]);
        let loaded = load_for(ADDRESS, BIND4, &pass);
        expect(loaded, Err(EPERM), "to load without a capability");
    });
}

fn made() {
    // Only streams, and those with a mark and a priority.
    let code = [
        set(16, 77),
        set(20, 5),
        give(0),
        i(0x61, 2, 1, 8, 0),
        i(0x55, 2, 0, 1, 1),
        give(1),
        EXIT,
    ];
    with(CREATE, &code, |group| {
        let datagrams = within(group, || UdpSocket::bind("127.0.0.1:0").map(drop));
        expect(datagrams, EPERM, "a datagram socket");
        let raw = within(group, || socket_of(AF_INET, SOCK_RAW, 253).map(drop));
        expect(raw, EPERM, "a raw socket");
        let marked = within(group, || {
            let listener = TcpListener::bind("[::1]:0")?;
            let option = |name: u64| {
                let (mut value, mut size) = (0u32, 4u32);
                let to = [&raw mut value as u64, &raw mut size as u64];
                let fd = listener.as_raw_fd() as u64;
                must(call(Sys::getsockopt, [fd, 1, name, to[0], to[1]]), "option");
                value
            };
            // SO_MARK and SO_PRIORITY
            holds(option(36) == 77 && option(12) == 5)?;
            // The programs do not see a socket that `accept` makes.
            let client = TcpStream::connect(listener.local_addr()?)?;
            listener.accept().map(drop)?;
            drop(client);
            Ok(())
        });
        expect(marked, 0, "a stream");
    });
    with(CREATE, &[set(0, 1), give(1), EXIT], |group| {
        let out = within(group, || {
            let socket = UdpSocket::bind("0.0.0.0:0")?;
            let (mut name, mut size) = ([0u8; 16], 16u32);
            let to = [name.as_mut_ptr() as u64, &raw mut size as u64];
            // SO_BINDTODEVICE
            let args = [socket.as_raw_fd() as u64, 1, 25, to[0], to[1]];
            must(call(Sys::getsockopt, args), "SO_BINDTODEVICE");
            holds(name.starts_with(b"lo\0"))
        });
        expect(out, 0, "a socket of an interface");
    });
}

/// Counts in the only entry of `map` and gives `result`.
fn counting(map: i32, result: i32) -> [[u8; 8]; 6] {
    [
        i(0x18, 2, 2, 0, map),
        [0; 8],
        i(0xb7, 3, 0, 0, 1),
        i(0xdb, 2, 3, 0, 0),
        give(result),
        EXIT,
    ]
}

fn closed() {
    let count = must(map(ARRAY, 4, 1), "a map");
    let counted = || must(element(1, count, &[0], 0, 0), "the count");
    with(RELEASE, &counting(count, 1), |group| {
        let test = within(group, || {
            let socket = UdpSocket::bind("127.0.0.1:0")?;
            holds(counted() == 0)?;
            let same = socket.try_clone()?;
            drop(socket);
            holds(counted() == 0)?;
            drop(same);
            holds(counted() == 1)?;
            drop(socket_of(AF_INET6, SOCK_RAW, 253)?);
            holds(counted() == 2)?;
            drop(TcpListener::bind("[::1]:0")?);
            holds(counted() == 3)
        });
        expect(test, 0, "sockets that are closed");
    });
    close(count);
}

fn bound() {
    let to = [set(4, ip([127, 0, 0, 5])), set(24, port(81)), give(1), EXIT];
    with(BIND4, &to, |group| {
        let test = within(group, || {
            let socket = TcpListener::bind("0.0.0.0:4000")?;
            holds(socket.local_addr()? == "127.0.0.5:81".parse().unwrap())?;
            let other = UdpSocket::bind("[::1]:4000")?;
            holds(other.local_addr()?.port() == 4000)
        });
        expect(test, 0, "an address in place of another");
        let user = within(group, || {
            become_user(1000, 100, &[]);
            TcpListener::bind("0.0.0.0:4000").map(drop)
        });
        expect(user, EACCES, "a port that takes a capability");
    });
    with(BIND4, &[give(3), EXIT], |group| {
        let user = within(group, || {
            become_user(1000, 100, &[]);
            TcpListener::bind("127.0.0.1:81").map(drop)
        });
        expect(user, 0, "a port that the program grants");
    });
    let code = [set(20, port(1) << 16), give(1), EXIT];
    with(BIND6, &code, |group| {
        let test = within(group, || {
            let socket = UdpSocket::bind("[::]:4001")?;
            holds(socket.local_addr()? == "[::1]:4001".parse().unwrap())
        });
        expect(test, 0, "an IPv6 address in place of another");
    });
    with(BIND6, &[give(0), EXIT], |group| {
        let v6 = within(group, || UdpSocket::bind("[::1]:0").map(drop));
        expect(v6, EPERM, "an address that is refused");
        let v4 = within(group, || UdpSocket::bind("127.0.0.1:0").map(drop));
        expect(v4, 0, "one of the other family");
        // A port that the kernel chooses is no address to bind to.
        let to = UdpSocket::bind("[::1]:0").unwrap();
        let to = to.local_addr().unwrap();
        let chosen = within(group, || {
            let socket = socket_of(AF_INET6, 2, 0)?;
            cases::net::connect(&socket, to)
        });
        expect(chosen, 0, "a port of the kernel's choice");
    });
}

/// Fails with `errno` and refuses.
fn failing(errno: i32) -> [[u8; 8]; 4] {
    [
        i(0xb7, 1, 0, 0, -errno),
        i(0x85, 0, 0, 0, 187),
        give(0),
        EXIT,
    ]
}

fn connected() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let real = listener.local_addr().unwrap();
    let to = [
        set(4, ip([127, 0, 0, 1])),
        set(24, port(real.port())),
        give(1),
        EXIT,
    ];
    let elsewhere: SocketAddr = "192.0.2.1:9".parse().unwrap();
    with(CONNECT4, &to, |group| {
        let test = within(group, || {
            let stream = TcpStream::connect(elsewhere)?;
            holds(stream.peer_addr()? == real)?;
            let socket = UdpSocket::bind("0.0.0.0:0")?;
            socket.connect(elsewhere)?;
            holds(socket.peer_addr()? == real)
        });
        expect(test, 0, "a connection to another address");
    });
    let listener = TcpListener::bind("[::1]:0").unwrap();
    let real = listener.local_addr().unwrap();
    let to = [
        set(8, 0),
        set(20, port(1) << 16),
        set(24, port(real.port())),
        give(1),
        EXIT,
    ];
    with(CONNECT6, &to, |group| {
        let test = within(group, || {
            let stream = TcpStream::connect("[2001:db8::1]:9")?;
            holds(stream.peer_addr()? == real)
        });
        expect(test, 0, "an IPv6 connection to another address");
    });
    with(CONNECT4, &failing(ECONNREFUSED), |group| {
        let test = within(group, || TcpStream::connect(real).map(drop));
        expect(test, 0, "a connection of the other family");
        let test = within(group, || TcpStream::connect(elsewhere).map(drop));
        expect(test, ECONNREFUSED, "the error of the program");
    });
}

fn sent() {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let real = server.local_addr().unwrap();
    let to = [
        set(4, ip([127, 0, 0, 1])),
        set(40, ip([127, 0, 0, 9])),
        set(24, port(real.port())),
        give(1),
        EXIT,
    ];
    with(SEND4, &to, |group| {
        let test = within(group, || {
            let socket = UdpSocket::bind("0.0.0.0:0")?;
            socket.send_to(b"one", "192.0.2.1:9").map(drop)
        });
        expect(test, 0, "a message to another address");
        let mut buf = [0; 8];
        let (size, from) = server.recv_from(&mut buf).unwrap();
        expect(&buf[..size], b"one", "the message");
        expect(from.ip(), [127, 0, 0, 9].into(), "its source");
    });
    with(SEND4, &[give(0), EXIT], |group| {
        let test = within(group, || {
            let socket = UdpSocket::bind("127.0.0.1:0")?;
            socket.send_to(b"two", real).map(drop)
        });
        expect(test, EPERM, "a message that is refused");
        let test = within(group, || {
            let socket = UdpSocket::bind("127.0.0.1:0")?;
            socket.connect(real)?;
            socket.send(b"three").map(drop)
        });
        expect(test, 0, "a message over a connection");
    });
    let server = UdpSocket::bind("[::1]:0").unwrap();
    let real = server.local_addr().unwrap();
    let to = [
        set(8, 0),
        set(20, port(1) << 16),
        set(24, port(real.port())),
        give(1),
        EXIT,
    ];
    with(SEND6, &to, |group| {
        let test = within(group, || {
            let socket = UdpSocket::bind("[::1]:0")?;
            socket.send_to(b"four", "[2001:db8::1]:9").map(drop)
        });
        expect(test, 0, "an IPv6 message to another address");
        let mut buf = [0; 8];
        expect(server.recv(&mut buf).unwrap(), 4, "its length");
    });
}

/// Groups below run their own programs and those above.
fn together() {
    let top = Group::new("socket-top", "");
    let below = top.below("below");
    let (dir, dir_below) = (top.open(), below.open());
    let count = must(map(ARRAY, 4, 1), "a map");
    let counter = program(BIND4, &counting(count, 1));
    let refuse = program(BIND4, &[give(0), EXIT]);
    let bind = |group| within(group, || UdpSocket::bind("127.0.0.1:0").map(drop));
    must(change(ATTACH, &dir, counter, BIND4, MULTI), "attach");
    must(change(ATTACH, &dir_below, refuse, BIND4, MULTI), "below");
    expect(query(&dir_below, BIND4).len(), 2, "those that run");
    expect(bind(&top), 0, "above");
    expect(bind(&below), EPERM, "below");
    // A refusal keeps no other from being run.
    expect(element(1, count, &[0], 0, 0), Ok(2), "the runs");
    must(change(DETACH, &dir_below, refuse, BIND4, 0), "detach");
    must(change(DETACH, &dir, counter, BIND4, 0), "detach");
    must(change(ATTACH, &dir, refuse, BIND4, 0), "alone");
    let more = change(ATTACH, &dir_below, counter, BIND4, 0);
    expect(more, Err(EPERM), "below one that is alone");
    must(change(DETACH, &dir, refuse, BIND4, 0), "detach");
    for fd in [count, counter, refuse] {
        close(fd);
    }
}

fn link(program: i32, group: &File, hook: u32) -> Result<i32, i32> {
    let mut a = [0; 36];
    a[..3].copy_from_slice(&[program as u32, group.as_raw_fd() as u32, hook]);
    bpf(LINK_CREATE, &mut a).map(|fd| fd as i32)
}

fn linked() {
    let group = Group::new("socket-links", "");
    let below = group.below("below");
    let dir = group.open();
    let refuse = program(BIND4, &[give(0), EXIT]);
    let pass = program(BIND4, &[give(1), EXIT]);
    let bind = || within(&below, || UdpSocket::bind("127.0.0.1:0").map(drop));

    expect(link(refuse, &dir, BIND6), Err(EINVAL), "the wrong hook");
    let first = must(link(refuse, &dir, BIND4), "BPF_LINK_CREATE");
    expect(bind(), EPERM, "with a link");
    expect(query(&dir, BIND4), vec![info(refuse)[1]], "its program");
    let gone = change(DETACH, &dir, refuse, BIND4, 0);
    expect(gone, Err(ENOENT), "to detach the program of a link");
    let about = info(first);
    expect(about[0], 3, "the type of the link");
    expect(about[2], info(refuse)[1], "the program of the link");
    expect(about[6], BIND4, "the hook of the link");

    let update = |to: i32, flags: u32, old: i32| {
        let mut a = [0; 36];
        a[..4].copy_from_slice(&[first as u32, to as u32, flags, old as u32]);
        bpf(LINK_UPDATE, &mut a)
    };
    expect(update(pass, 4, pass), Err(EPERM), "in place of another");
    expect(update(pass, 4, refuse), Ok(0), "in place of the first");
    expect(bind(), 0, "with the other program");

    // The same program may be there by several links and by itself.
    let second = must(link(refuse, &dir, BIND4), "a second link");
    let third = must(link(refuse, &dir, BIND4), "a third link");
    must(change(ATTACH, &dir, refuse, BIND4, MULTI), "attach");
    expect(query(&dir, BIND4).len(), 4, "all of them");
    must(change(DETACH, &dir, refuse, BIND4, 0), "detach");
    close(second);
    expect(bind(), EPERM, "with a link left");

    // The last descriptor of a link takes its program off.
    let mut a = [0; 36];
    a[0] = info(third)[1];
    let again = must(bpf(LINK_BY_ID, &mut a), "BPF_LINK_GET_FD_BY_ID") as i32;
    close(third);
    expect(bind(), EPERM, "with a descriptor left");
    close(again);
    expect(bind(), 0, "without");

    let mut a = [0; 36];
    a[0] = first as u32;
    expect(bpf(LINK_DETACH, &mut a), Ok(0), "BPF_LINK_DETACH");
    expect(query(&dir, BIND4).len(), 0, "none left");
    expect(update(refuse, 0, 0), Err(ENOLINK), "after that");
    close(first);

    // Packets have links too, and a removed group lets go of them.
    let deny = must(load_for(PACKET, 1, &[give(0), EXIT]), "for packets");
    let packets = must(link(deny, &below.open(), OUT), "a link for packets");
    let test = within(&below, || {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        socket.send_to(b"x", socket.local_addr()?).map(drop)
    });
    expect(test, EPERM, "a packet");
    below.remove();
    until("the link to lose its group", || {
        info(packets)[4..6] == [0, 0]
    });
    for fd in [packets, deny, refuse, pass] {
        close(fd);
    }
}
