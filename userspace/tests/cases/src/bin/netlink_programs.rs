//! Programs talk to each other over netlink: to a group, which may lose
//! messages, and to a port, where a sender waits for room.

use std::os::fd::OwnedFd;
use std::thread;
use std::time::{Duration, Instant};

use cases::identity::{become_user, expect, isolated, must};
use cases::net::{
    bind_raw, get_int, local_raw, poll_one, set_int, set_opt, socket_of, Timeval, AF_NETLINK,
    MSG_DONTWAIT, MSG_PEEK, POLLIN, SOCK_RAW, SOL_SOCKET, SO_RCVBUF, SO_SNDTIMEO,
};
use cases::netlink::*;
use cases::raw::{call, Sys, EAGAIN, EINVAL, EPERM};
use cases::ucred::Ucred;

const ECONNREFUSED: i32 = 111;
const ENOBUFS: i32 = 105;
const SOL_NETLINK: i32 = 270;
const NETLINK_ADD_MEMBERSHIP: i32 = 1;
const TWO: u32 = 1 << 1;
const FIVE: u32 = 1 << 4;

fn port(socket: &OwnedFd) -> u32 {
    let address: SockaddrNl = must(local_raw(socket), "an address");
    address.pid
}

fn user(groups: u32) -> OwnedFd {
    open_of(NETLINK_USERSOCK, groups)
}

fn quiet(socket: &OwnedFd, what: &str) {
    expect(must(poll_one(socket, POLLIN, 0), what), 0, what);
}

fn connect(socket: &OwnedFd, port: u32, groups: u32) -> Result<u64, i32> {
    use std::os::fd::AsRawFd;
    let address = SockaddrNl {
        family: AF_NETLINK as u16,
        pid: port,
        groups,
        ..Default::default()
    };
    let at = (&raw const address) as u64;
    call(Sys::connect, [socket.as_raw_fd() as u64, at, 12])
}

/// What `socket` hears next: which port sent it to which group, and what.
fn next(socket: &OwnedFd) -> (u32, u32, Vec<u8>) {
    let told = must(hear(socket, 0), "a message");
    (told.from.pid, told.from.groups, told.data)
}

fn groups() {
    let [one, two, other] = [TWO | FIVE, TWO, FIVE].map(user);
    let sender = user(TWO);
    let own = port(&sender);
    ask_for_senders(&two);
    // It goes to the kernel as well, which has no part in the protocol.
    let sent = tell(&sender, Some((0, TWO)), b"to two", 0);
    expect(sent, Err(ECONNREFUSED), "a group and the kernel");
    expect(next(&one), (own, TWO, b"to two".into()), "one of the group");
    let told = must(hear(&two, 0), "a message");
    let root = Ucred {
        pid: std::process::id() as i32,
        uid: 0,
        gid: 0,
    };
    expect(told.sender, Some(root), "the sender");
    for (socket, what) in [
        (&one, "once"),
        (&other, "another group"),
        (&sender, "itself"),
    ] {
        quiet(socket, what);
    }
    // An address with several groups means the first.
    let _ = tell(&sender, Some((0, TWO | FIVE)), b"to both", 0);
    expect(next(&one), (own, TWO, b"to both".into()), "the first group");
    expect(next(&two).2, b"to both".into(), "the first group");
    quiet(&one, "once for both");
    quiet(&other, "the second group");
    // To a port and a group: the one with the port hears of it as of the
    // others, but once.
    let sent = tell(&sender, Some((port(&one), TWO)), b"and one", 0);
    expect(sent, Ok(()), "a port and a group");
    expect(next(&one), (own, TWO, b"and one".into()), "the port");
    quiet(&one, "the port in the group");
    expect(next(&two).2, b"and one".into(), "the group");
    // A socket joins a group by number too.
    must(
        set_int(&other, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, 2),
        "a group more",
    );
    let _ = tell(&sender, Some((0, TWO)), b"three", 0);
    expect(next(&other).2, b"three".into(), "a group joined later");
}

fn ports() {
    let (sender, receiver) = (user(0), user(0));
    let (own, to) = (port(&sender), port(&receiver));
    expect(tell(&sender, Some((to, 0)), b"hello", 0), Ok(()), "a port");
    let peeked = must(hear(&receiver, MSG_PEEK), "a look");
    expect(peeked.data, b"hello".into(), "a look");
    expect(next(&receiver), (own, 0, b"hello".into()), "a message");
    let nobody = tell(&sender, Some((to + 1000, 0)), b"x", 0);
    expect(nobody, Err(ECONNREFUSED), "a port of nobody");
    // Another protocol has ports of its own.
    let route = open(0);
    let elsewhere = tell(&route, Some((to, 0)), b"x", 0);
    if to != port(&route) {
        expect(elsewhere, Err(ECONNREFUSED), "a port of another protocol");
    }
    expect(connect(&sender, to, 0), Ok(0), "connect");
    expect(tell(&sender, None, b"again", 0), Ok(()), "a connected one");
    expect(next(&receiver).2, b"again".into(), "a message");
    // Who is connected hears only its peer.
    let third = user(0);
    expect(connect(&receiver, port(&third), 0), Ok(0), "connect");
    let refused = tell(&sender, Some((to, 0)), b"x", 0);
    expect(refused, Err(ECONNREFUSED), "not its peer");
    expect(tell(&third, Some((to, 0)), b"peer", 0), Ok(()), "its peer");
    expect(next(&receiver).2, b"peer".into(), "a message");
    expect(connect(&receiver, 0, 0), Ok(0), "connect to the kernel");
    let refused = tell(&third, Some((to, 0)), b"x", 0);
    expect(refused, Err(ECONNREFUSED), "not the kernel");
}

/// Sends to `to` until it has no room, and returns how many fit.
fn fill(sender: &OwnedFd, to: u32) -> usize {
    let mut count = 0;
    loop {
        match tell(sender, Some((to, 0)), &[7; 1000], MSG_DONTWAIT) {
            Ok(()) => count += 1,
            Err(err) => {
                expect(err, EAGAIN, "no room");
                return count;
            }
        }
    }
}

fn room() {
    let (sender, receiver) = (user(TWO), user(TWO));
    let to = port(&receiver);
    must(set_int(&receiver, SOL_SOCKET, SO_RCVBUF, 8192), "SO_RCVBUF");
    let fits = fill(&sender, to);
    expect((2..=20).contains(&fits), true, &format!("{fits} fit"));
    // It waits as long as it may.
    let wait = Timeval::of(Duration::from_millis(60));
    must(
        set_opt(&sender, SOL_SOCKET, SO_SNDTIMEO, &wait),
        "SO_SNDTIMEO",
    );
    let start = Instant::now();
    let late = tell(&sender, Some((to, 0)), b"late", 0);
    expect(late, Err(EAGAIN), "no room in time");
    let took = start.elapsed();
    expect(
        took >= Duration::from_millis(50),
        true,
        "how long it waited",
    );
    must(
        set_opt(&sender, SOL_SOCKET, SO_SNDTIMEO, &Timeval::default()),
        "SO_SNDTIMEO",
    );
    // A receive lets a sender go on.
    thread::scope(|scope| {
        let waits = scope.spawn(|| tell(&sender, Some((to, 0)), b"waited", 0));
        thread::sleep(Duration::from_millis(30));
        expect(waits.is_finished(), false, "a sender without room");
        let mut heard = 0;
        while next(&receiver).2 != b"waited" {
            heard += 1;
        }
        expect(heard, fits, "what came before");
        expect(waits.join().ok(), Some(Ok(())), "a sender with room");
    });
    // To a group it is lost, which who reads hears of.
    expect(fill(&sender, to), fits, "what fits again");
    let _ = tell(&sender, Some((0, TWO)), b"lost", 0);
    let error = hear(&receiver, 0).map(|told| told.data);
    expect(error, Err(ENOBUFS), "a message lost");
    for _ in 0..fits {
        expect(next(&receiver).2.len(), 1000, "what came before");
    }
    quiet(&receiver, "the lost one");
    // The end of the receiver is the end of the wait.
    fill(&sender, to);
    thread::scope(|scope| {
        let waits = scope.spawn(|| tell(&sender, Some((to, 0)), b"never", 0));
        thread::sleep(Duration::from_millis(30));
        drop(receiver);
        let end = waits.join().ok();
        expect(end, Some(Err(ECONNREFUSED)), "a sender to nobody");
    });
}

/// But for the protocol of programs alone, they talk where they administer
/// the network.
fn privileges() {
    let receiver = open_of(NETLINK_KOBJECT_UEVENT, TWO);
    let free = user(TWO);
    let (to, to_free) = (port(&receiver), port(&free));
    let sender = open_of(NETLINK_KOBJECT_UEVENT, 0);
    // What no request starts with, the kernel passes over.
    let sent = tell(&sender, Some((0, TWO)), b"libudev\0 and more", 0);
    expect(sent, Ok(()), "a group of devices' events");
    let heard = next(&receiver);
    let wanted = (port(&sender), TWO, b"libudev\0 and more".into());
    expect(heard, wanted, "a program's event");
    expect(tell(&sender, Some((to, 0)), b"you", 0), Ok(()), "a port");
    expect(next(&receiver).1, 0, "a message to a port");
    isolated(|| {
        become_user(1000, 100, &[]);
        let own = open_of(NETLINK_KOBJECT_UEVENT, 0);
        for (to, what) in [((to, 0), "a port"), ((0, TWO), "a group")] {
            expect(tell(&own, Some(to), b"x", 0), Err(EPERM), what);
            expect(connect(&own, to.0, to.1), Err(EPERM), what);
        }
        expect(tell(&own, Some((0, 0)), b"x", 0), Ok(()), "the kernel");
        let own = user(0);
        ask_for_senders(&free);
        expect(tell(&own, Some((to_free, 0)), b"x", 0), Ok(()), "a user");
        let told = must(hear(&free, 0), "a message");
        let sender = told.sender.map(|sender| (sender.uid, sender.gid));
        expect(sender, Some((1000, 100)), "a user");
    });
}

fn options() {
    let socket = must(
        socket_of(AF_NETLINK, SOCK_RAW, NETLINK_USERSOCK),
        "a socket",
    );
    let groups = |wanted| set_int(&socket, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, wanted);
    let code = |result: std::io::Result<()>| result.map_err(|err| err.raw_os_error().unwrap_or(0));
    expect(code(groups(32)), Ok(()), "the last group");
    expect(code(groups(0)), Err(EINVAL), "no group");
    expect(code(groups(33)), Err(EINVAL), "a group too many");
    let address = SockaddrNl {
        family: AF_NETLINK as u16,
        pid: 77,
        groups: 0,
        ..Default::default()
    };
    must(bind_raw(&socket, &address), "a port");
    expect(port(&socket), 77, "the port");
    const SO_PROTOCOL: i32 = 38;
    let protocol = must(get_int(&socket, SOL_SOCKET, SO_PROTOCOL), "SO_PROTOCOL");
    expect(protocol, NETLINK_USERSOCK, "its protocol");
}

fn main() {
    groups();
    ports();
    room();
    privileges();
    options();
}
