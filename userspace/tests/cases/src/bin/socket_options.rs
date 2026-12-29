//! Linux socket options shared across families and TCP options whose
//! values and permitted writes depend on the state of the connection.
use cases::{
    ev::{EINVAL, ENOENT},
    identity::{become_user, expect, GROUP, USER},
    net::*,
    unix::AF_UNIX,
};
use std::{
    net::{TcpListener, TcpStream},
    os::fd::AsRawFd,
};

const SO_DONTROUTE: i32 = 5;
const SO_BROADCAST: i32 = 6;
const SO_OOBINLINE: i32 = 10;
const SO_NO_CHECK: i32 = 11;
const SO_PRIORITY: i32 = 12;
const SO_RCVLOWAT: i32 = 18;
const SO_BINDTODEVICE: i32 = 25;
const SO_BINDTOIFINDEX: i32 = 62;
const IP_TOS: i32 = 1;
const TCP_LINGER2: i32 = 8;
const TCP_WINDOW_CLAMP: i32 = 10;
const TCP_CONGESTION: i32 = 13;
const TCP_FASTOPEN: i32 = 23;

// Each row gives the write, its errno (zero for success) and the value
// left behind, including after a rejected write.
fn check(fd: &impl AsRawFd, level: i32, name: i32, initial: i32, rows: &[(i32, i32, i32)]) {
    let read = || get_int(fd, level, name).unwrap();
    assert_eq!(read(), initial, "initial {level}/{name}");
    for &(value, errno, expected) in rows {
        let error = set_int(fd, level, name, value)
            .err()
            .map_or(0, |e| e.raw_os_error().unwrap());
        let got = read();
        eprintln!("{level}/{name} set {value} errno {error} read {got}");
        assert_eq!(
            (error, got),
            (errno, expected),
            "{level}/{name} set {value}"
        );
    }
}

fn lengths(fd: &impl AsRawFd, level: i32, name: i32, size: usize) {
    let input = [1i32, 5, 99];
    let bytes = input.map(i32::to_ne_bytes).concat();
    assert_eq!(
        set_opt(fd, level, name, &[1u8; 3])
            .unwrap_err()
            .raw_os_error(),
        Some(22)
    );
    if size == 8 {
        assert_eq!(
            set_int(fd, level, name, 1).unwrap_err().raw_os_error(),
            Some(22)
        );
    }
    set_opt(fd, level, name, &input).unwrap();
    for room in [1, 3, 5, 12] {
        let mut output = [0xaa; 12];
        let mut length = room as u32;
        // SAFETY: output holds at least the requested number of bytes.
        let result = unsafe {
            raw::getsockopt(
                fd.as_raw_fd(),
                level,
                name,
                output.as_mut_ptr().cast(),
                &mut length,
            )
        };
        let copied = room.min(size);
        assert_eq!((result, length), (0, copied as u32));
        assert_eq!(&output[..copied], &bytes[..copied]);
        assert!(output[copied..].iter().all(|&b| b == 0xaa));
    }
}

fn general(fd: &impl AsRawFd, family: i32, kind: i32) {
    eprintln!("family {family} type {kind}");
    let option = |name, initial, rows: &[_]| check(fd, SOL_SOCKET, name, initial, rows);
    for name in [
        SO_REUSEADDR,
        SO_DONTROUTE,
        SO_BROADCAST,
        SO_KEEPALIVE,
        SO_OOBINLINE,
        SO_NO_CHECK,
    ] {
        option(name, 0, &[(1, 0, 1), (7, 0, 1), (0, 0, 0)]);
    }
    let internet = matches!(family, AF_INET | AF_INET6);
    if internet {
        option(SO_REUSEPORT, 0, &[(1, 0, 1), (0, 0, 0)]);
    } else {
        option(SO_REUSEPORT, 0, &[(1, 95, 0), (0, 0, 0)]);
    }
    set_opt(fd, SOL_SOCKET, SO_LINGER, &[1, 5]).unwrap();
    assert_eq!(
        get_opt::<[i32; 2]>(fd, SOL_SOCKET, SO_LINGER).unwrap(),
        [1, 5]
    );
    // Without an explicit receive buffer Linux caps a TCP low water
    // mark at half the machine-dependent autotuning limit.
    let maximum = if internet && kind == SOCK_STREAM {
        set_int(fd, SOL_SOCKET, SO_RCVBUF, 32768).unwrap();
        32768
    } else {
        i32::MAX
    };
    option(SO_RCVLOWAT, 1, &[(7, 0, 7), (0, 0, 1), (-1, 0, maximum)]);
    option(SO_PRIORITY, 0, &[(3, 0, 3), (6, 0, 6), (7, 1, 6)]);
    lengths(fd, SOL_SOCKET, SO_REUSEADDR, 4);
    lengths(fd, SOL_SOCKET, SO_LINGER, 8);
}

/// A socket of any family can be tied to an interface, once by anyone and
/// again by who may have raw sockets.
fn interface(fd: &impl AsRawFd, privileged: bool) {
    // What reading the name gives with so much room.
    let name = |room: usize| {
        let mut name = [0xaa_u8; 16];
        let mut length = room as u32;
        // SAFETY: `name` holds at least `room` bytes.
        let result = unsafe {
            raw::getsockopt(
                fd.as_raw_fd(),
                SOL_SOCKET,
                SO_BINDTODEVICE,
                name.as_mut_ptr().cast(),
                &mut length,
            )
        };
        match result {
            0 => Ok(name[..length as usize].to_vec()),
            _ => Err(std::io::Error::last_os_error().raw_os_error().unwrap()),
        }
    };
    let set = |name: &[u8]| {
        set_opt(fd, SOL_SOCKET, SO_BINDTODEVICE, name)
            .err()
            .map_or(0, |e| e.raw_os_error().unwrap())
    };
    let lo = if_index("lo");
    let bound = || get_int(fd, SOL_SOCKET, SO_BINDTOIFINDEX).unwrap();
    if !privileged {
        assert_eq!((bound(), name(0)), (0, Ok(vec![])));
        assert_eq!(set(b"none-such\0"), 19);
        assert_eq!(set(b"lo"), 0);
        assert_eq!((bound(), name(16)), (lo, Ok(b"lo\0".to_vec())));
        assert_eq!(name(15), Err(22));
        assert_eq!(set(b"lo"), 1);
        check(
            fd,
            SOL_SOCKET,
            SO_BINDTOIFINDEX,
            lo,
            &[(0, 1, lo), (-1, 1, lo)],
        );
        return;
    }
    // An index is taken without a look at whether there is one.
    let rows = [(lo, 0, lo), (-1, 22, lo), (9999, 0, 9999)];
    check(fd, SOL_SOCKET, SO_BINDTOIFINDEX, 0, &rows);
    assert_eq!(name(16), Err(19));
    assert_eq!((set(b"lo\0"), bound()), (0, lo));
    assert_eq!((set(b""), bound()), (0, 0));
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Idle,
    Listening,
    Connected,
}

fn tcp(fd: &impl AsRawFd, state: State) {
    eprintln!("TCP {state:?}");
    let option = |name, initial, rows: &[_]| check(fd, IPPROTO_TCP, name, initial, rows);
    if state == State::Connected {
        option(TCP_FASTOPEN, 0, &[(5, 22, 0), (0, 22, 0)]);
    } else {
        option(
            TCP_FASTOPEN,
            0,
            &[(5, 0, 5), (5000, 0, 4096), (-1, 22, 4096), (0, 0, 0)],
        );
    }
    option(
        TCP_LINGER2,
        60,
        &[(5, 0, 5), (125, 0, 120), (-1, 0, -1), (0, 0, 60)],
    );
    let reset = if state == State::Idle {
        (0, 0, 0)
    } else {
        (0, 22, 1152)
    };
    option(
        TCP_WINDOW_CLAMP,
        if state == State::Connected { 65536 } else { 0 },
        &[
            (5000, 0, 5000),
            (1, 0, 1152),
            (800, 0, 1152),
            reset,
            (-1, 0, 1152),
        ],
    );
    lengths(fd, IPPROTO_TCP, TCP_LINGER2, 4);
    let congestion = |name: &[u8]| {
        let set = set_opt(fd, IPPROTO_TCP, TCP_CONGESTION, name);
        set.map_err(|error| error.raw_os_error().unwrap())
    };
    for (name, outcome) in [
        (&b"reno"[..], Ok(())),
        (b"reno\0and more than sixteen", Ok(())),
        (b"ren", Err(ENOENT)),
        (b"nothing", Err(ENOENT)),
        (b"", Err(EINVAL)),
    ] {
        expect(congestion(name), outcome, "TCP_CONGESTION");
    }
    let name: [u8; 16] = get_opt(fd, IPPROTO_TCP, TCP_CONGESTION).unwrap();
    expect(
        &name,
        b"reno\0\0\0\0\0\0\0\0\0\0\0\0",
        "the congestion control",
    );
    // How a stream marks congestion is its own.
    let rows = [(0x12, 0, 0x10), (0xff, 0, 0xfc), (0, 0, 0)];
    check(fd, IPPROTO_IP, IP_TOS, 0, &rows);
}

fn main() {
    let sockets = [
        (AF_UNIX, SOCK_STREAM),
        (AF_UNIX, SOCK_DGRAM),
        (AF_NETLINK, SOCK_RAW),
        (AF_PACKET, SOCK_RAW),
        (AF_INET, SOCK_STREAM),
        (AF_INET, SOCK_DGRAM),
        (AF_INET6, SOCK_STREAM),
        (AF_INET6, SOCK_DGRAM),
    ]
    .map(|(family, kind)| (socket(family, kind).unwrap(), family, kind));
    for (fd, family, kind) in &sockets {
        eprintln!("family {family} type {kind} on an interface");
        interface(fd, true);
    }
    // Open the packet socket before dropping both NET_RAW and NET_ADMIN.
    become_user(USER, GROUP, &[]);
    for (fd, family, kind) in sockets {
        general(&fd, family, kind);
        interface(&fd, false);
    }
    for (family, addr) in [(AF_INET, "127.0.0.1:0"), (AF_INET6, "[::1]:0")] {
        tcp(&socket(family, SOCK_STREAM).unwrap(), State::Idle);
        let listener = TcpListener::bind(addr).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let server = listener.accept().unwrap().0;
        tcp(&listener, State::Listening);
        tcp(&client, State::Connected);
        tcp(&server, State::Connected);
    }
}
