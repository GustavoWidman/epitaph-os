//! The options of `SOL_SOCKET` that a packet and a netlink socket take as every
//! other one does: which values they have, and who may set them.

use std::ffi::{c_int, c_void};
use std::os::fd::AsRawFd;

use cases::{
    ev::EINVAL,
    identity::{
        become_user, expect, isolated, must, takes_capability, Done, CAP_NET_ADMIN, GROUP, USER,
    },
    net::*,
    networks::at_once,
    packet::*,
    raw::{EACCES, EPERM},
};

const SO_DEBUG: c_int = 1;
const SO_PEERNAME: c_int = 28;
const SO_WIFI_STATUS: c_int = 41;
const SO_BUSY_POLL: c_int = 46;
const SO_BPF_EXTENSIONS: c_int = 48;
const SO_INCOMING_CPU: c_int = 49;
const SO_CNX_ADVICE: c_int = 53;
const SO_MEMINFO: c_int = 55;
const SO_ZEROCOPY: c_int = 60;
const SO_PREFER_BUSY_POLL: c_int = 69;
const SO_BUSY_POLL_BUDGET: c_int = 70;
const SO_BUF_LOCK: c_int = 72;

const ENOPROTOOPT: i32 = 92;
const EOPNOTSUPP: i32 = 95;

fn main() {
    at_once(&[("values", values), ("rights", rights)]);
}

fn code<T>(result: std::io::Result<T>) -> i32 {
    result.map_or_else(|error| error.raw_os_error().unwrap(), |_| 0)
}

fn set(fd: &impl AsRawFd, name: c_int, value: i32) {
    must(set_int(fd, SOL_SOCKET, name, value), "an option");
}

/// Reads an option into `value`: the length that is told.
fn read(fd: &impl AsRawFd, name: c_int, value: &mut [u8], room: u32) -> Result<u32, i32> {
    let mut length = room;
    let at = value.as_mut_ptr().cast::<c_void>();
    // SAFETY: no option here writes more than `value` has.
    let done = unsafe { raw::getsockopt(fd.as_raw_fd(), SOL_SOCKET, name, at, &mut length) };
    match done {
        0 => Ok(length),
        _ => Err(std::io::Error::last_os_error().raw_os_error().unwrap()),
    }
}

/// Each row is a value to set, the error of that, and what is there then.
fn check(fd: &impl AsRawFd, name: c_int, initial: i32, rows: &[(i32, i32, i32)]) {
    let value = || get_int(fd, SOL_SOCKET, name).map_err(|error| error.raw_os_error().unwrap());
    expect(value(), Ok(initial), &format!("option {name} at first"));
    for &(new, error, then) in rows {
        let got = (code(set_int(fd, SOL_SOCKET, name, new)), value());
        expect(
            got,
            (error, Ok(then)),
            &format!("option {name} set to {new}"),
        );
    }
}

fn values() {
    let all = [
        (AF_PACKET, SOCK_RAW),
        (AF_PACKET, SOCK_DGRAM),
        (AF_NETLINK, SOCK_RAW),
    ];
    for (family, kind) in all {
        let fd = must(socket(family, kind), "a socket");
        check(&fd, SO_DEBUG, 0, &[(7, 0, 1), (0, 0, 0)]);
        for name in [SO_WIFI_STATUS, SO_PREFER_BUSY_POLL] {
            check(&fd, name, 0, &[(1, 0, 1), (7, 0, 1), (0, 0, 0)]);
        }
        check(&fd, SO_INCOMING_CPU, -1, &[(1, 0, 1), (-1, 0, -1)]);
        let rows = [(50, 0, 50), (-1, EINVAL, 50), (0, 0, 0)];
        check(&fd, SO_BUSY_POLL, 0, &rows);
        let rows = [(1, EOPNOTSUPP, 0), (0, EOPNOTSUPP, 0)];
        check(&fd, SO_ZEROCOPY, 0, &rows);
        check(&fd, SO_BPF_EXTENSIONS, 64, &[(1, ENOPROTOOPT, 64)]);

        // These have nothing to read.
        for (name, rows) in [
            (SO_CNX_ADVICE, &[(1, 0), (2, 0)][..]),
            (
                SO_BUSY_POLL_BUDGET,
                &[(8, 0), (65_535, 0), (65_536, EINVAL), (-1, EINVAL)],
            ),
        ] {
            for &(value, error) in rows {
                let got = code(set_int(&fd, SOL_SOCKET, name, value));
                expect(got, error, &format!("option {name} set to {value}"));
            }
            let got = code(get_int(&fd, SOL_SOCKET, name));
            expect(got, ENOPROTOOPT, &format!("option {name}"));
        }

        // A buffer that gets a size is locked, and so is one by itself.
        let rows = [(3, 0, 3), (4, EINVAL, 3), (0, 0, 0)];
        check(&fd, SO_BUF_LOCK, 0, &rows);
        for (name, locked) in [(SO_RCVBUF, 2), (SO_SNDBUF, 3)] {
            set(&fd, name, 30_000);
            let got = must(get_int(&fd, SOL_SOCKET, SO_BUF_LOCK), "SO_BUF_LOCK");
            expect(got, locked, "the locks");
        }

        let mut memory = [0; 36];
        let length = read(&fd, SO_MEMINFO, &mut memory, 36);
        expect(length, Ok(36), "the length of SO_MEMINFO");
        let word = |at: usize| u32::from_ne_bytes(memory[at * 4..][..4].try_into().unwrap());
        let words = [word(0), word(1), word(2), word(3), word(8)];
        expect(words, [0, 60_000, 0, 60_000, 0], "SO_MEMINFO");

        let mut peer = [0; 12];
        let want = match family {
            AF_PACKET => Err(ENOTCONN),
            _ => Ok(12),
        };
        expect(read(&fd, SO_PEERNAME, &mut peer, 12), want, "SO_PEERNAME");
    }
}

/// Who may set what on a socket that somebody else opened.
fn rights() {
    let packet = bound(SOCK_RAW, ETH_P_IP, if_index("lo"));
    let done = |result: std::io::Result<()>| -> Done {
        match code(result) {
            0 => Ok(0),
            error => Err(error),
        }
    };
    let option = |fd, name, value| done(set_int(fd, SOL_SOCKET, name, value));
    let admin = &[CAP_NET_ADMIN][..];
    for case in [
        ("SO_DEBUG", admin, EACCES, &|| option(&packet, SO_DEBUG, 1)),
        ("SO_PREFER_BUSY_POLL", admin, EPERM, &|| {
            option(&packet, SO_PREFER_BUSY_POLL, 1)
        }),
        ("SO_BUSY_POLL_BUDGET", admin, EPERM, &|| {
            option(&packet, SO_BUSY_POLL_BUDGET, 1)
        }),
    ] as [(_, _, _, &dyn Fn() -> Done); 3]
    {
        takes_capability(case, || {});
    }
    isolated(|| {
        become_user(USER, GROUP, &[GROUP]);
        expect(option(&packet, SO_DEBUG, 0), Ok(0), "no SO_DEBUG");
        expect(option(&packet, SO_BUSY_POLL, 9), Ok(0), "SO_BUSY_POLL");
    });
}
