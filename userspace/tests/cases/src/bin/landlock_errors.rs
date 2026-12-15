//! Landlock: what fails without limits fails for the same reason with them, and
//! only what would be done is refused for the limits.

use std::fs;
use std::net::TcpListener;

use cases::identity::{expect, must};
use cases::landlock::{
    errno, limited, link, path, rename, tree, write, Rules, ABSTRACT_SOCKET, BIND_TCP, CONNECT_TCP,
    EVERY, IOCTL_DEV,
};
use cases::namespaces::{mount, umount};
use cases::net::{AF_INET, ECONNREFUSED, EISCONN, SOCK_STREAM};
use cases::pty::{self, control};
use cases::raw::{call, Sys, EACCES, EAGAIN, EINVAL, EPERM, EROFS};
use cases::supervise::close;

const AF_UNIX: u16 = 1;
const STREAM: u64 = 1;
const DATAGRAM: u64 = 2;
const SOCK_NONBLOCK: u64 = 0o4000;

const EAFNOSUPPORT: i32 = 97;
const AF_UNSPEC: u16 = 0;
const INET: u16 = AF_INET as u16;
const INET6: u16 = 10;
const PORT: u16 = 7777;
const ANY: [u8; 4] = [0; 4];
const LOOPBACK: [u8; 4] = [127, 0, 0, 1];

const FREE: [(&str, u64); 8] = [
    ("FIOQSIZE", 0x5460),
    ("FIGETBSZ", 2),
    ("FS_IOC_FIEMAP", 0xc020_660b),
    ("FICLONE", 0x4004_9409),
    ("FICLONERANGE", 0x4020_940d),
    ("FIDEDUPERANGE", 0xc018_9436),
    ("FS_IOC_GETFSUUID", 0x8011_1500),
    ("FS_IOC_GETFSSYSFSPATH", 0x8081_1501),
];
const HELD: [(&str, u64); 6] = [
    ("FIONREAD", 0x541b),
    ("FIBMAP", 1),
    ("FS_IOC_GETFLAGS", 0x8008_6601),
    ("FS_IOC_FSGETXATTR", 0x801c_581f),
    ("RNDGETENTCNT", 0x8004_5200),
    ("a request nobody knows", 0x1234),
];

const MS_RDONLY: u64 = 1;
const MS_REMOUNT: u64 = 32;
const MS_NOUSER: u64 = 1 << 31;
const MNT_EXPIRE: u64 = 4;

fn unix(kind: u64) -> u64 {
    must(call(Sys::socket, [AF_UNIX.into(), kind, 0]), "socket")
}

/// Makes `sys` of `socket` with the abstract name `name`.
fn with(sys: Sys, socket: u64, name: &str) -> Result<u64, i32> {
    let mut address = AF_UNIX.to_ne_bytes().to_vec();
    address.push(0);
    address.extend(name.bytes());
    call(sys, [socket, address.as_ptr() as u64, address.len() as u64])
}

fn outside(name: &str, kind: u64, backlog: Option<u64>) {
    let socket = unix(kind);
    must(with(Sys::bind, socket, name), name);
    if let Some(backlog) = backlog {
        must(call(Sys::listen, [socket, backlog]), name);
    }
}

/// A connection that could not be made anyway fails for its own reason.
fn connections() {
    outside("landlock-silent", STREAM, None);
    outside("landlock-open", STREAM, Some(8));
    outside("landlock-full", STREAM, Some(0));
    outside("landlock-letters", DATAGRAM, None);
    let connect = |socket, name| with(Sys::connect, socket, name);
    must(connect(unix(STREAM), "landlock-full"), "fill the queue");
    let connected = unix(STREAM);
    must(connect(connected, "landlock-open"), "connect before");
    limited("sockets outside", || {
        Rules::new(0, 0, ABSTRACT_SOCKET).enforce();
        let open = connect(unix(STREAM), "landlock-open");
        expect(open, Err(EPERM), "a socket that listens");
        let letters = connect(unix(DATAGRAM), "landlock-letters");
        expect(letters, Err(EPERM), "a socket for datagrams");
        let silent = connect(unix(STREAM), "landlock-silent");
        expect(silent, Err(ECONNREFUSED), "a socket that does not listen");
        let full = connect(unix(STREAM | SOCK_NONBLOCK), "landlock-full");
        expect(full, Err(EAGAIN), "a socket whose queue is full");
        let other = connect(unix(STREAM), "landlock-letters");
        expect(other, Err(ECONNREFUSED), "a stream to datagrams");
        let again = connect(connected, "landlock-open");
        expect(again, Err(EISCONN), "a socket with a connection");
    });
}

/// An address of IPv4 in the first bytes of one of IPv6.
fn address(family: u16, port: u16, ip: [u8; 4]) -> [u8; 28] {
    let mut bytes = [0; 28];
    bytes[..2].copy_from_slice(&family.to_ne_bytes());
    bytes[2..4].copy_from_slice(&port.to_be_bytes());
    bytes[4..8].copy_from_slice(&ip);
    bytes
}

/// What `request` says of `address`, and the port the socket has then.
fn ask(sys: Sys, family: u16, address: [u8; 28], len: u64) -> Result<u16, i32> {
    let kind = SOCK_STREAM as u64;
    let socket = must(call(Sys::socket, [family.into(), kind, 0]), "socket");
    let result = call(sys, [socket, address.as_ptr() as u64, len]);
    let (mut own, mut size) = ([0u8; 28], 28u32);
    let args = [socket, own.as_mut_ptr() as u64, &raw mut size as u64];
    must(call(Sys::getsockname, args), "getsockname");
    close(socket as i32);
    result.map(|_| u16::from_be_bytes([own[2], own[3]]))
}

/// The errors that an address has for itself come before the limits.
fn wrong(port: u16) {
    let bind = |family, address, len| ask(Sys::bind, family, address, len);
    let unspecified = address(AF_UNSPEC, PORT, LOOPBACK);
    let got = bind(INET, unspecified, 16);
    expect(got, Err(EAFNOSUPPORT), "bind to no family but an address");
    expect(bind(INET, unspecified, 2), Err(EINVAL), "bind to no more");
    let (four, six) = (address(INET, PORT, ANY), address(INET6, PORT, ANY));
    expect(bind(INET6, four, 16), Err(EINVAL), "bind IPv6 to IPv4");
    expect(bind(INET, six, 28), Err(EINVAL), "bind IPv4 to IPv6");
    let connect = |family, address, len| ask(Sys::connect, family, address, len);
    let (four, six) = (address(INET, port, LOOPBACK), address(INET6, port, ANY));
    expect(
        connect(INET6, four, 16),
        Err(EINVAL),
        "connect IPv6 to IPv4",
    );
    expect(connect(INET, six, 28), Err(EINVAL), "connect IPv4 to IPv6");
}

/// What the limits on ports say of an address is what the socket would do with
/// it, for every family and length.
fn addresses() {
    let listener = must(TcpListener::bind("127.0.0.1:0").map_err(|_| 0), "listen");
    let port = must(listener.local_addr().map_err(|_| 0), "its address").port();
    let anywhere = address(AF_UNSPEC, PORT, ANY);
    limited("a rule for another port", || {
        Rules::new(0, BIND_TCP, 0).port(0, BIND_TCP).enforce();
        let got = ask(Sys::bind, INET, anywhere, 16);
        expect(got, Err(EACCES), "bind a port without a family");
    });
    limited("a rule for the port", || {
        Rules::new(0, BIND_TCP, 0).port(PORT, BIND_TCP).enforce();
        let got = ask(Sys::bind, INET, anywhere, 16);
        expect(got, Ok(PORT), "bind the port of a rule without a family");
    });
    limited("wrong addresses", || {
        Rules::new(0, BIND_TCP | CONNECT_TCP, 0).enforce();
        wrong(port);
    });
}

fn control_of(device: &str, request: u64) -> Result<u64, i32> {
    let fd = must(pty::open(device, 0), device);
    let mut room = [0u64; 32];
    let answer = control(fd, request, room.as_mut_ptr() as u64);
    pty::close(fd);
    answer
}

/// The requests that the filesystem layer answers for any file are no requests
/// to the device, so a device answers them as it does without limits.
fn requests() {
    for device in ["/dev/null", "/dev/urandom"] {
        let free = FREE.map(|(_, request)| control_of(device, request));
        limited(device, || {
            Rules::files(IOCTL_DEV).enforce();
            for (name, request) in HELD {
                expect(control_of(device, request), Err(EACCES), name);
            }
            for ((name, request), free) in FREE.into_iter().zip(free) {
                expect(control_of(device, request), free, name);
            }
        });
    }
}

/// A filesystem that is mounted to read says so first.
fn read_only() {
    tree(&["m/"]);
    let place = path("m");
    must(mount("tmpfs", &place, "tmpfs", 0), "mount");
    must(errno(fs::write(path("m/file"), "some text")), "a file");
    let flags = MS_REMOUNT | MS_RDONLY;
    must(mount("tmpfs", &place, "tmpfs", flags), "remount");
    limited("a read-only filesystem", || {
        Rules::files(EVERY).enforce();
        expect(write("m/file"), Err(EROFS), "write a file");
        let removed = errno(fs::remove_file(path("m/file")));
        expect(removed, Err(EROFS), "remove a file");
        expect(rename("m/file", "m/other"), Err(EROFS), "rename a file");
        expect(link("m/file", "m/other"), Err(EROFS), "link a file");
        let made = errno(fs::write(path("m/new"), ""));
        expect(made, Err(EROFS), "make a file");
        let made = errno(fs::create_dir(path("m/new")));
        expect(made, Err(EROFS), "make a directory");
    });
    must(umount(&place, 0), "unmount");
}

/// A call that could not change a mount anyway fails for its own reason.
fn mounts() {
    tree(&["m/", "other/"]);
    let (place, other) = (path("m"), path("other"));
    must(mount("tmpfs", &place, "tmpfs", 0), "mount");
    limited("mounts", || {
        Rules::files(EVERY).beneath("", EVERY).enforce();
        let new = |flags| mount("tmpfs", &other, "tmpfs", flags);
        expect(new(MS_NOUSER), Err(EINVAL), "a flag of the kernel's own");
        expect(new(0), Err(EPERM), "a mount");
        expect(umount(&other, 0), Err(EINVAL), "what is not mounted");
        expect(umount(&place, 1 << 10), Err(EINVAL), "a flag nobody knows");
        expect(umount(&place, MNT_EXPIRE), Err(EPERM), "an expiry");
        expect(umount(&place, 0), Err(EPERM), "what is mounted");
    });
    must(umount(&place, 0), "unmount");
}

fn main() {
    connections();
    addresses();
    requests();
    read_only();
    mounts();
}
