//! The inode of a socket: whose it is, who may change that, the
//! permissions its file gets from `bind`, and its link in `/proc/self/fd`.
//! Files that belong to nobody refuse such changes.

use std::fs;
use std::io::Error;
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixDatagram;

use cases::fail;
use cases::identity::{become_user, expect, isolated};
use cases::raw::{at, call, text, Sys, CWD, EBADF, ENXIO, EOPNOTSUPP, EPERM};

const S_IFSOCK: u32 = 0o140000;
const AF_UNIX: i32 = 1;
const SOCK_SEQPACKET: i32 = 5;
const O_PATH: u64 = 0o10000000;
const PATH: &str = "/tmp/nameless_socket";

#[repr(C)]
struct Address {
    family: u16,
    path: [u8; 108],
}

extern "C" {
    fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
    fn bind(fd: i32, address: *const Address, length: u32) -> i32;
    fn umask(mask: u32) -> u32;
    fn eventfd(initial: u32, flags: i32) -> i32;
}

fn must<T>(result: std::io::Result<T>, what: &str) -> T {
    result.unwrap_or_else(|err| fail(format!("{what} failed: {err}")))
}

fn owned(fd: i32) -> OwnedFd {
    if fd < 0 {
        fail(format!("no descriptor: {}", Error::last_os_error()));
    }
    // SAFETY: the descriptor is new and nobody else's.
    unsafe { OwnedFd::from_raw_fd(fd) }
}

fn unix() -> OwnedFd {
    // SAFETY: it takes no pointer.
    owned(unsafe { socket(AF_UNIX, SOCK_SEQPACKET, 0) })
}

/// The owner, the group and the mode of `fd`.
fn shown(fd: &impl AsRawFd) -> (u32, u32, u32) {
    let link = format!("/proc/self/fd/{}", fd.as_raw_fd());
    let stat = must(fs::metadata(link), "stat of a socket's link");
    (stat.uid(), stat.gid(), stat.mode())
}

fn chmod(fd: &impl AsRawFd, mode: u64) -> Result<u64, i32> {
    call(Sys::fchmod, [fd.as_raw_fd() as u64, mode])
}

fn chown(fd: &impl AsRawFd, uid: u64, gid: u64) -> Result<u64, i32> {
    call(Sys::fchown, [fd.as_raw_fd() as u64, uid, gid])
}

/// Sockets of every kind belong to who made them, and accepted ones to who
/// accepted them.
fn owners() {
    isolated(|| {
        become_user(1000, 100, &[]);
        let listener = must(TcpListener::bind("127.0.0.1:0"), "a listener");
        let address = must(listener.local_addr(), "its address");
        let client = must(TcpStream::connect(address), "a connection");
        let (accepted, _) = must(listener.accept(), "accept");
        let udp = must(UdpSocket::bind("127.0.0.1:0"), "a UDP socket");
        let pair = must(UnixDatagram::pair(), "a pair");
        let theirs = (1000, 100, S_IFSOCK | 0o777);
        expect(shown(&listener), theirs, "a listener");
        expect(shown(&client), theirs, "a client");
        expect(shown(&accepted), theirs, "an accepted connection");
        expect(shown(&udp), theirs, "a UDP socket");
        expect(shown(&pair.1), theirs, "one of a pair");

        expect(chmod(&udp, 0o600), Ok(0), "fchmod by the owner");
        expect(shown(&udp).2, S_IFSOCK | 0o600, "its new mode");
        expect(chown(&udp, 33, u64::MAX), Err(EPERM), "fchown by no root");
    });
    let socket = unix();
    expect(chown(&socket, 1000, 33), Ok(0), "fchown by root");
    expect(
        shown(&socket),
        (1000, 33, S_IFSOCK | 0o777),
        "its new owner",
    );
    isolated(|| {
        become_user(1001, 1001, &[]);
        expect(chmod(&socket, 0o600), Err(EPERM), "fchmod by another");
    });
}

/// `bind` gives the file the permissions of the socket, less the umask.
fn bound() {
    for (mode, mask, want) in [
        (0o700, 0o022, 0o700),
        (0o766, 0o022, 0o744),
        (0o777, 0, 0o777),
    ] {
        let _ = fs::remove_file(PATH);
        let socket = unix();
        expect(chmod(&socket, mode), Ok(0), "fchmod before bind");
        let mut address = Address {
            family: AF_UNIX as u16,
            path: [0; 108],
        };
        address.path[..PATH.len()].copy_from_slice(PATH.as_bytes());
        // SAFETY: the address is live and as long as it says.
        let result = unsafe {
            let before = umask(mask);
            let result = bind(socket.as_raw_fd(), &address, size_of::<Address>() as u32);
            umask(before);
            result
        };
        expect(result, 0, "bind");
        let file = must(fs::metadata(PATH), "stat of the socket's file");
        expect(file.file_type().is_socket(), true, "a socket's file");
        expect(file.mode() & 0o7777, want, "the mode of the file");
        expect(chmod(&socket, 0o711), Ok(0), "fchmod after bind");
        let file = must(fs::metadata(PATH), "stat of the socket's file");
        expect(file.mode() & 0o7777, want, "the mode of the file after it");
    }
    let _ = fs::remove_file(PATH);
}

/// The link in `/proc/self/fd` leads to the inode, which cannot be opened.
fn link() {
    let socket = unix();
    let link = format!("/proc/self/fd/{}", socket.as_raw_fd());
    let stat = must(fs::metadata(&link), "stat of the link");
    expect(stat.file_type().is_socket(), true, "its type");
    let name = must(fs::read_link(&link), "its name");
    expect(name, format!("socket:[{}]", stat.ino()).into(), "its name");
    let opened = fs::File::open(&link).map(|_| ());
    let errno = opened.map_err(|err| err.raw_os_error());
    expect(errno, Err(Some(ENXIO)), "an open of it");
    let path = text(&link);
    let place = call(Sys::openat, [CWD, at(&path), O_PATH]);
    let place = place.unwrap_or_else(|err| fail(format!("O_PATH failed: {err}")));
    let place = owned(place as i32);
    expect(chmod(&place, 0o600), Err(EBADF), "fchmod through O_PATH");
}

/// An `eventfd` has an inode that all of its kind share.
fn nobodys() {
    // SAFETY: it takes no pointer.
    let event = owned(unsafe { eventfd(0, 0) });
    expect(
        chmod(&event, 0o600),
        Err(EOPNOTSUPP),
        "fchmod of an eventfd",
    );
    expect(chown(&event, 0, 0), Err(EOPNOTSUPP), "fchown of an eventfd");
}

fn main() {
    owners();
    bound();
    link();
    nobodys();
}
