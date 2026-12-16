// standalone: Declares sendmsg with different Rust types from other tests.
//! SCM_RIGHTS passes a pipe end to another process, which reads what this
//! one writes; MSG_CMSG_CLOEXEC marks the received descriptor; SO_PEERCRED
//! and SCM_CREDENTIALS name the peer.

use cases::ev::*;
use cases::{fail, sys};

const AF_UNIX: i32 = 1;
const SOCK_STREAM: i32 = 1;
const SOL_SOCKET: i32 = 1;
const SCM_RIGHTS: i32 = 1;
const SCM_CREDENTIALS: i32 = 2;
const SO_PASSCRED: i32 = 16;
const SO_PEERCRED: i32 = 17;
const MSG_CMSG_CLOEXEC: i32 = 0x4000_0000;
const F_GETFD: i32 = 1;
const FD_CLOEXEC: i32 = 1;

#[repr(C)]
struct Iovec {
    base: *mut u8,
    len: usize,
}

#[repr(C)]
struct Msghdr {
    name: *mut u8,
    namelen: u32,
    iov: *mut Iovec,
    iovlen: usize,
    control: *mut u8,
    controllen: usize,
    flags: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq)]
struct Ucred {
    pid: i32,
    uid: u32,
    gid: u32,
}

extern "C" {
    fn socketpair(domain: i32, kind: i32, protocol: i32, fds: *mut [i32; 2]) -> i32;
    fn sendmsg(fd: i32, msg: *const Msghdr, flags: i32) -> isize;
    fn recvmsg(fd: i32, msg: *mut Msghdr, flags: i32) -> isize;
    fn getsockopt(fd: i32, level: i32, name: i32, value: *mut u8, len: *mut u32) -> i32;
    fn setsockopt(fd: i32, level: i32, name: i32, value: *const u8, len: u32) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn getuid() -> u32;
    fn getgid() -> u32;
}

/// One control message's header, as `struct cmsghdr`.
fn cmsg(level: i32, kind: i32, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(16 + data.len()).to_ne_bytes());
    out.extend_from_slice(&level.to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(data);
    out.resize(out.len().div_ceil(8) * 8, 0);
    out
}

fn send_with(fd: i32, data: &[u8], mut control: Vec<u8>) {
    let mut iov = Iovec {
        base: data.as_ptr().cast_mut(),
        len: data.len(),
    };
    let msg = Msghdr {
        name: std::ptr::null_mut(),
        namelen: 0,
        iov: &mut iov,
        iovlen: 1,
        control: control.as_mut_ptr(),
        controllen: control.len(),
        flags: 0,
    };
    // SAFETY: `msg` and what it points at are valid.
    must(unsafe { sendmsg(fd, &msg, 0) }, "sendmsg");
}

/// A received control message: its level, type and data.
type Control = (i32, i32, Vec<u8>);

/// Receives into a buffer and returns the bytes and the control messages
/// as `(level, type, data)`.
fn receive(fd: i32, flags: i32) -> (Vec<u8>, Vec<Control>) {
    let mut data = vec![0u8; 64];
    let mut control = vec![0u8; 256];
    let mut iov = Iovec {
        base: data.as_mut_ptr(),
        len: data.len(),
    };
    let mut msg = Msghdr {
        name: std::ptr::null_mut(),
        namelen: 0,
        iov: &mut iov,
        iovlen: 1,
        control: control.as_mut_ptr(),
        controllen: control.len(),
        flags: 0,
    };
    // SAFETY: `msg` and what it points at are valid.
    let n = must(unsafe { recvmsg(fd, &mut msg, flags) }, "recvmsg") as usize;
    data.truncate(n);
    let mut messages = Vec::new();
    let mut at = 0;
    while at + 16 <= msg.controllen {
        let len = usize::from_ne_bytes(control[at..at + 8].try_into().unwrap());
        let level = i32::from_ne_bytes(control[at + 8..at + 12].try_into().unwrap());
        let kind = i32::from_ne_bytes(control[at + 12..at + 16].try_into().unwrap());
        messages.push((level, kind, control[at + 16..at + len].to_vec()));
        at += len.div_ceil(8) * 8;
    }
    (data, messages)
}

fn pair() -> (i32, i32) {
    let mut fds = [0; 2];
    // SAFETY: `fds` has room for two descriptors.
    must(
        unsafe { socketpair(AF_UNIX, SOCK_STREAM, 0, &mut fds) } as isize,
        "socketpair",
    );
    (fds[0], fds[1])
}

fn main() {
    passed_pipe();
    peer_credentials();
}

/// A child gets the read end of a pipe it did not inherit and reads what
/// the parent writes after closing its own copy.
fn passed_pipe() {
    let (parent, child_end) = pair();
    let child = sys::spawn(|| {
        // SAFETY: closes the child's copy of the parent's end.
        unsafe { close(parent) };
        let (data, messages) = receive(child_end, MSG_CMSG_CLOEXEC);
        let fd = match messages.as_slice() {
            [(SOL_SOCKET, SCM_RIGHTS, fd)] if data == b"pipe" => {
                i32::from_ne_bytes(fd[..4].try_into().unwrap())
            }
            other => {
                eprintln!("the child got {data:?} and control {other:?}");
                return 1;
            }
        };
        // SAFETY: plain call.
        if unsafe { fcntl(fd, F_GETFD) } & FD_CLOEXEC == 0 {
            eprintln!("MSG_CMSG_CLOEXEC left the descriptor open across exec");
            return 1;
        }
        let mut buf = [0u8; 5];
        let n = read_bytes(fd, &mut buf);
        if n != 5 || &buf != b"hello" {
            eprintln!("the passed pipe read {n} bytes {buf:?}");
            return 1;
        }
        0
    });
    // SAFETY: closes the parent's copy of the child's end.
    unsafe { close(child_end) };
    let (read_end, write_end) = sys::pipe_pair();
    send_with(
        parent,
        b"pipe",
        cmsg(SOL_SOCKET, SCM_RIGHTS, &read_end.to_ne_bytes()),
    );
    // The message holds the pipe end; closing ours does not close it.
    // SAFETY: closes a descriptor this test owns.
    unsafe { close(read_end) };
    write_bytes(write_end, b"hello");
    if sys::exit_code(sys::wait(child)) != Some(0) {
        fail("the child could not read the passed pipe");
    }
}

fn peer_credentials() {
    let (a, b) = pair();
    // SAFETY: plain calls.
    let me = unsafe {
        Ucred {
            pid: sys::getpid(),
            uid: getuid(),
            gid: getgid(),
        }
    };
    let mut cred = Ucred::default();
    let mut len = size_of::<Ucred>() as u32;
    // SAFETY: `cred` has room for a ucred.
    must(
        unsafe { getsockopt(a, SOL_SOCKET, SO_PEERCRED, (&raw mut cred).cast(), &mut len) }
            as isize,
        "SO_PEERCRED",
    );
    if cred != me || len != 12 {
        fail(format!(
            "SO_PEERCRED of a pair is {cred:?}, expected {me:?}"
        ));
    }
    let on = 1i32;
    // SAFETY: `on` is a valid int.
    must(
        unsafe { setsockopt(b, SOL_SOCKET, SO_PASSCRED, (&raw const on).cast(), 4) } as isize,
        "SO_PASSCRED",
    );
    send_with(a, b"who", Vec::new());
    let (data, messages) = receive(b, 0);
    let expected = [
        me.pid.to_ne_bytes(),
        me.uid.to_ne_bytes(),
        me.gid.to_ne_bytes(),
    ]
    .concat();
    match messages.as_slice() {
        [(SOL_SOCKET, SCM_CREDENTIALS, got)] if data == b"who" && *got == expected => {}
        other => fail(format!(
            "with SO_PASSCRED the receiver got {data:?} and {other:?}"
        )),
    }
}
