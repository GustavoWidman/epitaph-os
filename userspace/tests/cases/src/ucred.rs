//! Who a Unix socket says its peer and the senders of its messages are.

use std::ffi::{c_int, c_void};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use super::net::raw::{recvmsg, sendmsg};
use super::net::{get_opt, set_int, Iovec, MsgHdr};
use super::{fail, sys};

const AF_UNIX: c_int = 1;
const SOCK_DGRAM: c_int = 2;
const SOL_SOCKET: c_int = 1;
const SCM_CREDENTIALS: c_int = 2;
const SO_PASSCRED: c_int = 16;
const SO_PEERCRED: c_int = 17;

extern "C" {
    fn socketpair(domain: c_int, kind: c_int, protocol: c_int, fds: *mut [c_int; 2]) -> c_int;
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ucred {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

/// A control message that carries one [`Ucred`].
#[repr(C)]
#[derive(Default)]
struct Control {
    length: u64,
    level: c_int,
    kind: c_int,
    cred: Ucred,
    _pad: u32,
}

const LENGTH: u64 = 28;

/// A connected pair of datagram sockets that pass credentials.
pub fn pair() -> (OwnedFd, OwnedFd) {
    let mut fds = [0; 2];
    // SAFETY: `fds` has room for two descriptors.
    if unsafe { socketpair(AF_UNIX, SOCK_DGRAM, 0, &mut fds) } != 0 {
        fail(format!("socketpair failed: {}", sys::errno()));
    }
    // SAFETY: the two descriptors are new and nobody else's.
    let pair = fds.map(|fd| unsafe { OwnedFd::from_raw_fd(fd) });
    for end in &pair {
        if let Err(err) = set_int(end, SOL_SOCKET, SO_PASSCRED, 1) {
            fail(format!("SO_PASSCRED failed: {err}"));
        }
    }
    let [a, b] = pair;
    (a, b)
}

/// Who made the pair, as `SO_PEERCRED` says.
pub fn peer(end: &OwnedFd) -> Ucred {
    let got = get_opt::<[u32; 3]>(end, SOL_SOCKET, SO_PEERCRED);
    let [pid, uid, gid] = got.unwrap_or_else(|err| fail(format!("SO_PEERCRED failed: {err}")));
    let pid = pid as i32;
    Ucred { pid, uid, gid }
}

/// Sends a byte, as `claimed` if given. Fails with the error number.
pub fn send(end: &OwnedFd, claimed: Option<Ucred>) -> Result<(), i32> {
    send_all(end, b".", claimed)
}

/// Sends `bytes`, as `claimed` if given. Fails with the error number.
pub fn send_all(end: &OwnedFd, bytes: &[u8], claimed: Option<Ucred>) -> Result<(), i32> {
    let mut vector = Iovec {
        base: bytes.as_ptr().cast_mut().cast(),
        len: bytes.len(),
    };
    let mut message = MsgHdr::new(&mut vector, None);
    let mut control = Control {
        length: LENGTH,
        level: SOL_SOCKET,
        kind: SCM_CREDENTIALS,
        ..Control::default()
    };
    if let Some(cred) = claimed {
        control.cred = cred;
        message.control = (&raw mut control).cast::<c_void>();
        message.controllen = LENGTH as _;
    }
    // SAFETY: the message's vector and control data live until the call is
    // over.
    match unsafe { sendmsg(end.as_raw_fd(), &message, 0) } {
        -1 => Err(sys::errno()),
        sent if sent as usize == bytes.len() => Ok(()),
        sent => fail(format!("sendmsg sent {sent} of {} bytes", bytes.len())),
    }
}

/// Takes a message and returns who sent it.
pub fn receive(end: &OwnedFd) -> Ucred {
    let mut byte = [0u8];
    let mut vector = Iovec {
        base: byte.as_mut_ptr().cast(),
        len: 1,
    };
    let mut message = MsgHdr::new(&mut vector, None);
    let mut control = Control::default();
    message.control = (&raw mut control).cast::<c_void>();
    message.controllen = size_of::<Control>() as _;
    // SAFETY: as above, with room for what the kernel writes.
    let got = unsafe { recvmsg(end.as_raw_fd(), &mut message, 0) };
    if got != 1 || control.kind != SCM_CREDENTIALS {
        fail(format!("recvmsg returned {got} without credentials"));
    }
    control.cred
}
