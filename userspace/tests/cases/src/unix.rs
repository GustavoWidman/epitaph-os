//! Socket pairs and descriptor passing on AF_UNIX.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use crate::net::{
    raw, Iovec, MsgHdr, MSG_DONTWAIT, SOCK_CLOEXEC, SOCK_DGRAM, SOCK_STREAM, SOL_SOCKET,
};
use crate::raw::{call, Sys};

pub const AF_UNIX: i32 = 1;
pub const SOCK_SEQPACKET: i32 = 5;
pub const KINDS: [i32; 3] = [SOCK_STREAM, SOCK_DGRAM, SOCK_SEQPACKET];
pub const MSG_WAITALL: i32 = 0x100;
pub const MSG_CTRUNC: i32 = 8;
pub const MSG_CMSG_CLOEXEC: i32 = 0x4000_0000;
pub const SCM_RIGHTS: i32 = 1;
pub const SCM_CREDENTIALS: i32 = 2;
pub const SCM_PIDFD: i32 = 4;
pub const SO_PASSCRED: i32 = 16;
pub const SO_PASSPIDFD: i32 = 76;
pub const SO_PASSRIGHTS: i32 = 83;

pub fn pair(kind: i32) -> [OwnedFd; 2] {
    let mut ends = [-1i32; 2];
    let args = [
        AF_UNIX as u64,
        (kind | SOCK_CLOEXEC) as u64,
        0,
        ends.as_mut_ptr() as u64,
    ];
    assert_eq!(call(Sys::socketpair, args), Ok(0));
    // SAFETY: socketpair returned two new descriptors.
    ends.map(|fd| unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Send one SCM_RIGHTS message for each file in the same sendmsg.
pub fn send_files(socket: &OwnedFd, bytes: &[u8], files: &[&OwnedFd]) {
    assert_eq!(try_send_files(socket, bytes, files).unwrap(), bytes.len());
}

/// [`send_files`] that may fail.
pub fn try_send_files(
    socket: &OwnedFd,
    bytes: &[u8],
    files: &[&OwnedFd],
) -> std::io::Result<usize> {
    let mut control = Vec::new();
    for file in files {
        control.extend_from_slice(&20usize.to_ne_bytes());
        control.extend_from_slice(&SOL_SOCKET.to_ne_bytes());
        control.extend_from_slice(&SCM_RIGHTS.to_ne_bytes());
        control.extend_from_slice(&file.as_raw_fd().to_ne_bytes());
        control.extend_from_slice(&[0; 4]);
    }
    let mut vector = Iovec {
        base: bytes.as_ptr().cast_mut().cast(),
        len: bytes.len(),
    };
    let mut header = MsgHdr::new(&mut vector, None);
    header.control = control.as_mut_ptr().cast();
    header.controllen = control.len() as u32;
    // SAFETY: the control and data buffers live through the call.
    let count = unsafe { raw::sendmsg(socket.as_raw_fd(), &header, 0) };
    usize::try_from(count).map_err(|_| std::io::Error::last_os_error())
}

/// Receives without waiting, with `room` bytes for control messages: the
/// count, the flags, and the type and data of each message.
pub fn receive_control(
    socket: &OwnedFd,
    bytes: &mut [u8],
    room: usize,
) -> (usize, i32, Vec<(i32, Vec<u8>)>) {
    let mut control = vec![0u8; room];
    let mut vector = Iovec {
        base: bytes.as_mut_ptr().cast(),
        len: bytes.len(),
    };
    let mut header = MsgHdr::new(&mut vector, None);
    if room > 0 {
        header.control = control.as_mut_ptr().cast();
        header.controllen = room as u32;
    }
    // SAFETY: both buffers have the sizes in the header.
    let count = unsafe { raw::recvmsg(socket.as_raw_fd(), &mut header, MSG_DONTWAIT) };
    assert!(count >= 0, "recvmsg: {}", std::io::Error::last_os_error());
    let mut rest = &control[..header.controllen as usize];
    let mut messages = Vec::new();
    while rest.len() >= 16 {
        let length = usize::from_ne_bytes(rest[..8].try_into().unwrap());
        assert_eq!(rest[8..12], SOL_SOCKET.to_ne_bytes());
        let kind = i32::from_ne_bytes(rest[12..16].try_into().unwrap());
        messages.push((kind, rest[16..length].to_vec()));
        rest = &rest[length.next_multiple_of(8).min(rest.len())..];
    }
    (count as usize, header.flags, messages)
}

/// Receive one SCM_RIGHTS array, with room measured in bytes including its header.
pub fn receive_files(
    socket: &OwnedFd,
    bytes: &mut [u8],
    room: usize,
    flags: i32,
) -> (usize, i32, Vec<OwnedFd>) {
    let mut control = vec![0u8; room];
    let mut vector = Iovec {
        base: bytes.as_mut_ptr().cast(),
        len: bytes.len(),
    };
    let mut header = MsgHdr::new(&mut vector, None);
    header.control = control.as_mut_ptr().cast();
    header.controllen = room as u32;
    // SAFETY: both buffers have the sizes in the header.
    let count = unsafe { raw::recvmsg(socket.as_raw_fd(), &mut header, flags | MSG_DONTWAIT) };
    assert!(count >= 0, "recvmsg: {}", std::io::Error::last_os_error());
    let mut files = Vec::new();
    if header.controllen > 0 {
        let length = usize::from_ne_bytes(control[..8].try_into().unwrap());
        assert!(length <= header.controllen as usize);
        assert_eq!(control[8..12], SOL_SOCKET.to_ne_bytes());
        assert_eq!(control[12..16], SCM_RIGHTS.to_ne_bytes());
        for bytes in control[16..length].chunks_exact(4) {
            let fd = i32::from_ne_bytes(bytes.try_into().unwrap());
            // SAFETY: each descriptor was just installed by recvmsg.
            files.push(unsafe { OwnedFd::from_raw_fd(fd) });
        }
    }
    (count as usize, header.flags, files)
}
