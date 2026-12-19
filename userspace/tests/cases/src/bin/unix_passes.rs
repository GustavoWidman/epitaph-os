//! What comes with the messages of a Unix socket: who sent them, a descriptor
//! of that process and open files.

use cases::net::*;
use cases::raw::{call, Sys, EPERM, ERANGE};
use cases::sys;
use cases::ucred::{self, Ucred};
use cases::unix::*;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

const SO_PEERGROUPS: i32 = 59;
/// Room for credentials, a file and a pidfd.
const ROOM: usize = 32 + 24 + 24;
const NOBODY: [u32; 3] = [0, 65534, 65534];

fn main() {
    for kind in KINDS {
        order(kind);
        many_files(kind);
        ended(kind);
        late(kind);
        cut(kind);
        refused(kind);
        let [a, _] = pair(kind);
        let set = |value| set_int(&a, SOL_SOCKET, 85, value);
        set(1).unwrap();
        set(0).unwrap();
        assert_eq!(set(2).unwrap_err().raw_os_error(), Some(cases::raw::EINVAL));
    }
    claimed();
    groups();
}

fn turn_on(socket: &OwnedFd, options: &[i32]) {
    for &option in options {
        assert_eq!(get_int(socket, SOL_SOCKET, option).unwrap(), 0);
        set_int(socket, SOL_SOCKET, option, 1).unwrap();
        assert_eq!(get_int(socket, SOL_SOCKET, option).unwrap(), 1);
    }
}

fn ids(data: &[u8]) -> [u32; 3] {
    let id = |at: usize| u32::from_ne_bytes(data[at..at + 4].try_into().unwrap());
    [id(0), id(4), id(8)]
}

/// The descriptors in a control message, which the test owns from here on.
fn files(data: &[u8]) -> Vec<OwnedFd> {
    let fds = data.as_chunks().0.iter();
    fds.map(|fd| {
        let fd = i32::from_ne_bytes(*fd);
        assert!(fd >= 0, "no descriptor but error {fd}");
        // SAFETY: recvmsg has just made it.
        unsafe { OwnedFd::from_raw_fd(fd) }
    })
    .collect()
}

/// All of them at once: the credentials, the files and the pidfd.
fn order(kind: i32) {
    let [a, b] = pair(kind);
    turn_on(&b, &[SO_PASSPIDFD, SO_PASSCRED]);
    send_files(&a, b"x", &[&a]);
    let (count, flags, messages) = receive_control(&b, &mut [0], ROOM);
    assert_eq!((count, flags), (1, 0));
    let kinds: Vec<i32> = messages.iter().map(|(kind, _)| *kind).collect();
    assert_eq!(kinds, [SCM_CREDENTIALS, SCM_RIGHTS, SCM_PIDFD]);
    assert_eq!(ids(&messages[0].1), [std::process::id(), 0, 0]);
    assert_eq!(files(&messages[1].1).len(), 1);
    assert_eq!(files(&messages[2].1).len(), 1);
}

/// The credentials and four files fit in exactly 64 bytes. The next
/// descriptor needs both a longer buffer and another slot in SCM_RIGHTS.
fn many_files(kind: i32) {
    let [a, b] = pair(kind);
    turn_on(&b, &[SO_PASSCRED]);
    for (room, kept) in [(63, 3), (64, 4), (67, 4), (68, 5), (72, 5)] {
        send_files(&a, b"m", &[&a; 5]);
        let (count, flags, messages) = receive_control(&b, &mut [0], room);
        assert_eq!(count, 1);
        assert_eq!(flags & MSG_CTRUNC != 0, kept < 5);
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0].0, SCM_CREDENTIALS);
        assert_eq!(ids(&messages[0].1), [std::process::id(), 0, 0]);
        assert_eq!(messages[1].0, SCM_RIGHTS);
        assert_eq!(files(&messages[1].1).len(), kept);
    }
}

/// The process has gone when its message is read, and the descriptor is of
/// it all the same.
fn ended(kind: i32) {
    let [a, b] = pair(kind);
    turn_on(&b, &[SO_PASSPIDFD, SO_PASSCRED]);
    let child = sys::spawn(|| {
        send(&a, b"x", 0).unwrap();
        0
    });
    assert_eq!(sys::exit_code(sys::wait(child)), Some(0));
    let (_, flags, messages) = receive_control(&b, &mut [0], ROOM);
    assert_eq!(flags, 0);
    assert_eq!(ids(&messages[0].1)[1..], [0, 0]);
    let process = files(&messages[1].1).remove(0);
    let ready = poll_one(&process, POLLIN, 0).unwrap();
    assert_eq!(ready & POLLIN, POLLIN);
}

/// Nobody noted who sent what came before the option.
fn late(kind: i32) {
    let [a, b] = pair(kind);
    send(&a, b"x", 0).unwrap();
    turn_on(&b, &[SO_PASSPIDFD, SO_PASSCRED]);
    let (_, flags, messages) = receive_control(&b, &mut [0], ROOM);
    assert_eq!(flags, 0);
    assert_eq!(messages.len(), 1);
    assert_eq!(ids(&messages[0].1), NOBODY);
    // With the option on either end, the sender is noted.
    set_int(&b, SOL_SOCKET, SO_PASSCRED, 0).unwrap();
    set_int(&b, SOL_SOCKET, SO_PASSPIDFD, 0).unwrap();
    turn_on(&a, &[SO_PASSCRED]);
    send(&a, b"x", 0).unwrap();
    set_int(&b, SOL_SOCKET, SO_PASSCRED, 1).unwrap();
    let (_, _, messages) = receive_control(&b, &mut [0], ROOM);
    assert_eq!(ids(&messages[0].1)[0], std::process::id());
}

/// Too little room cuts the credentials, and makes no descriptor.
fn cut(kind: i32) {
    let [a, b] = pair(kind);
    turn_on(&b, &[SO_PASSPIDFD, SO_PASSCRED]);
    let lengths = [0, 8, 20, 28, 48, 52];
    let got = lengths.map(|room| {
        send(&a, b"x", 0).unwrap();
        let (_, flags, messages) = receive_control(&b, &mut [0], room);
        let sizes: Vec<_> = messages.iter().map(|(_, data)| data.len()).collect();
        for (kind, data) in messages {
            if kind == SCM_PIDFD {
                files(&data);
            }
        }
        (flags & MSG_CTRUNC != 0, sizes)
    });
    let none = || (true, vec![]);
    let cred = || (true, vec![12]);
    let whole = (false, vec![12, 4]);
    assert_eq!(
        got,
        [none(), none(), (true, vec![4]), cred(), cred(), whole]
    );
}

/// Files do not go to who has turned them off, and everything else does.
fn refused(kind: i32) {
    let [a, b] = pair(kind);
    assert_eq!(get_int(&b, SOL_SOCKET, SO_PASSRIGHTS).unwrap(), 1);
    set_int(&b, SOL_SOCKET, SO_PASSRIGHTS, 0).unwrap();
    must_fail(
        try_send_files(&a, b"x", &[&a]),
        EPERM,
        "files sent to a socket without them",
    );
    send(&a, b"y", 0).unwrap();
    let mut byte = [0];
    assert_eq!(recv(&b, &mut byte, MSG_DONTWAIT).unwrap(), 1);
    assert_eq!(&byte, b"y");
    send_files(&b, b"x", &[&a]);
}

/// Claimed credentials are on all of a long write.
fn claimed() {
    const LENGTH: usize = 100_000;
    let [a, b] = pair(SOCK_STREAM);
    turn_on(&b, &[SO_PASSCRED]);
    let claimed = Ucred {
        pid: 1,
        uid: 1234,
        gid: 4321,
    };
    ucred::send_all(&a, &vec![1; LENGTH], Some(claimed)).unwrap();
    let (count, _, messages) = receive_control(&b, &mut vec![0; 2 * LENGTH], ROOM);
    assert_eq!(count, LENGTH);
    assert_eq!(ids(&messages[0].1), [1, 1234, 4321]);
}

/// The groups of who made the pair, not those it has later.
fn groups() {
    let set = |groups: &[u32]| {
        let args = [groups.len() as u64, groups.as_ptr() as u64, 0, 0];
        assert_eq!(call(Sys::setgroups, args), Ok(0));
    };
    set(&[7, 70_000, 12]);
    let [a, _b] = pair(SOCK_STREAM);
    set(&[]);
    let mut groups = [0u32; 4];
    let mut get = |room: u32| {
        let mut length = room;
        let args = [
            a.as_raw_fd() as u64,
            SOL_SOCKET as u64,
            SO_PEERGROUPS as u64,
            groups.as_mut_ptr() as u64,
            (&raw mut length) as u64,
        ];
        (call(Sys::getsockopt, args), length)
    };
    assert_eq!(get(8), (Err(ERANGE), 12));
    assert_eq!(get(16), (Ok(0), 12));
    assert_eq!(groups, [7, 12, 70_000, 0]);
}
