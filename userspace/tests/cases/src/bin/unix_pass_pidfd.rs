//! SO_PASSPIDFD supplies a process descriptor with the message.

use cases::net::*;
use cases::unix::*;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

const SO_PASSPIDFD: i32 = 76;
const SCM_PIDFD: i32 = 4;

fn main() {
    for _ in 0..10 {
        for kind in KINDS {
            let [a, b] = pair(kind);
            set_int(&b, SOL_SOCKET, SO_PASSPIDFD, 1).unwrap();
            send(&a, b"x", 0).unwrap();
            let mut byte = 0u8;
            let mut vector = Iovec {
                base: (&raw mut byte).cast(),
                len: 1,
            };
            let mut header = MsgHdr::new(&mut vector, None);
            let mut control = [0i32; 6];
            header.control = control.as_mut_ptr().cast();
            header.controllen = 24;
            // SAFETY: the header names the live byte and control array.
            let count = unsafe { raw::recvmsg(b.as_raw_fd(), &mut header, MSG_DONTWAIT) };
            assert_eq!(count, 1);
            assert_eq!(control[..4], [20, 0, SOL_SOCKET, SCM_PIDFD]);
            // SAFETY: SCM_PIDFD installed this descriptor for us.
            let process = unsafe { OwnedFd::from_raw_fd(control[4]) };
            assert_eq!(fcntl_get(&process, F_GETFD).unwrap(), FD_CLOEXEC);
            let info =
                std::fs::read_to_string(format!("/proc/self/fdinfo/{}", process.as_raw_fd()))
                    .unwrap();
            assert!(info
                .lines()
                .any(|line| line == format!("Pid:\t{}", std::process::id())));
        }
    }
}
