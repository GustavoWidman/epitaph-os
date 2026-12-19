//! SIOCINQ counts every packet on a sequenced socket and refuses a listener.

use cases::net::*;
use cases::raw::{call, Sys, EINVAL};
use cases::unix::*;
use std::os::fd::AsRawFd;

fn queued(end: &impl AsRawFd) -> Result<i32, i32> {
    let mut bytes = 0i32;
    call(
        Sys::ioctl,
        [end.as_raw_fd() as u64, 0x541b, (&raw mut bytes) as u64],
    )?;
    Ok(bytes)
}

fn main() {
    const SO_INQ: i32 = 84;
    const ENOPROTOOPT: i32 = 92;
    for kind in [SOCK_DGRAM, SOCK_SEQPACKET] {
        let [a, b] = pair(kind);
        must_fail(
            set_int(&b, SOL_SOCKET, SO_INQ, 1),
            ENOPROTOOPT,
            "SO_INQ on a packet socket",
        );
        send(&a, b"p", 0).unwrap();
        send(&a, b"q", 0).unwrap();
        let (count, flags, control) = receive_control(&b, &mut [0], 24);
        assert_eq!((count, flags), (1, 0));
        assert!(control.is_empty());
        assert_eq!(queued(&b), Ok(1));
    }

    for _ in 0..10 {
        for kind in KINDS {
            let [a, b] = pair(kind);
            send(&a, b"ab", 0).unwrap();
            send(&a, b"cde", 0).unwrap();
            assert_eq!(queued(&b), Ok(if kind == SOCK_DGRAM { 2 } else { 5 }));
            assert_eq!(recv(&b, &mut [0; 2], 0).unwrap(), 2);
            assert_eq!(queued(&b), Ok(3));
        }
        for kind in [SOCK_STREAM, SOCK_SEQPACKET] {
            let listener = socket(AF_UNIX, kind).unwrap();
            bind_raw(&listener, &(AF_UNIX as u16)).unwrap();
            listen(&listener, 1).unwrap();
            assert_eq!(queued(&listener), Err(EINVAL));
        }
    }
}
