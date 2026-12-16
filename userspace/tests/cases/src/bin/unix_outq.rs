//! Outstanding writes stay charged to the sender until the receiver drains them.

use cases::net::*;
use cases::raw::{call, Sys};
use cases::unix::*;
use std::os::fd::AsRawFd;

fn outstanding(end: &impl AsRawFd) -> i32 {
    let mut bytes = -1i32;
    assert_eq!(
        call(
            Sys::ioctl,
            [end.as_raw_fd() as u64, 0x5411, (&raw mut bytes) as u64]
        ),
        Ok(0)
    );
    bytes
}

fn main() {
    for _ in 0..10 {
        for kind in KINDS {
            let [a, b] = pair(kind);
            assert_eq!(outstanding(&a), 0);
            send(&a, b"abc", 0).unwrap();
            assert!(outstanding(&a) >= 3);
            assert_eq!(outstanding(&b), 0);
            recv(&b, &mut [0; 3], MSG_PEEK).unwrap();
            assert!(outstanding(&a) >= 3);
            recv(&b, &mut [0; 3], 0).unwrap();
            assert_eq!(outstanding(&a), 0);
        }
    }
}
