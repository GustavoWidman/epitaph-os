//! Receives with buffers far larger than what is there: a call costs what it
//! gets, and `MSG_WAITALL` fills a buffer of any size.

use std::hint::black_box;
use std::os::fd::OwnedFd;
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::net::*;
use cases::unix::*;

const LARGE: usize = 1 << 20;
const CALLS: u32 = 500;

/// The least time that `CALLS` receives of one byte into `buf` took.
fn cost(from: &OwnedFd, to: &OwnedFd, buf: &mut [u8]) -> Duration {
    let round = |buf: &mut [u8]| {
        let start = Instant::now();
        for _ in 0..CALLS {
            send(from, b"x", 0).unwrap();
            assert_eq!(recv(to, black_box(&mut *buf), 0).unwrap(), 1);
            must_fail(
                recv(to, black_box(&mut *buf), MSG_DONTWAIT),
                EAGAIN,
                "empty",
            );
        }
        start.elapsed()
    };
    (0..5).map(|_| round(buf)).min().unwrap()
}

fn large_buffers_cost_nothing() {
    let [a, b] = pair(SOCK_STREAM);
    let small = cost(&a, &b, &mut [0; 64]);
    let large = cost(&a, &b, &mut vec![0; LARGE]);
    println!("{CALLS} receives: {small:?} into 64 bytes, {large:?} into {LARGE}");
    if large > 3 * small {
        fail(format!(
            "a large buffer took {large:?}, a small one {small:?}"
        ));
    }
}

fn a_buffer_fills() {
    let data: Vec<u8> = (0..3 * LARGE + 5).map(|at| (at % 251) as u8).collect();
    let [a, b] = pair(SOCK_STREAM);
    thread::scope(|scope| {
        let writer = scope.spawn(|| {
            for part in data.chunks(100_000) {
                assert_eq!(send(&a, part, 0).unwrap(), part.len());
            }
        });
        let mut read = vec![0; data.len()];
        assert_eq!(recv(&b, &mut read, MSG_WAITALL).unwrap(), data.len());
        assert!(read == data);
        writer.join().unwrap();
    });
    // Fewer bytes come, and then the end.
    send(&a, &data[..70_000], 0).unwrap();
    drop(a);
    let mut read = vec![0; data.len()];
    assert_eq!(recv(&b, &mut read, MSG_WAITALL).unwrap(), 70_000);
    assert!(read[..70_000] == data[..70_000]);
    assert_eq!(recv(&b, &mut read, MSG_WAITALL).unwrap(), 0);
}

/// A peek sees what more than one message has, and leaves it.
fn a_peek_leaves_all() {
    let [a, b] = pair(SOCK_STREAM);
    send(&a, &[1; 5000], 0).unwrap();
    send(&a, &[2; 5000], 0).unwrap();
    for flags in [MSG_PEEK, MSG_PEEK, 0] {
        let mut read = vec![0; LARGE];
        assert_eq!(recv(&b, &mut read, flags).unwrap(), 10_000);
        assert!(read[..5000] == [1; 5000] && read[5000..10_000] == [2; 5000]);
    }
    must_fail(recv(&b, &mut [0], MSG_DONTWAIT), EAGAIN, "all of it read");
}

fn main() {
    a_buffer_fills();
    a_peek_leaves_all();
    large_buffers_cost_nothing();
}
