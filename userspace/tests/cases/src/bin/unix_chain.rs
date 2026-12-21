//! Closes a socket whose queue holds a socket whose queue holds another, and
//! so on a thousand times: by hand, and as a process exits.

use std::io::Read;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;

use cases::identity::expect;
use cases::supervise::{put_down, sleeper};
use cases::unix::{pair, send_files};

const SOCK_STREAM: i32 = 1;
const LINKS: usize = 1000;

fn main() {
    let (first, last) = chain();
    drop(last);
    ended(first);

    let (first, last) = chain();
    let holder = sleeper();
    drop(last);
    put_down(holder);
    ended(first);
}

/// The peer of the socket at the far end of a chain, and the only
/// descriptor that keeps the chain.
fn chain() -> (OwnedFd, OwnedFd) {
    let [mut last, first] = pair(SOCK_STREAM);
    for _ in 0..LINKS {
        let [next, sender] = pair(SOCK_STREAM);
        send_files(&sender, b"x", &[&last]);
        last = next;
    }
    (first, last)
}

/// Fails unless the peer of `socket` is closed.
fn ended(socket: OwnedFd) {
    let mut rest = Vec::new();
    let read = UnixStream::from(socket).read_to_end(&mut rest);
    expect(read.ok(), Some(0), "what the far end of a chain reads");
}
