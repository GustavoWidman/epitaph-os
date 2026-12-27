//! A send that has sent a part when the other end resets the connection says how
//! much that was. The next one tells of the reset, and the one after that finds
//! the connection closed.

use std::fs::File;
use std::io::{ErrorKind, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread::{sleep, spawn};
use std::time::Duration;

use cases::identity::{expect, must};
use cases::net::{send, set_int, set_opt, MSG_NOSIGNAL, SOL_SOCKET, SO_LINGER, SO_SNDBUF};
use cases::sys;

/// More than there is room for.
const LONG: usize = 32 << 20;

static SIGNALS: AtomicU32 = AtomicU32::new(0);

extern "C" fn count(_signal: i32) {
    SIGNALS.fetch_add(1, Ordering::Relaxed);
}

fn main() {
    let handler = count as extern "C" fn(i32) as usize;
    sys::set_handler(sys::SIGPIPE, handler, 0);
    // With little room no step of a send is done whole.
    for (by_write, room) in [
        (true, None),
        (true, Some(1 << 16)),
        (false, None),
        (false, Some(1 << 16)),
    ] {
        let listener = must(TcpListener::bind("127.0.0.1:0"), "a listener");
        let to = must(listener.local_addr(), "its address");
        let near = must(TcpStream::connect(to), "a connection");
        let (far, _) = must(listener.accept(), "accept");
        if let Some(room) = room {
            must(set_int(&near, SOL_SOCKET, SO_SNDBUF, room), "SO_SNDBUF");
        }
        let bytes = vec![7; LONG];
        let resets = spawn(move || {
            must(far.peek(&mut [0]), "the first of it");
            sleep(Duration::from_millis(200));
            must(set_opt(&far, SOL_SOCKET, SO_LINGER, &[1, 0]), "SO_LINGER");
        });
        let mut file = File::from(OwnedFd::from(must(near.try_clone(), "dup")));
        // The write of `TcpStream` is a send without a signal.
        let mut once = |bytes: &[u8]| {
            let sent = match by_write {
                true => file.write(bytes),
                false => send(&near, bytes, MSG_NOSIGNAL),
            };
            sent.map_err(|error| error.kind())
        };
        let count = must(once(&bytes), "a send that the reset ends");
        expect((1..LONG).contains(&count), true, "that it sent a part");
        expect(once(b"x"), Err(ErrorKind::ConnectionReset), "the next send");
        expect(SIGNALS.swap(0, Ordering::Relaxed), 0, "signals until then");
        expect(once(b"x"), Err(ErrorKind::BrokenPipe), "the one after that");
        let signals = SIGNALS.swap(0, Ordering::Relaxed);
        expect(signals, u32::from(by_write), "signals of that one");
        must(resets.join().map_err(|_| "it failed"), "the other end");
    }
}
