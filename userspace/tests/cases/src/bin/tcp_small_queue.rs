//! A connection that has a long write to send over a slow interface leaves no
//! more than a few packets waiting there, so that others need not wait behind
//! them and none is dropped, and keeps the interface busy.

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::expect;
use cases::namespaces::must;
use cases::networks::Machine;

/// Bytes a second, and how many may wait for it: less than a window grows to.
const RATE: u32 = 2_000_000;
const LIMIT: u32 = 400_000;
/// One packet of the largest size that is on its way, two that wait, and the
/// headers of what they are cut into.
const MOST: u32 = 210_000;
const LENGTH: usize = 4_000_000;

/// Does what is possible of `step`, which returns the bytes it moved.
fn go_on(step: std::io::Result<usize>, what: &str) -> usize {
    match step {
        Err(error) if error.kind() == ErrorKind::WouldBlock => 0,
        done => must(done, what),
    }
}

fn main() {
    let (here, there) = (Machine::new(), Machine::new());
    here.join("out", &there, "in");
    here.address("out", "10.9.0.1/24");
    there.address("in", "10.9.0.2/24");
    here.slow_down("out", RATE, LIMIT);

    let listener = there.on(|| must(TcpListener::bind("10.9.0.2:7000"), "bind"));
    let mut sender = here.on(|| must(TcpStream::connect("10.9.0.2:7000"), "connect"));
    let (mut receiver, _) = must(listener.accept(), "accept");
    must(sender.set_nonblocking(true), "O_NONBLOCK");
    must(receiver.set_nonblocking(true), "O_NONBLOCK");

    let data = vec![7; 1 << 16];
    let mut buffer = vec![0; 1 << 16];
    let (mut sent, mut arrived, mut most) = (0, 0, 0);
    let (mut looks, mut empty) = (0, 0);
    let end = Instant::now() + Duration::from_secs(8);
    while arrived < LENGTH {
        let left = data.len().min(LENGTH - sent);
        if left > 0 {
            sent += go_on(sender.write(&data[..left]), "write");
        }
        arrived += go_on(receiver.read(&mut buffer), "read");
        let (waiting, dropped) = here.backlog("out");
        expect(dropped, 0, "dropped packets");
        most = most.max(waiting);
        // Between the first packets and the last ones there is always one.
        if arrived > LENGTH / 4 && sent < LENGTH {
            looks += 1;
            empty += u32::from(waiting == 0);
        }
        if Instant::now() > end {
            fail(format!("{arrived} bytes arrived, {sent} were sent"));
        }
        thread::sleep(Duration::from_millis(1));
    }
    println!("{most} bytes waited at most, none in {empty} of {looks} looks");
    assert!(most <= MOST, "{most} bytes waited");
    assert!(empty * 4 < looks, "nothing waited in {empty} of {looks}");
}
