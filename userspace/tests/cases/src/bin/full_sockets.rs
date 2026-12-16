//! Two plain sockets of one machine whose buffers are nearly full do not
//! answer each other's acknowledgments for ever.
//!
//! What one end writes first goes to the other without segments, and leaves 63
//! bytes of room, which is no window once it is rounded to the scale of the
//! connection. Socket filters that keep everything have the rest go by
//! segments.

use std::{
    io::{Read, Write},
    net::TcpStream,
    os::fd::AsRawFd,
    thread,
    time::{Duration, Instant},
};

use cases::{
    cpu::{need, pin},
    fail,
    identity::{expect, must},
    packet::{attach, insn, RET_K},
    raw::{call, Sys},
    sys,
    turns::{noise, pair},
};

const BUFFER: usize = 1 << 20;
const LEFT: usize = 63;
/// More than one segment, so that the first try after a loss is not all.
const ANSWER: usize = 300_000;
const FIRST: usize = 100;
/// What a second of this may take.
const MOST: u64 = 10_000;

fn main() {
    let cpus = need(2);
    pin(cpus[0]);
    let before = segments();
    let child = sys::spawn(|| {
        pin(cpus[1]);
        let (near, far) = pair("127.0.0.1");
        for end in [&near, &far] {
            must(end.set_nonblocking(true), "nonblocking");
        }
        let data = noise(BUFFER, 3);
        // Past the window that the connection began with.
        write(&near, &data[..4096]);
        thread::sleep(Duration::from_millis(5));
        let read = must((&far).read(&mut [0; 4096]), "read");
        if read != 4096 {
            fail(format!("read {read} of 4096 bytes"));
        }
        // The first bytes put the edge of every window that is rounded down
        // where the room for the last ones begins.
        write(&near, &data[..128 - LEFT]);
        thread::sleep(Duration::from_millis(5));
        write(&near, &data[128 - LEFT..BUFFER - LEFT]);
        for end in [&near, &far] {
            must(attach(end, &[insn(RET_K, 0, 0, u32::MAX)]), "a filter");
        }
        // The end with the full buffer waits for an acknowledgment first, so
        // that it is the first to try again. The one it gets comes with the
        // bytes it has no room for.
        let mut tries = 0;
        while unacknowledged(&far) == 0 {
            tries += 1;
            if tries > 100 {
                fail("every segment is acknowledged at once");
            }
            write(&far, &data[..FIRST]);
        }
        thread::sleep(Duration::from_millis(5));
        write(&near, &data[BUFFER - LEFT..]);
        write(&far, &data[..ANSWER]);
        thread::sleep(Duration::from_secs(2));
        0
    });
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(1500) {
        thread::sleep(Duration::from_millis(50));
        let sent = segments() - before;
        if sent > MOST {
            // SAFETY: the process is this one's child.
            unsafe { sys::kill(child, 9) };
            let first = start.elapsed();
            thread::sleep(Duration::from_secs(1));
            let more = segments() - before - sent;
            fail(format!(
                "two idle sockets sent {sent} segments in {first:?}, and {more} in the second \
                 after their process was killed"
            ));
        }
    }
    println!("{} segments", segments() - before);
    expect(
        sys::wait(child),
        0,
        "the end of the process with the sockets",
    );
}

fn write(mut socket: &TcpStream, data: &[u8]) {
    let written = must(socket.write(data), "write");
    if written < data.len() {
        fail(format!("room for {written} of {} bytes", data.len()));
    }
}

/// The segments that `socket` sent and keeps for another try, of `TCP_INFO`.
fn unacknowledged(socket: &TcpStream) -> u32 {
    const TCP: u64 = 6;
    const TCP_INFO: u64 = 11;
    let mut info = [0u32; 7];
    let mut len = size_of_val(&info) as u32;
    let (info_at, len_at) = (&raw mut info as u64, &raw mut len as u64);
    let args = [socket.as_raw_fd() as u64, TCP, TCP_INFO, info_at, len_at];
    must(call(Sys::getsockopt, args), "TCP_INFO");
    info[6]
}

/// How many TCP segments this machine has sent.
fn segments() -> u64 {
    let counters = must(std::fs::read_to_string("/proc/net/snmp"), "counters");
    let mut lines = counters.lines().filter(|line| line.starts_with("Tcp:"));
    let (names, values) = (lines.next(), lines.next());
    let at = names.and_then(|names| names.split(' ').position(|name| name == "OutSegs"));
    let value = at.and_then(|at| values?.split(' ').nth(at)?.parse().ok());
    value.unwrap_or_else(|| fail("no count of segments"))
}
