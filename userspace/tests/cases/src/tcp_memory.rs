//! The memory of all TCP sockets of the machine: how much there is, how much
//! there may be, and connections that take it.

use std::io::{ErrorKind, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::thread::available_parallelism;

use crate::identity::must;
use crate::net::*;
use crate::networks::Machine;
use crate::turns::is_epitaph;

pub const PAGE: usize = 4096;
pub const TCP_USER_TIMEOUT: i32 = 18;
pub const MARKS: &str = "/proc/sys/net/ipv4/tcp_mem";

pub fn read(path: &str) -> String {
    must(std::fs::read_to_string(path), path)
}

/// The three marks, in pages.
pub fn marks() -> [usize; 3] {
    let text = read(MARKS);
    let marks: Vec<usize> = text
        .split_whitespace()
        .map(|mark| must(mark.parse(), "a number"))
        .collect();
    let what = format!("three marks: {marks:?}");
    marks.try_into().unwrap_or_else(|_| crate::fail(what))
}

/// The marks as they were, which come back when this goes.
pub struct Kept([usize; 3]);

impl Kept {
    /// Has all sockets together keep at most `pages`.
    pub fn limit(pages: usize) -> Kept {
        let kept = Kept(marks());
        let all = format!("{pages} {pages} {pages}");
        must(std::fs::write(MARKS, all), "the marks");
        kept
    }
}

impl Drop for Kept {
    fn drop(&mut self) {
        let [low, pressure, high] = self.0;
        let _ = std::fs::write(MARKS, format!("{low} {pressure} {high}"));
    }
}

/// The pages that all TCP sockets keep.
pub fn pages() -> usize {
    let text = read("/proc/thread-self/net/sockstat");
    let tcp = text.lines().find(|line| line.starts_with("TCP:"));
    let (_, pages) = tcp.and_then(|line| line.split_once(" mem ")).expect("mem");
    must(pages.trim().parse(), "a number")
}

/// How many pages `count` connections may keep that [`pages`] does not have.
/// The first page that one hands over directly does not count, and each CPU of
/// Linux has up to a megabyte that it counts later.
pub fn late(count: usize) -> usize {
    match is_epitaph() {
        true => 2 * count,
        false => must(available_parallelism(), "CPUs").get() * (1 << 20) / PAGE,
    }
}

/// A connection of `machine` to `address`. Segments carry its data if
/// `segments`, where the ends may otherwise do without.
pub fn writer(machine: &Machine, address: SocketAddr, segments: bool) -> TcpStream {
    let writer = machine.on(|| must(TcpStream::connect(address), "connect"));
    if segments {
        let time = set_int(&writer, IPPROTO_TCP, TCP_USER_TIMEOUT, 60_000);
        must(time, "TCP_USER_TIMEOUT");
    }
    writer
}

/// Writes `data` over and over until there is no room for more, and says how
/// many bytes went.
pub fn fill(writer: &mut TcpStream, data: &[u8]) -> usize {
    must(writer.set_nonblocking(true), "nonblocking");
    let mut written = 0;
    loop {
        match writer.write(&data[written % data.len()..]) {
            Ok(count) => written += count,
            Err(error) if error.kind() == ErrorKind::WouldBlock => return written,
            Err(error) => crate::fail(format!("write: {error}")),
        }
    }
}

/// `count` connections of `machine` in which more was written than there is
/// room for, and how many pages that is. Nobody reads or looks at the other
/// ends.
pub fn full(
    machine: &Machine,
    listener: &TcpListener,
    count: usize,
    segments: bool,
) -> (Vec<TcpStream>, usize) {
    let address = must(listener.local_addr(), "an address");
    let mut written = 0;
    let writers = (0..count).map(|_| {
        let mut writer = writer(machine, address, segments);
        written += fill(&mut writer, &[7; 32 << 10]);
        writer
    });
    let writers = writers.collect();
    (writers, written / PAGE)
}
