//! A file that `sendfile` sends over a network leaves in packets of many pages,
//! which the card cuts into segments, and not in one for each page.

use std::fs::File;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::{AsRawFd, OwnedFd};
use std::thread;

use cases::fail;
use cases::identity::expect;
use cases::namespaces::must;
use cases::net::{
    if_index, pattern, recv_from_raw, set_opt, IPPROTO_TCP, MSG_DONTWAIT, MSG_TRUNC, SOCK_DGRAM,
    SOL_SOCKET, TCP_CORK, TCP_NODELAY,
};
use cases::networks::Machine;
use cases::packet::{bound, SockaddrLl, ETH_P_ALL, ETH_P_IP, PACKET_OUTGOING};
use cases::raw::{call, Sys};

const SIZE: usize = 1 << 20;
const PATH: &str = "/tmp/sendfile-packets";
/// What nginx sends before the file, with `tcp_nopush`.
const HEADER: [u8; 250] = [b'h'; 250];
/// The least that a packet has on average.
const AVERAGE: usize = 32 << 10;
/// What else the machine does may cut some packets short.
const TRIES: usize = 10;

fn main() {
    let bytes = pattern(1, SIZE);
    must(std::fs::write(PATH, &bytes), PATH);
    let file = must(File::open(PATH), PATH);
    let (one, other) = (Machine::new(), Machine::new());
    one.join("a", &other, "b");
    one.address("a", "10.3.0.1/24");
    other.address("b", "10.3.0.2/24");
    for (what, option) in [("plain", None), ("nodelay", Some(TCP_NODELAY))] {
        let sender = connect(&one, &other, bytes.clone());
        if let Some(option) = option {
            set(&sender.0, option, 1);
        }
        is_large(&one, what, &sender.0, || sendfile(&sender.0, &file));
        ends(sender);
    }
    let sender = connect(&one, &other, [&HEADER[..], &bytes].concat());
    is_large(&one, "after a header", &sender.0, || {
        set(&sender.0, TCP_CORK, 1);
        must((&sender.0).write_all(&HEADER), "a header");
        sendfile(&sender.0, &file);
        set(&sender.0, TCP_CORK, 0);
    });
    ends(sender);
    must(std::fs::remove_file(PATH), PATH);
}

type Sender = (TcpStream, thread::JoinHandle<()>);

/// A connection between the machines, whose other end wants `bytes` again and
/// again.
fn connect(one: &Machine, other: &Machine, bytes: Vec<u8>) -> Sender {
    let listener = other.on(|| must(TcpListener::bind("10.3.0.2:0"), "bind"));
    let address = must(listener.local_addr(), "an address");
    let sender = one.on(|| must(TcpStream::connect(address), "connect"));
    let (mut receiver, _) = must(listener.accept(), "accept");
    let reader = thread::spawn(move || {
        let mut got = vec![0; bytes.len()];
        loop {
            match must(receiver.read(&mut got[..1]), "read") {
                0 => return,
                _ => must(receiver.read_exact(&mut got[1..]), "read"),
            }
            if got != bytes {
                fail("the file came as something else");
            }
        }
    });
    (sender, reader)
}

fn ends((sender, reader): Sender) {
    drop(sender);
    let end = reader.join();
    end.unwrap_or_else(|_| fail("the reader panicked"));
}

fn set(on: &TcpStream, option: i32, value: i32) {
    must(set_opt(on, IPPROTO_TCP, option, &value), "setsockopt");
}

fn sendfile(to: &TcpStream, file: &File) {
    let mut offset = 0i64;
    let args = [
        to.as_raw_fd() as u64,
        file.as_raw_fd() as u64,
        &raw mut offset as u64,
        SIZE as u64,
    ];
    let sent = call(Sys::sendfile, args);
    expect((sent, offset), (Ok(SIZE as u64), SIZE as i64), "sendfile");
}

/// Checks the packets that `send` makes on interface `a`. The first rounds open
/// the congestion window.
fn is_large(machine: &Machine, what: &str, sender: &TcpStream, send: impl Fn()) {
    // Only who listens to every protocol gets what leaves.
    let tap = machine.on(|| bound(SOCK_DGRAM, ETH_P_ALL, if_index("a")));
    const SO_RCVBUFFORCE: i32 = 33;
    let room = 16 << 20;
    must(set_opt(&tap, SOL_SOCKET, SO_RCVBUFFORCE, &room), "a buffer");
    let mut best = Vec::new();
    for _ in 0..TRIES {
        send();
        has_arrived(sender);
        let sizes = seen(&tap);
        let total: usize = sizes.iter().sum();
        expect(total >= SIZE, true, "every byte leaves in a packet");
        if total >= AVERAGE * sizes.len() {
            return;
        }
        if best.is_empty() || sizes.len() < best.len() {
            best = sizes;
        }
    }
    fail(format!("{what}: {} packets, of {best:?}", best.len()));
}

/// Waits until the other end has all that was sent.
fn has_arrived(sender: &TcpStream) {
    const TIOCOUTQ: u64 = 0x5411;
    let mut left = 1i32;
    while left > 0 {
        let args = [sender.as_raw_fd() as u64, TIOCOUTQ, &raw mut left as u64];
        must(call(Sys::ioctl, args), "TIOCOUTQ");
        thread::yield_now();
    }
}

/// The bytes that each packet carried that left since the last call.
fn seen(tap: &OwnedFd) -> Vec<usize> {
    let mut sizes = Vec::new();
    let mut packet = [0; 60];
    while let Ok((length, from)) =
        recv_from_raw::<SockaddrLl>(tap, &mut packet, MSG_TRUNC | MSG_DONTWAIT)
    {
        if from.pkttype != PACKET_OUTGOING || from.protocol != ETH_P_IP.to_be() {
            continue;
        }
        let headers = 20 + usize::from(packet[32] >> 4) * 4;
        if length > headers {
            sizes.push(length - headers);
        }
    }
    sizes
}
