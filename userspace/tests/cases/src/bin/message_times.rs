//! `SO_TIMESTAMP` and its relatives: a receive tells when the message came,
//! on every kind of socket that gets messages.

use std::fs::File;
use std::io::Write;
use std::net::UdpSocket;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cases::identity::{expect, must};
use cases::net::{
    self, get_int, if_index, set_int, socket_of, Iovec, MsgHdr, AF_INET, SOCK_DGRAM, SOCK_RAW,
    SOL_SOCKET,
};
use cases::networks::eventually;
use cases::packet::{bound, ETH_P_IP};
use cases::raw::{call, Sys};

const TIMESTAMP: i32 = 29;
const TIMESTAMPNS: i32 = 35;
const TIMESTAMP_NEW: i32 = 63;
const TIMESTAMPNS_NEW: i32 = 64;
const OPTIONS: [i32; 4] = [TIMESTAMP, TIMESTAMPNS, TIMESTAMP_NEW, TIMESTAMPNS_NEW];

const SO_PASSCRED: i32 = 16;
const SCM_CREDENTIALS: i32 = 2;
const IPPROTO_UDP: i32 = 17;
const AF_UNIX: u64 = 1;
const SOCK_SEQPACKET: u64 = 5;

fn now() -> Duration {
    must(SystemTime::now().duration_since(UNIX_EPOCH), "the time")
}

/// Receives a message, and returns the type and the data of each control
/// message of `SOL_SOCKET` that comes with it.
fn receive(what: &str, socket: &OwnedFd) -> Vec<(i32, Vec<u8>)> {
    let readable = must(net::poll_one(socket, net::POLLIN, 2000), what);
    expect(readable, net::POLLIN, what);
    let (mut data, mut control) = ([0u8; 256], [0u64; 16]);
    let mut vector = Iovec {
        base: data.as_mut_ptr().cast(),
        len: data.len(),
    };
    let mut header = MsgHdr::new(&mut vector, None);
    header.control = control.as_mut_ptr().cast();
    header.controllen = size_of_val(&control) as u32;
    // SAFETY: the header names buffers of the lengths it gives.
    let got = unsafe { net::raw::recvmsg(socket.as_raw_fd(), &mut header, 0) };
    expect(got > 0, true, "recvmsg");
    let bytes: Vec<u8> = control.iter().flat_map(|word| word.to_ne_bytes()).collect();
    let mut rest = &bytes[..header.controllen as usize];
    let mut told = Vec::new();
    while rest.len() >= 16 {
        let word = |at: usize| i32::from_ne_bytes(rest[at..at + 4].try_into().unwrap());
        let length = word(0) as usize;
        expect(word(8), SOL_SOCKET, "the level");
        told.push((word(12), rest[16..length].to_vec()));
        rest = &rest[length.next_multiple_of(8)..];
    }
    told
}

/// The time that `data` says for the option `name`.
fn time(name: i32, data: &[u8]) -> Duration {
    expect(data.len(), 16, "the length of a time");
    let [seconds, part] = [0, 8].map(|at| u64::from_ne_bytes(data[at..at + 8].try_into().unwrap()));
    let in_nanos = [TIMESTAMPNS, TIMESTAMPNS_NEW].contains(&name);
    let most = if in_nanos { 1_000_000_000 } else { 1_000_000 };
    expect(part < most, true, "the part of a second");
    let nanos = if in_nanos { part } else { part * 1000 };
    Duration::new(seconds, nanos as u32)
}

/// What `send` sends is received on `socket` with the time it came.
fn tells(what: &str, socket: &OwnedFd, send: &dyn Fn()) {
    let set = |name, value| must(set_int(socket, SOL_SOCKET, name, value), what);
    let get = |name| must(get_int(socket, SOL_SOCKET, name), what);
    expect(OPTIONS.map(get), [0; 4], what);
    send();
    expect(receive(what, socket), vec![], what);
    for name in OPTIONS {
        set(name, 7);
        expect(get(name), 1, what);
        expect(get(TIMESTAMP), i32::from(name == TIMESTAMP), what);
        // Linux begins to look at the clock some time after the option asks
        // for it, and until then takes the time of the receive.
        eventually(what, || {
            let before = now();
            send();
            let after = now();
            std::thread::sleep(Duration::from_millis(2));
            let told = receive(what, socket);
            expect(told.len(), 1, what);
            expect(told[0].0, name, what);
            let came = time(name, &told[0].1);
            // A microsecond may have been cut short.
            expect(came + Duration::from_micros(1) > before, true, what);
            came <= after
        });
    }
    send();
    set(TIMESTAMP, 0);
    expect(OPTIONS.map(get), [0; 4], what);
    expect(receive(what, socket), vec![], what);
    let early = now();
    send();
    set(TIMESTAMPNS, 1);
    let told = receive(what, socket);
    expect(told.len(), 1, what);
    let came = time(TIMESTAMPNS, &told[0].1);
    expect(came >= early && came <= now(), true, what);
    set(TIMESTAMPNS, 0);
}

fn of_unix() {
    let (near, far) = must(UnixDatagram::pair(), "a pair");
    let far = OwnedFd::from(far);
    tells("a datagram", &far, &|| {
        must(near.send(b"x"), "send");
    });

    let mut pair = [0i32; 2];
    let args = [AF_UNIX, SOCK_SEQPACKET, 0, pair.as_mut_ptr() as u64];
    must(call(Sys::socketpair, args), "a pair");
    // SAFETY: both descriptors are new.
    let [near, far] = pair.map(|fd| unsafe { OwnedFd::from_raw_fd(fd) });
    let near = File::from(near);
    tells("a record", &far, &|| {
        must((&near).write_all(b"x"), "send");
    });

    // With credentials, the time comes first.
    must(set_int(&far, SOL_SOCKET, SO_PASSCRED, 1), "SO_PASSCRED");
    must(set_int(&far, SOL_SOCKET, TIMESTAMP, 1), "SO_TIMESTAMP");
    must((&near).write_all(b"x"), "send");
    let kinds: Vec<i32> = receive("a record", &far)
        .iter()
        .map(|(kind, _)| *kind)
        .collect();
    expect(kinds, vec![TIMESTAMP, SCM_CREDENTIALS], "both");

    // The bytes of a stream have no time of their own.
    let (near, far) = must(UnixStream::pair(), "a pair");
    let far = OwnedFd::from(far);
    must(set_int(&far, SOL_SOCKET, TIMESTAMP, 1), "SO_TIMESTAMP");
    must((&near).write_all(b"x"), "send");
    expect(receive("a stream", &far), vec![], "a stream");
}

fn of_the_internet() {
    for address in ["127.0.0.1:0", "[::1]:0"] {
        let there = must(UdpSocket::bind(address), "bind");
        let to = must(there.local_addr(), "its address");
        let here = must(UdpSocket::bind(address), "bind");
        let there = OwnedFd::from(there);
        tells(address, &there, &|| {
            must(here.send_to(b"x", to), "send");
        });
    }
    let sink = must(UdpSocket::bind("127.0.0.1:0"), "bind");
    let to = must(sink.local_addr(), "its address");
    let here = must(UdpSocket::bind("127.0.0.1:0"), "bind");
    let send = || {
        must(here.send_to(b"x", to), "send");
    };
    let raw = must(socket_of(AF_INET, SOCK_RAW, IPPROTO_UDP), "a raw socket");
    tells("a raw socket", &raw, &send);
    drop(raw);
    let packets = bound(SOCK_DGRAM, ETH_P_IP, if_index("lo"));
    tells("a packet socket", &packets, &send);
}

fn main() {
    of_unix();
    of_the_internet();
}
