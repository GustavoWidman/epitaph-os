//! TUN devices of `network`, in the states that they can be in as a kernel
//! starts the next: with packets that nobody read, with headers of virtio, with
//! several queues, without a program. The far end of each tunnel is the program
//! that has it open: a packet comes back with its addresses in each other's
//! place, so what a connection sends to the far end gets to a listener here.

use std::collections::VecDeque;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::Arc;

use cases::ev::{EPOLLET, EPOLLIN};
use cases::fail;
use cases::identity::{expect, must};
use cases::net::{get_opt, if_index, send, TcpInfo, IPPROTO_TCP, MSG_DONTWAIT, SOCK_RAW, TCP_INFO};
use cases::netlink::IFLA_ADDRESS;
use cases::networks::{eventually, Machine, IFLA_LINKINFO};
use cases::packet::{bound, frame};
use cases::raw::{call, Sys, EAGAIN, EINPROGRESS};
use cases::sys::{self, Pid};
use cases::tunnel::*;
use disk::next::with_proc;
use disk::objects::{self, epoll, watch, ERR, IN};
use disk::together::{at, send as signal, Waiter, Words, Worker};
use disk::written::Rng;

use super::streams::{read_some, told, write_on, Look, PERIOD, SOON};
use super::{raw, Socket, SIGKILL};

const EBADFD: i32 = 77;
const IFLA_TXQLEN: u16 = 13;
const IFLA_CARRIER: u16 = 33;
const BARE: u16 = IFF_TUN | IFF_NO_PI;
const ALL_OFFLOADS: u64 = TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6;
/// The length of the header of virtio with the count of buffers.
const WITH_COUNT: usize = 12;
/// What Tailscale gives its interface.
const MTU: u32 = 1280;

pub const CASES: [fn(&mut Rng) -> Look; 10] = [
    waiting,
    full,
    with_segments_to_cut,
    with_several_queues,
    lasting,
    of_no_device,
    of_one_that_is_gone,
    watched,
    of_frames,
    with_routers,
];

/// The network of the machine, of which nothing is open after it. While `/proc`
/// is mounted.
fn on_machine<T>(ask: impl FnOnce(&Machine) -> T) -> T {
    ask(&Machine::of(1))
}

/// The two ends of a tunnel in the network `10.7.net`.
fn ends(net: u8) -> [Ipv4Addr; 2] {
    [1, 2].map(|end| Ipv4Addr::new(10, 7, net, end))
}

/// `tunnel` is up, and nobody but the test sends on it.
fn raise(tunnel: &Tunnel) {
    let name = &tunnel.name;
    let setting = format!("/proc/sys/net/ipv6/conf/{name}/disable_ipv6");
    must(fs::write(&setting, "1"), &setting);
    on_machine(|machine| machine.raise(name));
}

/// The same, with the address of the near end.
fn raise_in(net: u8, tunnel: &Tunnel) {
    let address = format!("{}/24", ends(net)[0]);
    on_machine(|machine| machine.address(&tunnel.name, &address));
    raise(tunnel);
}

fn raised(name: &str, flags: u16, net: u8) -> Tunnel {
    let tunnel = Tunnel::nonblocking(name, flags);
    raise_in(net, &tunnel);
    tunnel
}

fn is_there(name: &str) -> bool {
    on_machine(|machine| machine.names().iter().any(|one| one == name))
}

/// All packets that wait in `tunnel`.
fn all_of(tunnel: &Tunnel) -> Vec<Vec<u8>> {
    let read = || match tunnel.read() {
        Err(EAGAIN) => None,
        read => Some(must(read, "a packet")),
    };
    std::iter::from_fn(read).collect()
}

/// A socket at the near end of a tunnel.
struct Sender {
    socket: UdpSocket,
    port: u16,
    net: u8,
}

const PORT: u16 = 7;

impl Sender {
    fn new(net: u8) -> Self {
        let socket = must(UdpSocket::bind((ends(net)[0], 0)), "bind");
        let port = must(socket.local_addr(), "getsockname").port();
        Self { socket, port, net }
    }

    fn send(&self, data: &[u8]) {
        let sent = self.socket.send_to(data, (ends(self.net)[1], PORT));
        expect(must(sent, "sendto"), data.len(), "a datagram");
    }

    /// The far end answers with `data`, through `tunnel`.
    fn hears(&self, tunnel: &Tunnel, data: &[u8]) {
        let [near, far] = ends(self.net);
        let packet = datagram((far, PORT), (near, self.port), data);
        expect(tunnel.write(&packet), Ok(packet.len()), "a write");
        let mut came = vec![0; data.len() + 1];
        let count = must(self.socket.recv(&mut came), "recv");
        expect(&came[..count] == data, true, "what the far end sent");
    }
}

/// Each of `packets` has one of `wanted`, in this order.
fn are(packets: &[Vec<u8>], wanted: &[Vec<u8>], what: &str) {
    expect(packets.len(), wanted.len(), what);
    let mut both = packets.iter().zip(wanted);
    expect(both.all(|(packet, data)| carries(packet, data)), true, what);
}

/// Packets of all lengths wait, and come once each and in their order.
fn waiting(rng: &mut Rng) -> Look {
    const NET: u8 = 1;
    let tunnel = raised("waiting", BARE, NET);
    let sender = Sender::new(NET);
    let payloads = [1, 60, 900, 1472, 0, 9].map(|length| rng.bytes(length));
    let send_all = || payloads.iter().for_each(|payload| sender.send(payload));
    send_all();
    let told = tunnel.told();
    Box::new(move || {
        are(&all_of(&tunnel), &payloads, "packets that waited");
        payloads.iter().for_each(|payload| sender.send(payload));
        are(&all_of(&tunnel), &payloads, "new packets");
        sender.hears(&tunnel, &payloads[2]);
        expect(tunnel.told(), told, "what a device is");
        drop(tunnel);
        expect(is_there("waiting"), false, "a device without a program");
    })
}

/// There is no room for more packets, neither before nor after.
fn full(_: &mut Rng) -> Look {
    const NET: u8 = 2;
    const ROOM: u8 = 5;
    let tunnel = raised("full", BARE, NET);
    let room = u32::from(ROOM).to_ne_bytes();
    let changed = on_machine(|machine| machine.change("full", &[(IFLA_TXQLEN, &room)]));
    expect(changed, 0, "the length of a queue");
    let sender = Sender::new(NET);
    let send_more = move |sender: &Sender| (0..ROOM + 3).for_each(|at| sender.send(&[at]));
    send_more(&sender);
    Box::new(move || {
        let first: Vec<_> = (0..ROOM).map(|at| vec![at]).collect();
        sender.send(b"no room");
        for what in ["what had room", "what has room"] {
            are(&all_of(&tunnel), &first, what);
            send_more(&sender);
        }
    })
}

/// Says of a report of IGMP whether it is one of `kind` about `group`: a report
/// or a leave of version 2, or a record of one of version 3.
fn tells(packet: &[u8], kind: u8, group: Ipv4Addr) -> bool {
    // Behind a header with a router alert.
    let Some(report) = packet.get(24..).filter(|_| packet[9] == 2) else {
        return false;
    };
    match report[0] {
        0x22 => report[8] == kind && report[12..16] == group.octets(),
        version2 => version2 == kind && report[4..8] == group.octets(),
    }
}

/// Reads until something [`tells`] so.
fn hears_of(tunnel: &Tunnel, kind: u8, group: Ipv4Addr) {
    eventually(&format!("a report {kind:#x} of {group}"), || {
        all_of(tunnel)
            .iter()
            .any(|packet| tells(packet, kind, group))
    });
}

/// The query about all groups of a router of IGMPv2 at the far end, which wants
/// answers within a tenth of a second.
fn query(net: u8) -> Vec<u8> {
    let mut packet = vec![0x46, 0xc0, 0, 32, 0, 0, 0, 0, 1, 2, 0, 0];
    packet.extend(ends(net)[1].octets());
    packet.extend([224, 0, 0, 1, 148, 4, 0, 0]);
    let sum = checksum(&packet).to_be_bytes();
    packet[10..12].copy_from_slice(&sum);
    let mut query = [0x11, 1, 0, 0, 0, 0, 0, 0];
    let sum = checksum(&query).to_be_bytes();
    query[2..4].copy_from_slice(&sum);
    packet.extend(query);
    packet
}

/// A router speaks an older version of IGMP and hears of all groups in that. One
/// of the version of today is told twice that somebody left a group.
fn with_routers(_: &mut Rng) -> Look {
    const OLD: u8 = 11;
    const NEW: u8 = 12;
    const JOINED: u8 = 0x16;
    const LEFT: u8 = 0x17;
    /// `CHANGE_TO_INCLUDE_MODE`, of no sources.
    const NOTHING: u8 = 3;
    let [first, second] = [1, 2].map(|last| Ipv4Addr::new(239, 7, 1, last));
    let old = raised("oldrouter", BARE, OLD);
    let new = raised("newrouter", BARE, NEW);
    let socket = must(UdpSocket::bind("0.0.0.0:0"), "bind");
    let [at_old, at_new] = [OLD, NEW].map(|net| ends(net)[0]);
    let packet = query(OLD);
    expect(old.write(&packet), Ok(packet.len()), "a query");
    must(socket.join_multicast_v4(&first, &at_old), "join");
    hears_of(&old, JOINED, first);
    must(socket.join_multicast_v4(&first, &at_new), "join");
    must(socket.leave_multicast_v4(&first, &at_new), "leave");
    Box::new(move || {
        must(socket.leave_multicast_v4(&first, &at_old), "leave");
        hears_of(&old, LEFT, first);
        must(socket.join_multicast_v4(&second, &at_old), "join");
        hears_of(&old, JOINED, second);
        must(socket.leave_multicast_v4(&second, &at_old), "leave");
        hears_of(&old, LEFT, second);
        let mut count = 0;
        eventually("a second report of a group that was left", || {
            let packets = all_of(&new);
            let leaves = packets.iter().filter(|one| tells(one, NOTHING, first));
            count += leaves.count();
            count >= 2
        });
    })
}

/// A packet with a header of virtio of `header` bytes goes back where it is from.
fn turn(packet: &mut [u8], header: usize) {
    let (from, to) = packet[header + 12..header + 20].split_at_mut(4);
    from.swap_with_slice(to);
}

/// Sends all that waits in `tunnel` back, and returns the length of the longest.
fn send_back(tunnel: &Tunnel) -> usize {
    let mut longest = 0;
    for mut packet in all_of(tunnel) {
        longest = longest.max(packet.len());
        turn(&mut packet, WITH_COUNT);
        expect(tunnel.write(&packet), Ok(packet.len()), "a write");
    }
    longest
}

/// A connection whose packets the test itself passes on.
struct Passed {
    tunnel: Tunnel,
    ends: [TcpStream; 2],
}

impl Passed {
    fn new(tunnel: Tunnel, net: u8) -> Self {
        const F_SETFL: u64 = 4;
        let [near, far] = ends(net).map(IpAddr::V4);
        let listener = Socket::new(near).bound(near, 0).listening(5);
        let client = Socket::new(near);
        let waits_not = objects::O_NONBLOCK as u64;
        must(
            call(Sys::fcntl, [client.number(), F_SETFL, waits_not]),
            "F_SETFL",
        );
        let (address, length) = raw(SocketAddr::new(far, listener.port()));
        let begun = call(Sys::connect, [client.number(), at(&address), length]);
        expect(begun, Err(EINPROGRESS), "a connection through a tunnel");
        // Its request, the answer, and the acknowledgment.
        (0..3).for_each(|_| _ = send_back(&tunnel));
        let server = must(listener.accept(waits_not), "accept");
        Self {
            tunnel,
            ends: [client.0.into(), server],
        }
    }

    /// Writes `bytes` as far as there is room, and returns how many that was.
    fn write(&self, bytes: &[u8]) -> usize {
        match (&self.ends[0]).write(bytes) {
            Err(error) if error.kind() == ErrorKind::WouldBlock => 0,
            count => must(count, "write to a tunnel"),
        }
    }

    /// Passes packets on until `bytes` came, of which `sent` are written. Returns
    /// the length of the longest packet.
    fn pass(&self, bytes: &[u8], mut sent: usize) -> usize {
        let (mut came, mut longest) = (Vec::new(), 0);
        eventually("what goes through a tunnel", || {
            sent += self.write(&bytes[sent..]);
            longest = longest.max(send_back(&self.tunnel));
            match (&self.ends[1]).read_to_end(&mut came) {
                Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                end => fail(format!("read from a tunnel: {end:?}")),
            }
            came.len() == bytes.len()
        });
        expect(came == bytes, true, "what came through a tunnel");
        longest
    }
}

/// A packet that is longer than the MTU waits, with a header that says how to cut
/// it. The program's choices go on, so more such packets come.
fn with_segments_to_cut(rng: &mut Rng) -> Look {
    const NET: u8 = 3;
    const SENT: usize = 60_000;
    const BUFFER: i32 = 123_456;
    let tunnel = Tunnel::nonblocking("segments", BARE | IFF_VNET_HDR);
    let header = WITH_COUNT as i32;
    expect(tunnel.set(TUNSETVNETHDRSZ, header), Ok(0), "a header");
    expect(tunnel.ioctl(TUNSETOFFLOAD, ALL_OFFLOADS), Ok(0), "offloads");
    expect(tunnel.set(TUNSETSNDBUF, BUFFER), Ok(0), "a send buffer");
    on_machine(|machine| machine.mtu("segments", MTU));
    raise_in(NET, &tunnel);
    let passed = Passed::new(tunnel, NET);
    let is_long = |length: usize| length > WITH_COUNT + 2 * MTU as usize;
    let bytes = rng.bytes(SENT);
    expect(is_long(passed.pass(&bytes, 0)), true, "long packets");
    let sent = passed.write(&bytes);
    Box::new(move || {
        let tunnel = &passed.tunnel;
        // An acknowledgment may be before it.
        let mut waited = all_of(tunnel);
        let first = waited.iter().find(|packet| is_long(packet.len()));
        let first = first.expect("a long packet waits");
        const TCP_OVER_IPV4: u8 = 1;
        expect(&first[..2], &[1, TCP_OVER_IPV4], "what is left to do");
        let size = u16::from_le_bytes([first[4], first[5]]);
        let fits = (MTU as u16 - 100..MTU as u16).contains(&size);
        expect(fits, true, "how to cut a packet");
        let length = first[WITH_COUNT + 2..][..2].try_into().unwrap();
        let length = usize::from(u16::from_be_bytes(length));
        expect(length, first.len() - WITH_COUNT, "a whole packet");
        for packet in &mut waited {
            turn(packet, WITH_COUNT);
            expect(tunnel.write(packet), Ok(packet.len()), "a write");
        }
        passed.pass(&bytes, sent);
        expect(is_long(passed.pass(&bytes, 0)), true, "new long packets");
        expect(tunnel.get(TUNGETVNETHDRSZ), header, "a header");
        expect(tunnel.get(TUNGETSNDBUF), BUFFER, "a send buffer");
    })
}

/// Three openings of one device, the last of which takes no packets, and two
/// descriptors for the first.
fn with_several_queues(_: &mut Rng) -> Look {
    const NET: u8 = 4;
    const SENDERS: u8 = 32;
    const FLAGS: u16 = BARE | IFF_MULTI_QUEUE;
    let first = raised("several", FLAGS, NET);
    let [second, rests] = [(); 2].map(|()| Tunnel::nonblocking("several", FLAGS));
    expect(rests.queue(IFF_DETACH_QUEUE), Ok(0), "a queue that rests");
    let same = Tunnel {
        file: Arc::new(must(first.file.try_clone(), "dup")),
        name: first.name.clone(),
    };
    let senders: Vec<_> = (0..SENDERS).map(|_| Sender::new(NET)).collect();
    for (at, sender) in (0..).zip(&senders) {
        sender.send(&[at]);
    }
    Box::new(move || {
        let last = |packets: Vec<Vec<u8>>| -> Vec<u8> {
            packets
                .iter()
                .map(|packet| *packet.last().unwrap())
                .collect()
        };
        // One opening has one queue, whichever descriptor reads.
        let one = {
            let mut turns = [&first, &same].into_iter().cycle();
            std::iter::from_fn(|| turns.next()?.read().ok()).collect()
        };
        let (one, other) = (last(one), last(all_of(&second)));
        for some in [&one, &other] {
            expect(some.is_empty(), false, "a queue of several");
            expect(some.is_sorted(), true, "packets of one queue");
        }
        let mut all = [one, other].concat();
        all.sort_unstable();
        expect(all, (0..SENDERS).collect(), "the packets of all queues");
        expect(all_of(&rests).len(), 0, "a queue that rests");
        let is_resting = |of: &Tunnel| must(of.told(), "TUNGETIFF").1 & IFF_DETACH_QUEUE != 0;
        let resting = [&first, &second, &rests].map(is_resting);
        expect(resting, [false, false, true], "which queues rest");

        // Each goes where its packets come from. It answers at once, as another
        // may have the same place in what the device knows of them.
        expect(rests.queue(IFF_ATTACH_QUEUE), Ok(0), "a queue again");
        for (at, sender) in (0..SENDERS).zip(&senders) {
            sender.hears([&first, &second, &rests][usize::from(at) % 3], b"back");
            sender.send(&[at]);
        }
        for (at, tunnel) in (0..).zip([&first, &second, &rests]) {
            let wanted = (at..SENDERS).step_by(3).collect();
            expect(last(all_of(tunnel)), wanted, "the packets of one queue");
        }
        drop((first, same, second));
        expect(is_there("several"), true, "a device with a queue left");
        drop(rests);
        expect(is_there("several"), false, "a device without one");
    })
}

/// A device that lasts without a program, and that one opens again.
fn lasting(_: &mut Rng) -> Look {
    const FLAGS: u16 = IFF_TAP | IFF_NO_PI | IFF_VNET_HDR;
    let look = || {
        on_machine(|machine| {
            let link = machine.link("lasting");
            let told = [IFLA_ADDRESS, IFLA_CARRIER, IFLA_LINKINFO].map(|kind| link.attr(16, kind));
            (machine.index("lasting"), machine.flags("lasting"), told)
        })
    };
    let tunnel = Tunnel::nonblocking("lasting", FLAGS);
    for (what, value) in [(TUNSETPERSIST, 1), (TUNSETOWNER, 1000), (TUNSETGROUP, 100)] {
        expect(tunnel.ioctl(what, value), Ok(0), "a choice for a device");
    }
    drop(tunnel);
    let before = look();
    Box::new(move || {
        expect(look(), before, "a device without a program");
        let tunnel = Tunnel::nonblocking("lasting", FLAGS);
        let told = ("lasting".into(), FLAGS | IFF_PERSIST);
        expect(tunnel.told(), Ok(told), "one that a program has again");
        expect(tunnel.ioctl(TUNSETPERSIST, 0), Ok(0), "TUNSETPERSIST");
        drop(tunnel);
        expect(is_there("lasting"), false, "a device that lasts no more");
    })
}

/// `tunnel` tells its program that it has no device.
fn has_none(tunnel: &Tunnel) {
    expect(tunnel.told(), Err(EBADFD), "a device that is not there");
    expect(tunnel.read().err(), Some(EBADFD), "a read of no device");
    let events = objects::poll(&*tunnel.file, IN);
    expect(events, Ok(ERR), "a poll of no device");
}

/// An opening that has chosen the number of the device that it makes later.
fn of_no_device(_: &mut Rng) -> Look {
    const NUMBER: i32 = 7777;
    let mut tunnel = Tunnel::open();
    expect(tunnel.set(TUNSETIFINDEX, NUMBER), Ok(0), "TUNSETIFINDEX");
    Box::new(move || {
        has_none(&tunnel);
        expect(tunnel.join("numbered", BARE), Ok(()), "TUNSETIFF");
        expect(if_index("numbered"), NUMBER, "the number of a device");
    })
}

/// An opening whose device somebody deleted.
fn of_one_that_is_gone(_: &mut Rng) -> Look {
    let mut tunnel = Tunnel::nonblocking("deleted", BARE);
    let gone = on_machine(|machine| machine.remove("deleted"));
    expect(gone, 0, "to delete a device");
    Box::new(move || {
        has_none(&tunnel);
        expect(tunnel.join("another", BARE), Ok(()), "TUNSETIFF");
        expect(is_there("another"), true, "another device");
    })
}

/// One epoll tells of packets for as long as they are there, and another by
/// their edge, which its program has seen.
fn watched(_: &mut Rng) -> Look {
    const NET: u8 = 5;
    let tunnel = raised("watched", BARE, NET);
    let sender = Sender::new(NET);
    let [level, edge] = [0, EPOLLET].map(|by_edge| {
        let epoll = epoll();
        watch(&epoll, &*tunnel.file, EPOLLIN | by_edge, 0);
        epoll
    });
    sender.send(b"seen");
    expect(told(&edge, 0), Some(EPOLLIN), "an edge");
    are(&all_of(&tunnel), &[b"seen".into()], "a packet of an edge");
    // The other edge is for what waits.
    let unseen = epoll();
    sender.send(b"waits");
    expect(told(&edge, 0), Some(EPOLLIN), "an edge");
    watch(&unseen, &*tunnel.file, EPOLLIN | EPOLLET, 0);
    Box::new(move || {
        expect(told(&unseen, 0), Some(EPOLLIN), "an edge nobody saw");
        expect(told(&unseen, 0), None, "an edge that is seen");
        for _ in 0..2 {
            expect(told(&level, 0), Some(EPOLLIN), "a packet that waits");
        }
        are(&all_of(&tunnel), &[b"waits".into()], "a packet that waited");
        expect(told(&level, 0), None, "a tunnel without packets");
        _ = told(&edge, 0);
        sender.send(b"new");
        for epoll in [&level, &edge, &unseen] {
            expect(told(epoll, SOON), Some(EPOLLIN), "a new packet");
        }
    })
}

/// Frames of Ethernet wait, one of a VLAN among them. The interface has no
/// address, which it would tell its neighbors as it comes up.
fn of_frames(rng: &mut Rng) -> Look {
    const PROTOCOL: u16 = 0x9211;
    const VLAN: [u8; 4] = [0x81, 0, 0x20, 7];
    let tunnel = Tunnel::nonblocking("frames", IFF_TAP | IFF_NO_PI);
    raise(&tunnel);
    let near = bound(SOCK_RAW, PROTOCOL, if_index("frames"));
    let mut frames = [46, 1500, 100].map(|length| frame(PROTOCOL, &rng.bytes(length)));
    frames[2].splice(12..12, VLAN);
    let send_all = |near: &_, frames: &[Vec<u8>]| {
        for frame in frames {
            must(send(near, frame, 0), "send of a frame");
        }
    };
    send_all(&near, &frames);
    let address = || on_machine(|machine| machine.link("frames").attr(16, IFLA_ADDRESS));
    let before = address();
    Box::new(move || {
        expect(address(), before, "the address of a device");
        for what in ["frames that waited", "new frames"] {
            expect(all_of(&tunnel) == frames, true, what);
            send_all(&near, &frames);
        }
        expect(tunnel.write(&frames[0]), Ok(frames[0].len()), "a write");
        let mut came = VecDeque::from(vec![0; 2000]);
        let came = came.make_contiguous();
        let count = must(cases::net::recv(&near, came, MSG_DONTWAIT), "recv");
        expect(came[..count] == frames[0], true, "a frame of a program");
    })
}

/// One that waits for a packet for as long as the test runs, at an opening that
/// another process has as well. While `/proc` is mounted.
pub fn waiter() -> Waiter {
    const NET: u8 = 6;
    const DATA: &[u8] = b"later";
    let tunnel = Tunnel::new("waited-at", BARE);
    raise_in(NET, &tunnel);
    let sender = Sender::new(NET);
    let wait = {
        let tunnel = tunnel.clone();
        move || {
            let packet = tunnel.read()?;
            expect(carries(&packet, DATA), true, "a packet for one that waits");
            Ok(0)
        }
    };
    let give = move |_: Pid| {
        sender.send(DATA);
        tunnel
    };
    Waiter::new("read of a tunnel", Ok(0), wait, give)
}

/// A stream through a tunnel, which never stops. One process passes on the
/// packets, as a VPN does.
pub struct Endless {
    reader: Worker,
    /// The end that sends, which another process has as well.
    writer: TcpStream,
    others: [Pid; 2],
}

impl Endless {
    /// While `/proc` is not mounted.
    pub fn new(words: &mut Words) -> Self {
        const NET: u8 = 7;
        let tunnel = Tunnel::nonblocking("endless", BARE | IFF_VNET_HDR);
        let header = WITH_COUNT as i32;
        expect(tunnel.set(TUNSETVNETHDRSZ, header), Ok(0), "a header");
        expect(tunnel.ioctl(TUNSETOFFLOAD, ALL_OFFLOADS), Ok(0), "offloads");
        with_proc(|| {
            on_machine(|machine| machine.mtu("endless", MTU));
            raise_in(NET, &tunnel);
        });
        let passes = sys::spawn(|| pass_on(&tunnel));
        drop(tunnel);
        let [near, far] = ends(NET).map(IpAddr::V4);
        let listener = Socket::new(near).bound(near, 0).listening(5);
        let writer = super::connect(SocketAddr::new(far, listener.port()));
        let reader = must(listener.accept(0), "accept");
        let table = Rng(78).bytes(PERIOD).repeat(3);
        let writes = sys::spawn(|| write_on(&writer, &table));
        let (mut rng, mut place) = (Rng(3), 0);
        let reader = Worker::new("reads what comes through a tunnel", words, || {
            read_some(&reader, &table, &mut rng, &mut place)
        });
        Self {
            reader,
            writer,
            others: [writes, passes],
        }
    }

    pub fn look(&mut self) {
        let writer = &self.writer;
        self.reader.look_or(|| {
            let info: TcpInfo = must(get_opt(writer, IPPROTO_TCP, TCP_INFO), "TCP_INFO");
            let devices = with_proc(|| fs::read_to_string("/proc/net/dev"));
            let devices = must(devices, "/proc/net/dev");
            let device = devices.lines().find(|line| line.contains("endless:"));
            format!(": {info:?}, {device:?}")
        });
    }

    pub fn end(self) {
        self.reader.end();
        for other in self.others {
            signal(other, SIGKILL);
            expect(sys::wait(other), SIGKILL as i32, "how a process ended");
        }
        let is_there = with_proc(|| is_there("endless"));
        expect(is_there, false, "a tunnel whose program ended");
    }
}

fn pass_on(tunnel: &Tunnel) -> ! {
    let epoll = epoll();
    watch(
        &epoll,
        &*tunnel.file,
        EPOLLIN,
        tunnel.file.as_raw_fd() as u64,
    );
    loop {
        cases::ev::epoll_events(epoll.as_raw_fd(), -1);
        send_back(tunnel);
    }
}
