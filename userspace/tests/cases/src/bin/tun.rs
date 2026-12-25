//! TUN and TAP devices: they come with `TUNSETIFF` and go with their last
//! file unless they are to stay, pass packets between the stack and the
//! program with the headers it asked for, spread connections over several
//! queues, and carry streams in super-segments. What cannot be is refused
//! with the error it has.

use std::fs;
use std::io::Read;
use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use cases::identity::{self, expect, isolated};
use cases::namespaces::{mount, must, umount};
use cases::net::{poll_one, IFF_RUNNING, POLLIN};
use cases::netlink::*;
use cases::networks::*;
use cases::tunnel::*;

const EPERM: i32 = 1;
const EIO: i32 = 5;
const EAGAIN: i32 = 11;
const EFAULT: i32 = 14;
const EBUSY: i32 = 16;
const EEXIST: i32 = 17;
const EINVAL: i32 = 22;
const EBADFD: i32 = 77;
const EOPNOTSUPP: i32 = 95;
const ECONNRESET: i32 = 104;

const IFLA_TXQLEN: u16 = 13;
const IFLA_TUN_OWNER: u16 = 1;
const IFLA_TUN_TYPE: u16 = 3;
const IFLA_TUN_PERSIST: u16 = 6;
const IFLA_TUN_NUM_QUEUES: u16 = 8;
const IFLA_TUN_NUM_DISABLED_QUEUES: u16 = 9;

const POLLOUT: i16 = 0x4;
const POLLERR: i16 = 0x8;
const IFLA_STATS64: u16 = 23;

const IFF_POINTOPOINT: u32 = 0x10;
const IFF_NOARP: u32 = 0x80;
const IFF_MULTICAST: u32 = 0x1000;

const HERE: Ipv4Addr = Ipv4Addr::new(10, 9, 0, 1);
const THERE: Ipv4Addr = Ipv4Addr::new(10, 9, 0, 2);

fn main() {
    devices();
    isolated(owners);
    packets();
    answers();
    headers();
    ends();
    queues();
    taps();
    streams();
    resets();
    moves();
}

/// What is told of the kind of interface `name`.
fn data_of(machine: &Machine, name: &str) -> Vec<(u16, Vec<u8>)> {
    let inner = |bytes: Vec<u8>| {
        let message = Message {
            kind: 0,
            flags: 0,
            seq: 0,
            body: bytes,
        };
        message.attrs(0)
    };
    let info = machine.link(name).attr(16, IFLA_LINKINFO).expect("a kind");
    let info = inner(info);
    let find = |kind| info.iter().find(|(k, _)| *k == kind).map(|(_, v)| v);
    expect(find(INFO_KIND), Some(&b"tun\0".to_vec()), "the kind");
    inner(find(INFO_DATA).expect("data").clone())
}

fn value(data: &[(u16, Vec<u8>)], kind: u16) -> Option<u32> {
    let (_, bytes) = data.iter().find(|(k, _)| *k == kind)?;
    let mut whole = [0; 4];
    whole[..bytes.len()].copy_from_slice(bytes);
    Some(u32::from_ne_bytes(whole))
}

/// A TUN reports a nominal speed until a network manager sets one.
/// Tailscale clears it with SPEED_UNKNOWN.
fn link_speed() {
    const GET: u8 = 4;
    const SET: u8 = 5;
    const AUTONEG: u16 = 2;
    const SPEED: u16 = 5;
    const HEADER: u16 = 1 | 0x8000;
    const DEV_NAME: u16 = 2;

    let socket = open_of(16, 0);
    Request::new(0x10, 0, 1, &[3, 1, 0, 0])
        .attr(2, b"ethtool\0")
        .send(&socket);
    let family = receive(&socket)[0].attr(4, 1).unwrap();
    let id = u16::from_ne_bytes(family.try_into().unwrap());
    let header = nest(&[(DEV_NAME, b"tun0\0")]);
    let speed = || {
        Request::new(id, 0, 2, &[GET, 1, 0, 0])
            .attr(HEADER, &header)
            .send(&socket);
        let reply = receive(&socket);
        expect(reply[0].kind, id, "link modes");
        let modes = reply[0].attrs(4);
        expect(value(&modes, AUTONEG), Some(0), "no negotiation on TUN");
        value(&modes, SPEED)
    };
    expect(speed(), Some(10_000), "initial TUN speed");
    for rate in [2500, u32::MAX - 1, u32::MAX] {
        let set = Request::new(id, NLM_F_ACK, 3, &[SET, 1, 0, 0])
            .attr(HEADER, &header)
            .attr(SPEED, &rate.to_ne_bytes());
        expect(ask(&socket, set, id, 3), 0, "setting TUN speed");
        expect(speed(), Some(rate), "configured TUN speed");
    }
}

/// Devices come with the names asked for, tell what they are, and go.
fn devices() {
    let machine = Machine::new();
    let open = || machine.on(Tunnel::open);
    let file = open();
    let features = file.get(TUNGETFEATURES) as u16;
    const IFF_BACKPRESSURE: u16 = 0x80;
    for feature in [
        IFF_TUN,
        IFF_TAP,
        IFF_NO_PI,
        IFF_VNET_HDR,
        IFF_MULTI_QUEUE,
        IFF_BACKPRESSURE,
    ] {
        expect(features & feature, feature, "a feature");
    }

    // A file of no device.
    expect(file.told().err(), Some(EBADFD), "no device to tell of");
    expect(file.read().err(), Some(EBADFD), "a read of none");
    expect(
        file.write(&[0x45; 40]).err(),
        Some(EBADFD),
        "a write to none",
    );
    expect(poll_one(&file.file, POLLIN, 0).ok(), Some(POLLERR), "none");
    expect(file.queue(IFF_ATTACH_QUEUE).err(), Some(EINVAL), "no queue");
    for flags in [0, IFF_NO_PI] {
        let refused = open().join("odd", flags);
        expect(refused, Err(EINVAL), "neither TUN nor TAP");
    }

    {
        let mut queued = open();
        let flags = IFF_TUN | IFF_NO_PI | IFF_BACKPRESSURE;
        queued.join("paced", flags).unwrap();
        assert_eq!(queued.told().unwrap().1, flags);
    }
    let mut one = open();
    expect(one.join("", IFF_TUN), Ok(()), "a device");
    expect(&one.name[..], "tun0", "its name");
    machine.on(link_speed);
    expect(one.join("other", IFF_TUN), Err(EEXIST), "a second one");
    let mut two = open();
    expect(two.join("wire%d", IFF_TAP | IFF_NO_PI), Ok(()), "a device");
    expect(&two.name[..], "wire0", "its name");
    let wanted = ("wire0".into(), IFF_TAP | IFF_NO_PI);
    expect(two.told(), Ok(wanted), "what it is");
    let names: Vec<String> = vec!["lo".into(), "tun0".into(), "wire0".into()];
    expect(machine.names(), names, "the interfaces");

    let shape = machine.flags("tun0");
    for flag in [IFF_POINTOPOINT, IFF_NOARP, IFF_MULTICAST] {
        expect(shape & flag, flag, "a flag of a TUN device");
    }
    let told = machine.link("tun0");
    expect(told.attr(16, IFLA_ADDRESS), None, "its MAC");
    let long = told.attr(16, IFLA_TXQLEN);
    expect(long, Some(500u32.to_ne_bytes().into()), "its queue");
    expect(told.body[2..4].to_vec(), vec![0xfe, 0xff], "ARPHRD_NONE");
    let data = data_of(&machine, "wire0");
    expect(value(&data, IFLA_TUN_TYPE), Some(2), "its type");
    expect(value(&data, IFLA_TUN_PERSIST), Some(0), "whether it stays");
    expect(value(&data, IFLA_TUN_OWNER), None, "its owner");

    // Others may not have one that is taken, nor as what it is not.
    let mut other = open();
    expect(other.join("tun0", IFF_TUN), Err(EBUSY), "its one queue");
    expect(other.join("tun0", IFF_TAP), Err(EINVAL), "the other kind");
    expect(other.join("lo", IFF_TUN), Err(EINVAL), "another interface");
    let multi = IFF_TUN | IFF_MULTI_QUEUE;
    expect(other.join("tun0", multi), Err(EINVAL), "another queue");
    let made = machine.add("tun", "by-netlink", &[], &[]);
    expect(made, -EOPNOTSUPP, "one by netlink");
    expect(other.set(TUNSETIFINDEX, 77), Ok(0), "an index");
    expect(other.join("tun7", IFF_TUN), Ok(()), "a device");
    expect(machine.index("tun7"), 77, "its index");
    expect(other.set(TUNSETIFINDEX, 78), Err(EPERM), "an index later");

    // One that is to stay does, without a carrier.
    drop((two, other));
    expect(one.ioctl(TUNSETPERSIST, 1), Ok(0), "a device that stays");
    expect(one.told().unwrap().1 & IFF_PERSIST, IFF_PERSIST, "it stays");
    let data = data_of(&machine, "tun0");
    expect(value(&data, IFLA_TUN_PERSIST), Some(1), "whether it stays");
    machine.raise("tun0");
    expect(machine.runs("tun0"), true, "its carrier");
    drop(one);
    let names: Vec<String> = vec!["lo".into(), "tun0".into()];
    expect(machine.names(), names, "what is left");
    expect(machine.runs("tun0"), false, "its carrier without a program");
    let mut again = open();
    let exclusive = IFF_TUN | IFF_TUN_EXCL;
    expect(again.join("tun0", exclusive), Err(EBUSY), "a new one");
    let quiet = IFF_TUN | IFF_NO_PI | IFF_NO_CARRIER;
    expect(again.join("tun0", quiet), Ok(()), "the one there is");
    expect(machine.runs("tun0"), false, "a carrier not asked for");
    expect(again.set(TUNSETCARRIER, 1), Ok(0), "a carrier");
    expect(machine.runs("tun0"), true, "a carrier");
    expect(
        machine.flags("tun0") & IFF_RUNNING,
        IFF_RUNNING,
        "a carrier",
    );
    expect(again.ioctl(TUNSETPERSIST, 0), Ok(0), "a device that goes");
    drop(again);
    expect(machine.names(), vec!["lo".into()], "what is left");

    let file = open();
    for (offload, wanted) in [
        (TUN_F_TSO4, Err(EINVAL)),
        (TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6, Ok(0)),
        (TUN_F_CSUM | 0x8000, Err(EINVAL)),
        (0, Ok(0)),
    ] {
        let mut file = file.clone();
        let _ = file.join("tun0", IFF_TUN);
        expect(file.ioctl(TUNSETOFFLOAD, offload), wanted, "an offload");
    }
    expect(file.get(TUNGETVNETHDRSZ), VNET as i32, "the virtio header");
    expect(file.set(TUNSETVNETHDRSZ, 9), Err(EINVAL), "a short one");
    expect(file.set(TUNSETVNETHDRSZ, 12), Ok(0), "a longer one");
    expect(file.get(TUNGETVNETHDRSZ), 12, "the virtio header");
    expect(file.set(TUNSETSNDBUF, 0), Err(EINVAL), "no room");
    expect(file.set(TUNSETSNDBUF, 100_000), Ok(0), "some room");
    expect(file.get(TUNGETSNDBUF), 100_000, "the room");
    expect(file.ioctl(0x5401, 0), Err(EINVAL), "a call of a terminal");
}

/// A device is for its owner.
fn owners() {
    let machine = Machine::new();
    let tunnel = machine.on(|| Tunnel::new("mine", IFF_TUN | IFF_NO_PI));
    for (call, id) in [(TUNSETPERSIST, 1), (TUNSETOWNER, 1000), (TUNSETGROUP, 2000)] {
        expect(tunnel.ioctl(call, id), Ok(0), "a setting");
    }
    let data = data_of(&machine, "mine");
    expect(value(&data, IFLA_TUN_OWNER), Some(1000), "the owner");
    let root = "/tmp/tun-sys";
    must(fs::create_dir_all(root), root);
    must(machine.on(|| mount("sysfs", root, "sysfs", 0)), "a mount");
    for (name, wanted) in [
        ("owner", "1000"),
        ("group", "2000"),
        ("tun_flags", "0x1801"),
    ] {
        let path = format!("{root}/class/net/mine/{name}");
        let text = must(fs::read_to_string(&path), &path);
        expect(text.trim(), wanted, name);
    }
    must(umount(root, 0), "an unmount");
    drop(tunnel);
    let mut files = machine.on(|| [(); 3].map(|()| Tunnel::open()));
    identity::become_user(1000, 100, &[]);
    let flags = IFF_TUN | IFF_NO_PI;
    expect(files[0].join("mine", flags), Err(EPERM), "another group");
    expect(files[0].join("new", flags), Err(EPERM), "a new one");
}

/// A machine with `tun0`, up, with the address `HERE`.
fn machine_with(flags: u16) -> (Machine, Tunnel) {
    let machine = Machine::new();
    // Nothing but what the test sends.
    machine.set("ipv6/conf/default/disable_ipv6", 1);
    let tunnel = machine.on(|| Tunnel::nonblocking("tun0", IFF_TUN | flags));
    machine.address("tun0", "10.9.0.1/24");
    machine.raise("tun0");
    (machine, tunnel)
}

fn socket(machine: &Machine) -> (UdpSocket, u16) {
    let socket = must(machine.on(|| UdpSocket::bind((HERE, 0))), "a socket");
    let wait = Some(Duration::from_secs(3));
    must(socket.set_read_timeout(wait), "a timeout");
    let port = must(socket.local_addr(), "an address").port();
    (socket, port)
}

/// Bare packets, out and in.
fn packets() {
    let (machine, tunnel) = machine_with(IFF_NO_PI);
    let (socket, port) = socket(&machine);
    expect(tunnel.read().err(), Some(EAGAIN), "nothing to read");
    let ready = |events| poll_one(&tunnel.file, events, 0).unwrap();
    expect(ready(POLLIN | POLLOUT), POLLOUT, "what it is ready for");
    must(socket.send_to(b"out", (THERE, 7)), "a datagram");
    expect(ready(POLLIN | POLLOUT), POLLIN | POLLOUT, "a packet");
    let packet = must(tunnel.read(), "a packet");
    expect(carries(&packet, b"out"), true, "a datagram");
    expect(checksum(&packet[..20]), 0, "the checksum of its header");
    expect(packet[12..16] == HERE.octets(), true, "where it is from");
    const SO_NO_CHECK: i32 = 11;
    use cases::net::{get_int, set_int, SOL_SOCKET};
    expect(
        get_int(&socket, SOL_SOCKET, SO_NO_CHECK).ok(),
        Some(0),
        "checksums by default",
    );
    for value in [1, 0] {
        must(
            set_int(&socket, SOL_SOCKET, SO_NO_CHECK, value),
            "SO_NO_CHECK",
        );
        must(socket.send_to(b"udp", (THERE, 7)), "a datagram");
        let packet = must(tunnel.read(), "a packet");
        expect(
            packet[26..28] == [0, 0],
            value != 0,
            "UDP checksum on the device",
        );
        expect(
            checksum(&packet[..20]),
            0,
            "the IP header still has a checksum",
        );
    }

    let answer = datagram((THERE, 7), (HERE, port), b"in");
    expect(tunnel.write(&answer), Ok(answer.len()), "a packet");
    let mut bytes = [0; 16];
    let (length, from) = must(socket.recv_from(&mut bytes), "a datagram");
    expect(&bytes[..length], &b"in"[..], "a datagram");
    expect(from, (THERE, 7).into(), "where it is from");

    // A read that is too short loses the rest of its packet only.
    for data in [b"one", b"two"] {
        must(socket.send_to(data, (THERE, 7)), "a datagram");
    }
    expect(tunnel.read_up_to(20).map(|p| p.len()), Ok(20), "a part");
    let packet = must(tunnel.read(), "a packet");
    expect(carries(&packet, b"two"), true, "the next one");

    for odd in [vec![0x55; 40], vec![0]] {
        expect(tunnel.write(&odd).err(), Some(EINVAL), "no packet");
    }
    // The queue holds as many as it is said to.
    let short = 3u32.to_ne_bytes();
    expect(
        machine.change("tun0", &[(IFLA_TXQLEN, &short)]),
        0,
        "a queue",
    );
    for _ in 0..10 {
        must(socket.send_to(b"many", (THERE, 7)), "a datagram");
    }
    let mut held = 0;
    while tunnel.read().is_ok() {
        held += 1;
    }
    expect((1..=4).contains(&held), true, "the packets held");

    machine.lower("tun0");
    expect(ready(POLLOUT), 0, "a device that is down");
    expect(tunnel.write(&answer).err(), Some(EIO), "a write to it");
    let stats = machine.link("tun0").attr(16, IFLA_STATS64).unwrap();
    let count = |at: usize| u64::from_ne_bytes(stats[at * 8..][..8].try_into().unwrap());
    expect(count(0), 1, "packets received");
    expect(count(2), answer.len() as u64, "bytes received");
}

/// What answers a packet is there to read when its write returns, in order.
fn answers() {
    let (_machine, tunnel) = machine_with(IFF_NO_PI);
    for first in (0..1000u16).step_by(3) {
        let numbers = first..first + 3;
        for number in numbers.clone() {
            let ping = ping((THERE, HERE), number);
            expect(tunnel.write(&ping), Ok(ping.len()), "a ping");
        }
        for number in numbers {
            let answer = must(tunnel.read(), "an answer");
            let told = (answer[20], &answer[26..28]);
            expect(told, (0, &number.to_be_bytes()[..]), "the answer to it");
        }
    }
}

/// The headers before a packet: its protocol, and the virtio one.
fn headers() {
    let (machine, tunnel) = machine_with(0);
    let (socket, port) = socket(&machine);
    must(socket.send_to(b"out", (THERE, 7)), "a datagram");
    let packet = must(tunnel.read(), "a packet");
    expect(packet[..4] == [0, 0, 8, 0], true, "its protocol");
    expect(carries(&packet[4..], b"out"), true, "a datagram");
    must(socket.send_to(b"out", (THERE, 7)), "a datagram");
    let part = must(tunnel.read_up_to(10), "a part");
    let cut = u16::from_ne_bytes([part[0], part[1]]);
    expect((part.len(), cut), (10, 1), "what is told of a part");
    let mut answer = vec![0, 0, 8, 0];
    answer.extend(datagram((THERE, 7), (HERE, port), b"in"));
    expect(tunnel.write(&answer), Ok(answer.len()), "a packet");
    let mut bytes = [0; 16];
    expect(socket.recv(&mut bytes).ok(), Some(2), "a datagram");
    expect(
        tunnel.write(&[0, 0, 8]).err(),
        Some(EINVAL),
        "half a header",
    );

    let (machine, tunnel) = machine_with(IFF_NO_PI | IFF_VNET_HDR);
    expect(tunnel.set(TUNSETVNETHDRSZ, 12), Ok(0), "a longer header");
    let offload = TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6;
    expect(tunnel.ioctl(TUNSETOFFLOAD, offload), Ok(0), "offloads");
    let (socket, port) = self::socket(&machine);
    must(socket.send_to(b"out", (THERE, 7)), "a datagram");
    let packet = must(tunnel.read(), "a packet");
    let half = |at: usize| u16::from_le_bytes([packet[at], packet[at + 1]]);
    expect(carries(&packet[12..], b"out"), true, "a datagram");
    // The checksum is left to the reader.
    expect((packet[0], packet[1]), (1, 0), "what is left to do");
    expect((half(6), half(8)), (20, 6), "where its checksum goes");
    // A checksum left to the device is finished, or not looked at.
    let mut answer = vec![0; 12];
    answer[0] = 1;
    answer[6..10].copy_from_slice(&[20, 0, 6, 0]);
    let mut inner = datagram((THERE, 7), (HERE, port), b"in");
    let mut pseudo = inner[12..20].to_vec();
    pseudo.extend([0, 17, 0, 10]);
    inner[26..28].copy_from_slice(&(!checksum(&pseudo)).to_be_bytes());
    answer.extend(&inner);
    expect(tunnel.write(&answer), Ok(answer.len()), "a packet");
    expect(socket.recv(&mut bytes).ok(), Some(2), "a datagram");
    for (at, byte) in [(6, 0xff), (1, 0x77), (3, 0x10)] {
        let mut odd = answer.clone();
        odd[at] = byte;
        expect(tunnel.write(&odd).err(), Some(EINVAL), "an odd header");
    }
}

/// Programs that wait hear of a packet, and of the end of the device.
fn ends() {
    let machine = Machine::new();
    let tunnel = machine.on(|| Tunnel::new("tun0", IFF_TUN | IFF_NO_PI));
    machine.address("tun0", "10.9.0.1/24");
    machine.raise("tun0");
    let reader = tunnel.clone();
    let reader = thread::spawn(move || reader.read_until(|packet| carries(packet, b"late")));
    thread::sleep(Duration::from_millis(20));
    let (socket, _) = socket(&machine);
    must(socket.send_to(b"late", (THERE, 7)), "a datagram");
    reader.join().unwrap();

    let waiter = tunnel.clone();
    let waiter = thread::spawn(move || loop {
        if let Err(code) = waiter.read() {
            return code;
        }
    });
    thread::sleep(Duration::from_millis(50));
    expect(machine.remove("tun0"), 0, "the end of the device");
    let code = waiter.join().unwrap();
    expect([EFAULT, EBADFD].contains(&code), true, "a read at the end");
    expect(tunnel.read().err(), Some(EBADFD), "a read after it");
    let mut tunnel = tunnel;
    expect(tunnel.join("tun1", IFF_TUN), Ok(()), "another device");
    expect(machine.names(), vec!["lo".into(), "tun1".into()], "it");
}

/// Connections over several queues.
fn queues() {
    let (machine, first) = machine_with(IFF_NO_PI | IFF_MULTI_QUEUE);
    let flags = IFF_TUN | IFF_NO_PI | IFF_MULTI_QUEUE;
    let second = machine.on(|| Tunnel::nonblocking("tun0", flags));
    let count = |kind| value(&data_of(&machine, "tun0"), kind).unwrap();
    expect(count(IFLA_TUN_NUM_QUEUES), 2, "the queues");
    let drain = |tunnel: &Tunnel| {
        let mut count = 0;
        while tunnel.read().is_ok() {
            count += 1;
        }
        count
    };
    let sockets: Vec<_> = (0..32).map(|_| socket(&machine)).collect();
    let send = || {
        for (socket, _) in &sockets {
            must(socket.send_to(b"out", (THERE, 7)), "a datagram");
        }
        (drain(&first), drain(&second))
    };
    let (one, other) = send();
    expect(one + other, 32, "the packets");
    expect(one > 0 && other > 0, true, "that both queues got some");

    // A connection goes where its packets come from.
    for (_, port) in &sockets {
        let packet = datagram((THERE, 7), (HERE, *port), b"in");
        must(second.write(&packet), "a packet");
    }
    expect(send(), (0, 32), "the packets");

    expect(second.queue(IFF_DETACH_QUEUE), Ok(0), "a queue that rests");
    expect(second.queue(IFF_DETACH_QUEUE), Err(EINVAL), "twice");
    let told = second.told().unwrap().1;
    expect(told & IFF_DETACH_QUEUE, IFF_DETACH_QUEUE, "that it rests");
    expect(count(IFLA_TUN_NUM_QUEUES), 1, "the queues");
    expect(count(IFLA_TUN_NUM_DISABLED_QUEUES), 1, "those that rest");
    expect(send(), (32, 0), "the packets");
    expect(second.queue(IFF_ATTACH_QUEUE), Ok(0), "a queue again");
    drop(first);
    expect(send_to_one(&sockets, &second), 32, "the packets");
    drop(second);
    expect(machine.names(), vec!["lo".into()], "what is left");
}

fn send_to_one(sockets: &[(UdpSocket, u16)], tunnel: &Tunnel) -> usize {
    for (socket, _) in sockets {
        must(socket.send_to(b"out", (THERE, 7)), "a datagram");
    }
    let mut count = 0;
    while tunnel.read().is_ok() {
        count += 1;
    }
    count
}

/// Two threads that pass what each of two devices sends to the other, and
/// the longest packet there was.
fn relay(one: &Tunnel, other: &Tunnel) -> Arc<AtomicUsize> {
    let longest = Arc::new(AtomicUsize::new(0));
    for (from, to) in [(one, other), (other, one)] {
        let (from, to, longest) = (from.clone(), to.clone(), longest.clone());
        thread::spawn(move || {
            while let Ok(packet) = from.read() {
                longest.fetch_max(packet.len(), Ordering::Relaxed);
                let _ = to.write(&packet);
            }
        });
    }
    longest
}

/// Ethernet frames, between two machines and into a bridge.
fn taps() {
    let machines = [Machine::new(), Machine::new()];
    let tap = |machine: &Machine| machine.on(|| Tunnel::new("tap0", IFF_TAP | IFF_NO_PI));
    let taps = [tap(&machines[0]), tap(&machines[1])];
    relay(&taps[0], &taps[1]);
    let [one, other] = &machines;
    one.address("tap0", "10.8.0.1/24");
    one.raise("tap0");
    expect(other.add("bridge", "br", &[], &[]), 0, "a bridge");
    expect(other.enslave("tap0", "br"), 0, "a port");
    other.address("br", "10.8.0.2/24");
    other.raise("tap0");
    other.raise("br");
    eventually("the bridge", || other.runs("br"));
    one.streams(other, "10.8.0.2", 1 << 20);
    expect(taps[0].write(&[0; 13]).err(), Some(EINVAL), "half a frame");
}

/// Streams in super-segments, which both devices take whole.
fn streams() {
    let flags = IFF_TUN | IFF_NO_PI | IFF_VNET_HDR;
    let machines = [Machine::new(), Machine::new()];
    let [one, other] = &machines;
    let tun = |machine: &Machine| machine.on(|| Tunnel::new("tun0", flags));
    let tunnels = [tun(one), tun(other)];
    for (machine, at) in [(one, 1), (other, 2)] {
        machine.address("tun0", &format!("10.9.0.{at}/24"));
        machine.address("tun0", &format!("fd09::{at}/64"));
        machine.raise("tun0");
    }
    let longest = relay(&tunnels[0], &tunnels[1]);
    one.streams(other, "10.9.0.2", 1 << 20);
    let whole = longest.load(Ordering::Relaxed);
    expect(whole <= 1500 + VNET, true, "packets of the MTU");
    for tunnel in &tunnels {
        let offload = TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6;
        expect(tunnel.ioctl(TUNSETOFFLOAD, offload), Ok(0), "offloads");
    }
    one.streams(other, "10.9.0.2", 8 << 20);
    let whole = longest.swap(0, Ordering::Relaxed);
    expect(whole > 10_000, true, "super-segments over IPv4");
    one.streams(other, "fd09::2", 8 << 20);
    let whole = longest.load(Ordering::Relaxed);
    expect(whole > 10_000, true, "super-segments over IPv6");
}

/// A peer resets connections right after data past a gap, whose acknowledgment
/// may wait for more. A program that still has one open can go on with it.
fn resets() {
    let (machine, tunnel) = machine_with(IFF_NO_PI);
    let listener = must(machine.on(|| TcpListener::bind((HERE, 0))), "a listener");
    let here = (HERE, must(listener.local_addr(), "an address").port());
    for port in 2000..2010 {
        let there = (THERE, port);
        let syn = segment(there, here, (99, 0), SYN, &[]);
        expect(tunnel.write(&syn), Ok(syn.len()), "a SYN");
        let mut answer = Vec::new();
        eventually("a SYN-ACK", || {
            answer = tunnel.read().unwrap_or_default();
            answer.get(33) == Some(&(SYN | ACK))
        });
        let number = u32::from_be_bytes([answer[24], answer[25], answer[26], answer[27]]);
        // An acknowledgment waits for a part of the round trip.
        thread::sleep(Duration::from_millis(10));
        let mut packets = vec![segment(there, here, (100, number + 1), ACK, &[])];
        packets.extend((1..9).map(|piece| {
            let at = (100 + piece * 1000, number + 1);
            segment(there, here, at, ACK, &[7; 1000])
        }));
        packets.push(segment(there, here, (100, number + 1), RST | ACK, &[]));
        for packet in &packets {
            expect(tunnel.write(packet), Ok(packet.len()), "a segment");
        }
        let (socket, _) = must(listener.accept(), "a connection");
        must(socket.set_nodelay(true), "TCP_NODELAY");
        // The socket is there for longer than an acknowledgment waits.
        thread::sleep(Duration::from_millis(5));
        let error = (&socket).read(&mut [0; 16]).err();
        let error = error.and_then(|error| error.raw_os_error());
        expect(error, Some(ECONNRESET), "the reset");
    }
}

/// A device that goes to another namespace stays with its program.
fn moves() {
    let (one, other) = (Machine::new(), Machine::new());
    let tunnel = one.on(|| Tunnel::new("tun0", IFF_TUN | IFF_NO_PI));
    let there = other.fd().to_ne_bytes();
    expect(one.change("tun0", &[(IFLA_NET_NS_FD, &there)]), 0, "a move");
    expect(one.names(), vec!["lo".into()], "what is left");
    other.address("tun0", "10.9.0.1/24");
    other.raise("tun0");
    let (socket, port) = socket(&other);
    must(socket.send_to(b"out", (THERE, 7)), "a datagram");
    tunnel.read_until(|packet| carries(packet, b"out"));
    let answer = datagram((THERE, 7), (HERE, port), b"in");
    must(tunnel.write(&answer), "a packet");
    expect(socket.recv(&mut [0; 16]).ok(), Some(2), "a datagram");
    drop((socket, other));
    // The namespace takes a moment to go.
    eventually("the end", || tunnel.told().err() == Some(EBADFD));
}
