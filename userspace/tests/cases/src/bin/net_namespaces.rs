//! Network namespaces: a new one has nothing but `lo`, down, and its own
//! addresses, ports, sockets' names and settings. A socket stays in the
//! namespace it was made in, and the capabilities that administer one are
//! those over its owner.

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr as UnixAddr, UnixListener, UnixStream};
use std::time::{Duration, Instant};

use cases::identity::{become_user, expect, isolated};
use cases::namespaces::*;
use cases::net::{
    bind, if_index, ioctl_ifreq, set_int, socket, socket_of, IfReq, AF_INET, AF_PACKET,
    SIOCGIFFLAGS, SIOCSIFMTU, SOCK_DGRAM, SOCK_RAW, SOCK_STREAM, SOL_SOCKET,
};
use cases::netlink::{self, *};
use cases::raw::*;
use cases::supervise::{clone3, CloneArgs};
use cases::sys;

const HERE: &str = "/tmp/net_namespaces";
const SIOCSIFFLAGS: i32 = 0x8914;
const IFF_UP: u32 = 1;
const SO_SNDBUFFORCE: i32 = 32;
const IPPROTO_ICMP: i32 = 1;
const ENETUNREACH: i32 = 101;
const NS_GET_USERNS: u64 = 0xb701;
const PORTS: &str = "/proc/sys/net/ipv4/ip_local_port_range";

fn code(error: std::io::Error) -> i32 {
    error.raw_os_error().unwrap_or(0)
}

/// Brings `lo` up through `fd`.
fn raise(fd: &OwnedFd) -> Result<(), i32> {
    let mut request = IfReq::named("lo");
    ioctl_ifreq(fd, SIOCGIFFLAGS, &mut request).map_err(code)?;
    request.set_int((request.flags() | IFF_UP) as i32);
    ioctl_ifreq(fd, SIOCSIFFLAGS, &mut request).map_err(code)
}

fn udp() -> OwnedFd {
    must(socket(AF_INET, SOCK_DGRAM), "a socket")
}

/// The interfaces `/proc/net/dev` lists.
fn interfaces() -> Vec<String> {
    let table = must(fs::read_to_string("/proc/net/dev"), "/proc/net/dev");
    let names = table
        .lines()
        .skip(2)
        .filter_map(|line| line.split_once(':'));
    names.map(|(name, _)| name.trim().into()).collect()
}

fn listener(port: u16) -> TcpListener {
    must(TcpListener::bind((Ipv4Addr::LOCALHOST, port)), "a listener")
}

fn port_of(listener: &TcpListener) -> u16 {
    must(listener.local_addr(), "its address").port()
}

fn connect(port: u16) -> Result<TcpStream, ErrorKind> {
    TcpStream::connect((Ipv4Addr::LOCALHOST, port)).map_err(|error| error.kind())
}

/// How many messages answer a dump of `kind`.
fn count(fd: &OwnedFd, ask: u16, kind: u16) -> usize {
    let request = Request::new(ask, NLM_F_DUMP, 7, &[0; 16]);
    dump(fd, request, kind, 7).len()
}

/// What a new namespace has, before and after its `lo` is up.
fn alone() {
    isolated(|| {
        must(unshare(CLONE_NEWNET), "unshare");
        expect(interfaces(), vec!["lo".into()], "the interfaces");
        expect(if_index("lo"), 1, "the index of lo");
        let fd = netlink::open(0);
        expect(count(&fd, RTM_GETADDR, RTM_NEWADDR), 0, "addresses");
        expect(count(&fd, RTM_GETROUTE, RTM_NEWROUTE), 0, "routes");
        let unreachable = TcpStream::connect((Ipv4Addr::LOCALHOST, 1)).map_err(code);
        expect(unreachable.err(), Some(ENETUNREACH), "a peer with lo down");
        must(raise(&udp()), "lo up");
        let nowhere = TcpListener::bind("10.1.2.3:0").map_err(|error| error.kind());
        expect(
            nowhere.err(),
            Some(ErrorKind::AddrNotAvailable),
            "an address it lacks",
        );
        expect(count(&fd, RTM_GETADDR, RTM_NEWADDR), 2, "addresses of lo");
        let listener = listener(0);
        let mut near = must(
            TcpStream::connect(listener.local_addr().unwrap()),
            "connect",
        );
        let (mut far, _) = must(listener.accept(), "accept");
        must(near.write_all(b"hello"), "a write");
        let mut bytes = [0; 5];
        must(far.read_exact(&mut bytes), "a read");
        expect(&bytes, b"hello", "what came through");
    });
}

/// Ports, tables of sockets and settings of two namespaces.
fn apart() {
    let outer = listener(0);
    let port = port_of(&outer);
    let datagrams = must(UdpSocket::bind("127.0.0.1:0"), "a datagram socket");
    let datagram_port = must(datagrams.local_addr(), "its address").port();
    let heard = netlink::open(RTMGRP_LINK | RTMGRP_IPV4_IFADDR);
    let ports = must(fs::read_to_string(PORTS), PORTS);
    isolated(|| {
        let outside = udp();
        must(unshare(CLONE_NEWNET), "unshare");
        must(raise(&udp()), "lo up");
        let refused = connect(port).err();
        expect(refused, Some(ErrorKind::ConnectionRefused), "the port here");
        let own = listener(port);
        must(connect(port), "a connection to the own one");
        must(own.accept(), "accept");
        must(
            UdpSocket::bind((Ipv4Addr::LOCALHOST, datagram_port)),
            "the same datagram port",
        );
        let table = must(fs::read_to_string("/proc/net/tcp"), "/proc/net/tcp");
        let listening = table.lines().filter(|line| line.contains(" 0A "));
        expect(listening.count(), 1, "the listeners here");
        must(fs::write(PORTS, "40000 40001"), PORTS);
        let first = port_of(&listener(0));
        expect(
            (40000..=40001).contains(&first),
            true,
            "a port of the range",
        );
        let mut mtu = IfReq::named("lo");
        mtu.set_int(1300);
        must(ioctl_ifreq(&udp(), SIOCSIFMTU, &mut mtu), "an MTU");
        // A socket made before is still outside.
        let to: SocketAddr = (Ipv4Addr::LOCALHOST, datagram_port).into();
        let outside = UdpSocket::from(outside);
        must(outside.send_to(b"out", to), "a datagram outside");
    });
    let mut bytes = [0; 8];
    must(
        datagrams.set_read_timeout(Some(Duration::from_secs(2))),
        "a timeout",
    );
    let (length, _) = must(datagrams.recv_from(&mut bytes), "the datagram");
    expect(&bytes[..length], b"out", "what came");
    expect(outer.set_nonblocking(true).is_ok(), true, "nonblocking");
    let nobody = outer.accept().map_err(|error| error.kind());
    expect(nobody.err(), Some(ErrorKind::WouldBlock), "a connection");
    expect(must(fs::read_to_string(PORTS), PORTS), ports, "the range");
    let mut byte = [0; 1];
    let quiet = cases::net::recv(&heard, &mut byte, cases::net::MSG_DONTWAIT);
    expect(
        quiet.map_err(code).err(),
        Some(EAGAIN),
        "what was announced",
    );
}

/// The first port for everyone and the groups that may ping are settings of
/// a namespace too, which its owner changes.
fn settings() {
    const STEP: &str = "/proc/sys/net/ipv4/ip_local_port_step_width";
    const START: &str = "/proc/sys/net/ipv4/ip_unprivileged_port_start";
    const PINGERS: &str = "/proc/sys/net/ipv4/ping_group_range";
    let set = |path: &str, text: &str| fs::write(path, text).map_err(code).err();
    let get = |path: &str| must(fs::read_to_string(path), path);
    let before = [START, PINGERS, STEP].map(get);
    expect(&before[0][..], "1024\n", START);
    isolated(|| {
        must(unshare(CLONE_NEWNET), "unshare");
        must(raise(&udp()), "lo up");
        expect(&get(PINGERS)[..], "1\t0\n", "who may ping");
        assert_eq!(get(STEP), "0\n");
        for (path, text, want) in [
            (STEP, "-1", Some(EINVAL)),
            (STEP, "37", None),
            (START, "32769", Some(EINVAL)),
            (START, "80", None),
            (PORTS, "79 60000", Some(EINVAL)),
            (PINGERS, "5 x", Some(EINVAL)),
            (PINGERS, "0 4294967295", Some(EINVAL)),
            (PINGERS, "100 200", None),
        ] {
            expect(set(path, text), want, &format!("{path} set to {text}"));
        }
        assert_eq!(get(STEP), "37\n");
        expect(&get(PINGERS)[..], "100\t200\n", "who may ping");
        expect(set(PINGERS, "200 100"), None, "nobody may");
        expect(&get(PINGERS)[..], "1\t0\n", "who may ping");
        become_user(1000, 100, &[]);
        let bind = |port| UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).map_err(code);
        expect(bind(79).err(), Some(EACCES), "a port below the first");
        expect(bind(80).err(), None, "the first");
        expect(set(START, "0"), Some(EACCES), "a user");
    });
    expect(
        [START, PINGERS, STEP].map(get),
        before,
        "the settings outside",
    );
}

/// Abstract names are of a namespace; paths are not.
fn unix_names() {
    let name = must(UnixAddr::from_abstract_name("net_namespaces"), "a name");
    let path = format!("{HERE}/socket");
    let _outer = must(UnixListener::bind_addr(&name), "the name");
    let by_path = must(UnixListener::bind(&path), "the path");
    isolated(|| {
        must(unshare(CLONE_NEWNET), "unshare");
        let refused = UnixStream::connect_addr(&name).map_err(|error| error.kind());
        expect(
            refused.err(),
            Some(ErrorKind::ConnectionRefused),
            "the name here",
        );
        let _own = must(UnixListener::bind_addr(&name), "the same name");
        must(UnixStream::connect_addr(&name), "the own one");
        must(UnixStream::connect(&path), "the path");
        must(enter("/proc/1/ns/net", CLONE_NEWNET), "setns");
        must(UnixStream::connect_addr(&name), "the name back outside");
    });
    must(by_path.accept(), "accept");
}

/// Who may administer which namespace.
fn capabilities() {
    isolated(|| {
        become_user(1000, 100, &[]);
        must(call(Sys::prctl, [4, 1]), "dumpable");
        let host = must(fs::File::open("/proc/self/ns/net"), "the namespace");
        expect(unshare(CLONE_NEWNET), Err(EPERM), "one by a user");
        let before = (udp(), netlink::open(0));
        must(unshare(CLONE_NEWUSER), "a user namespace");
        let raw = |domain, protocol| socket_of(domain, SOCK_RAW, protocol).map_err(code);
        let low = |address: &str| {
            let fd = must(socket(AF_INET, SOCK_STREAM), "a socket");
            bind(&fd, address.parse().expect("an address")).map_err(code)
        };
        let address = |fd: &OwnedFd| {
            let fixed = ifaddrmsg(AF_INET as u8, 32, 0, 1);
            let flags = NLM_F_ACK | NLM_F_CREATE;
            let request = Request::new(RTM_NEWADDR, flags, 3, &fixed);
            ask(fd, request.attr(IFA_LOCAL, &[10, 5, 0, 1]), RTM_NEWADDR, 3)
        };
        let force = |fd: &OwnedFd| set_int(fd, SOL_SOCKET, SO_SNDBUFFORCE, 4096).map_err(code);
        expect(raise(&udp()), Err(EPERM), "lo of the host");
        expect(address(&netlink::open(0)), -EPERM, "an address of the host");
        expect(
            raw(AF_INET, IPPROTO_ICMP).err(),
            Some(EPERM),
            "a raw socket",
        );
        expect(raw(AF_PACKET, 0).err(), Some(EPERM), "a packet socket");
        expect(low("127.0.0.1:81"), Err(EACCES), "a low port of the host");
        must(unshare(CLONE_NEWNET), "its own network");
        expect(raise(&before.0), Err(EPERM), "lo of the host, still");
        expect(address(&before.1), -EPERM, "an address there, still");
        must(raise(&udp()), "its own lo");
        expect(address(&netlink::open(0)), 0, "its own address");
        must(raw(AF_INET, IPPROTO_ICMP), "its own raw socket");
        must(raw(AF_PACKET, 0), "its own packet socket");
        must(low("10.5.0.1:81"), "its own low port");
        expect(force(&udp()), Err(EPERM), "a buffer past the limit");
        let back = call(Sys::setns, [host.as_raw_fd() as u64, CLONE_NEWNET]);
        expect(back, Err(EPERM), "the host's network");
    });
}

/// The files that name a namespace, and how one keeps it.
fn links() {
    let place = format!("{HERE}/net");
    must(fs::write(&place, ""), "a file");
    let before = namespace("self", "net");
    isolated(|| {
        must(unshare(CLONE_NEWNET), "unshare");
        expect(namespace("self", "net") == before, false, "the namespace");
        must(raise(&udp()), "lo up");
        must(mount("/proc/self/ns/net", &place, "", MS_BIND), "a mount");
        let file = must(fs::File::open("/proc/self/ns/net"), "a file");
        let fd = file.as_raw_fd() as u64;
        must(call(Sys::ioctl, [fd, NS_GET_USERNS]), "its owner");
        let wrong = call(Sys::setns, [fd, CLONE_NEWUTS]);
        expect(wrong, Err(EINVAL), "another kind");
    });
    isolated(|| {
        must(enter(&place, 0), "setns");
        let mut request = IfReq::named("lo");
        must(ioctl_ifreq(&udp(), SIOCGIFFLAGS, &mut request), "its flags");
        expect(request.flags() & IFF_UP, IFF_UP, "lo as it was left");
    });
    must(umount(&place, 0), "umount");
    // What `/proc/<pid>/net` shows is of that process.
    let (child, parent) = turns();
    let pid = cases::sys::spawn(|| {
        must(unshare(CLONE_NEWNET), "unshare");
        child.pass();
        0
    });
    parent.take();
    let table = get(&pid.to_string(), "net/dev");
    expect(table.lines().count(), 3, "the interfaces of the other");
    parent.give();
    expect(cases::sys::wait(pid), 0, "the other");
}

/// A child may begin in a new namespace, along with new ones of the other
/// kinds.
fn cloned() {
    let others = CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWPID | CLONE_NEWCGROUP;
    for flags in [CLONE_NEWNET, CLONE_NEWNET | CLONE_NEWUSER | others] {
        let args = CloneArgs {
            flags,
            ..CloneArgs::fork()
        };
        let child = must(clone3(&args, || (interfaces() != ["lo"]) as i32), "clone3");
        expect(sys::wait(child), 0, "the child finds lo");
    }
}

/// A namespace ends with its last process, whatever the connections closed
/// in it wait for. A user namespace of its own, which may have one at a time,
/// counts no other test's.
fn ended() {
    const LIMIT: &str = "/proc/sys/user/max_net_namespaces";
    must(unshare(CLONE_NEWUSER), "unshare");
    map_to_root(0, 0);
    must(fs::write(LIMIT, "1"), LIMIT);
    for _ in 0..3 {
        isolated(|| {
            // Linux takes namespaces down in its own time, those of other
            // tests first.
            let until = Instant::now() + Duration::from_secs(8);
            while let Err(error) = unshare(CLONE_NEWNET) {
                expect(error, ENOSPC, "one past the limit");
                expect(Instant::now() < until, true, "one ended in time");
                std::thread::sleep(Duration::from_millis(1));
            }
            must(raise(&udp()), "lo up");
            let listener = listener(0);
            let near = must(connect(port_of(&listener)), "connect");
            let far = must(listener.accept(), "accept");
            drop(near);
            drop(far);
        });
    }
}

/// An open setting is that of the namespace it was opened in, whoever writes
/// to it.
fn open_settings() {
    let settings = [
        "/proc/sys/net/ipv4/ip_forward",
        "/proc/sys/net/ipv4/conf/default/forwarding",
    ];
    let read = |path| must(fs::read_to_string(path), path);
    let here = settings.map(read);
    let there = here.clone().map(|value| match value.trim() {
        "0" => "1\n",
        _ => "0\n",
    });
    let (namespace, files) = std::thread::scope(|scope| {
        let opening = scope.spawn(|| {
            must(unshare(CLONE_NEWNET), "unshare");
            let namespace = must(fs::File::open("/proc/thread-self/ns/net"), "a namespace");
            let open = |path| must(fs::OpenOptions::new().write(true).open(path), path);
            (namespace, settings.map(open))
        });
        opening.join().expect("a thread that opens")
    });
    for (mut file, value) in files.into_iter().zip(there) {
        must(file.write_all(value.as_bytes()), "a setting of another");
    }
    expect(settings.map(read), here, "the settings here");
    isolated(|| {
        must(
            call(Sys::setns, [namespace.as_raw_fd() as u64, CLONE_NEWNET]),
            "setns",
        );
        expect(settings.map(read), there.map(String::from), "those there");
    });
}

fn main() {
    let _ = fs::remove_dir_all(HERE);
    must(fs::create_dir_all(HERE), "a directory");
    must(
        fs::set_permissions(HERE, std::os::unix::fs::PermissionsExt::from_mode(0o777)),
        "its mode",
    );
    alone();
    apart();
    settings();
    open_settings();
    unix_names();
    capabilities();
    links();
    isolated(cloned);
    isolated(ended);
}
