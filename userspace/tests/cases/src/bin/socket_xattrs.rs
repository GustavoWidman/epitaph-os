//! User attributes on socket nodes and on the sockets themselves.

use std::fs::{self, File};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};

use cases::identity::{
    become_user, become_user_with, cap, expect, isolated, must, CAP_FOWNER, CAP_NET_RAW,
};
use cases::namespaces::{mount, umount, unshare, CLONE_NEWNET};
use cases::net::{socket_of, AF_INET, AF_INET6, AF_NETLINK, AF_PACKET, SOCK_DGRAM, SOCK_RAW};
use cases::netlink::NETLINK_USERSOCK;
use cases::overlays::Layers;
use cases::packet::ETH_P_ALL;
use cases::raw::{at, call, text, Sys, E2BIG, EINVAL, ENODATA, ENOSPC, EOPNOTSUPP, EPERM, ERANGE};
use cases::socket_xattrs::{label, listener, remove, set};
use cases::unix::{pair, receive_files, send_files, AF_UNIX, SOCK_SEQPACKET};

fn limits() {
    let (left, right) = must(UnixStream::pair(), "socketpair");
    let fd = left.as_raw_fd() as u64;
    let add = |name: &str, bytes: &[u8]| set(fd, name, bytes, 0);
    expect(set(fd, "user.x", b"", 4), Err(EINVAL), "unknown flag");
    expect(add("trusted.x", b""), Err(EOPNOTSUPP), "trusted attribute");
    expect(
        add("system.sockprotoname", b""),
        Err(EOPNOTSUPP),
        "protocol",
    );
    let long = format!("user.{}", "x".repeat(251));
    expect(add(&long, b""), Err(ERANGE), "256 byte name");
    let large = vec![1; 65537];
    expect(add("user.x", &large), Err(E2BIG), "oversized value");
    let full = &large[..65536];
    must(add("user.x", full), "first 64 KiB");
    must(add("user.y", full), "second 64 KiB");
    expect(add("user.z", b"x"), Err(ENOSPC), "over 128 KiB");
    expect(
        add("user.x", b"x"),
        Err(ENOSPC),
        "charge before replacement",
    );
    must(add("user.z", b""), "only values count");
    label(right.as_raw_fd() as u64, b"UNIX-STREAM\0", b"other");
    must(remove(fd, "user.y"), "make room");
    must(add("user.x", full), "replace at exactly 128 KiB");
    must(add("user.y", full), "replacement freed the old value");

    for i in 3..128 {
        must(add(&format!("user.{i}"), b""), "fill attribute slots");
    }
    expect(add("user.extra", b""), Err(ENOSPC), "129th attribute");
    expect(
        set(fd, "user.z", b"", 1),
        Err(ENOSPC),
        "charge before CREATE",
    );
    expect(
        set(fd, "user.z", b"", 2),
        Err(ENOSPC),
        "replace at capacity",
    );
    must(remove(fd, "user.z"), "free a slot");
    must(add("user.extra", b""), "reuse a slot");
}

/// The owner and group reported by `fstat` on a socket descriptor.
fn owner(socket: &impl AsFd) -> (u32, u32) {
    let file = File::from(must(socket.as_fd().try_clone_to_owned(), "dup"));
    let meta = must(file.metadata(), "fstat");
    (meta.uid(), meta.gid())
}

/// Checks `fstat` ownership and setting, reading and removing `user.*`
/// attributes on a socket descriptor.
fn check_owned(socket: &(impl AsFd + AsRawFd), uid: u32, gid: u32, protocol: &[u8], what: &str) {
    expect(owner(socket), (uid, gid), what);
    let fd = socket.as_raw_fd() as u64;
    label(fd, protocol, b"owned");
    must(remove(fd, "user.role"), what);
    expect(remove(fd, "user.role"), Err(ENODATA), what);
}

fn receive_one(channel: &OwnedFd) -> OwnedFd {
    let mut byte = [0u8; 1];
    let (count, _, mut files) = receive_files(channel, &mut byte, 64, 0);
    expect(count, 1, "received byte");
    expect(files.len(), 1, "received descriptor");
    files.pop().expect("one descriptor")
}

/// An unprivileged user owns the sockets it creates and may label them.
fn ordinary_user() {
    let unix_path = "/tmp/socket-xattrs-user";
    let _ = fs::remove_file(unix_path);
    isolated(|| {
        become_user(1000, 100, &[]);

        let tcp_listener = must(TcpListener::bind("127.0.0.1:0"), "TCP listener");
        let addr = must(tcp_listener.local_addr(), "TCP local addr");
        let tcp_client = must(TcpStream::connect(addr), "TCP connect");
        let (tcp_accepted, _) = must(tcp_listener.accept(), "TCP accept");
        check_owned(&tcp_listener, 1000, 100, b"TCP\0", "TCP listener");
        check_owned(&tcp_client, 1000, 100, b"TCP\0", "TCP client");
        check_owned(&tcp_accepted, 1000, 100, b"TCP\0", "TCP accepted");

        let tcp6 = must(TcpListener::bind("[::1]:0"), "TCPv6 listener");
        check_owned(&tcp6, 1000, 100, b"TCPv6\0", "TCPv6 listener");

        let udp = must(UdpSocket::bind("127.0.0.1:0"), "UDP socket");
        check_owned(&udp, 1000, 100, b"UDP\0", "UDP socket");
        let udp6 = must(UdpSocket::bind("[::1]:0"), "UDPv6 socket");
        check_owned(&udp6, 1000, 100, b"UDPv6\0", "UDPv6 socket");

        let unix_listener = must(UnixListener::bind(unix_path), "Unix listener");
        let unix_client = must(UnixStream::connect(unix_path), "Unix connect");
        let (unix_accepted, _) = must(unix_listener.accept(), "Unix accept");
        check_owned(&unix_listener, 1000, 100, b"UNIX-STREAM\0", "Unix listener");
        check_owned(&unix_client, 1000, 100, b"UNIX-STREAM\0", "Unix client");
        check_owned(&unix_accepted, 1000, 100, b"UNIX-STREAM\0", "Unix accepted");

        let unix_dgram = must(UnixDatagram::unbound(), "Unix datagram");
        check_owned(&unix_dgram, 1000, 100, b"UNIX\0", "Unix datagram");
        let unix_seq = must(socket_of(AF_UNIX, SOCK_SEQPACKET, 0), "Unix seqpacket");
        check_owned(&unix_seq, 1000, 100, b"UNIX\0", "Unix seqpacket");

        let (left, right) = must(UnixStream::pair(), "stream socketpair");
        check_owned(&left, 1000, 100, b"UNIX-STREAM\0", "stream pair left");
        check_owned(&right, 1000, 100, b"UNIX-STREAM\0", "stream pair right");

        let (dleft, dright) = must(UnixDatagram::pair(), "dgram socketpair");
        check_owned(&dleft, 1000, 100, b"UNIX\0", "dgram pair left");
        check_owned(&dright, 1000, 100, b"UNIX\0", "dgram pair right");

        let netlink = must(
            socket_of(AF_NETLINK, SOCK_RAW, NETLINK_USERSOCK),
            "netlink socket",
        );
        check_owned(&netlink, 1000, 100, b"NETLINK\0", "netlink socket");
    });
    let _ = fs::remove_file(unix_path);
}

/// Raw and packet sockets belong to the user that opens them, even when that
/// user holds only `CAP_NET_RAW`.
fn raw_and_packet_owner() {
    isolated(|| {
        become_user_with(1000, 100, &[], cap(CAP_NET_RAW));
        let raw = must(socket_of(AF_INET, SOCK_RAW, 1), "raw ICMP socket");
        check_owned(&raw, 1000, 100, b"RAW\0", "raw socket");
        let raw6 = must(socket_of(AF_INET6, SOCK_RAW, 58), "raw ICMPv6 socket");
        check_owned(&raw6, 1000, 100, b"RAWv6\0", "raw6 socket");
        let packet = must(
            socket_of(AF_PACKET, SOCK_RAW, i32::from(ETH_P_ALL.to_be())),
            "packet socket",
        );
        check_owned(&packet, 1000, 100, b"PACKET\0", "packet socket");
    });
}

/// Ping sockets opened by an unprivileged user in `ping_group_range` belong to
/// that user.
fn ping_owner() {
    isolated(|| {
        must(unshare(CLONE_NEWNET), "unshare net");
        must(
            fs::write("/proc/sys/net/ipv4/ping_group_range", "100 100\n"),
            "ping_group_range",
        );
        become_user(1000, 100, &[]);
        let ping = must(socket_of(AF_INET, SOCK_DGRAM, 1), "ICMP ping socket");
        check_owned(&ping, 1000, 100, b"PING\0", "ping socket");
        let ping6 = must(socket_of(AF_INET6, SOCK_DGRAM, 58), "ICMPv6 ping socket");
        check_owned(&ping6, 1000, 100, b"PINGv6\0", "ping6 socket");
    });
}

/// `fchown` updates who may write `user.*` attributes on a socket, and
/// `CAP_FOWNER` overrides the ownership check.
fn fchown_and_fowner() {
    let udp = must(UdpSocket::bind("127.0.0.1:0"), "UDP socket");
    let fd = udp.as_raw_fd() as u64;
    must(call(Sys::fchown, [fd, 2000, 200]), "fchown");
    expect(owner(&udp), (2000, 200), "chowned UDP");
    isolated(|| {
        become_user(1000, 100, &[]);
        expect(set(fd, "user.role", b"no", 0), Err(EPERM), "non-owner");
    });
    isolated(|| {
        become_user(2000, 200, &[]);
        check_owned(&udp, 2000, 200, b"UDP\0", "new owner");
    });
    isolated(|| {
        become_user_with(1000, 100, &[], cap(CAP_FOWNER));
        must(set(fd, "user.role", b"fowner", 0), "CAP_FOWNER set");
        must(remove(fd, "user.role"), "CAP_FOWNER remove");
    });
}

/// Socket inode ownership follows `fsuid` and `fsgid` rather than `euid` and
/// `egid`.
fn fsuid_owner() {
    isolated(|| {
        must(call(Sys::setfsgid, [200]), "setfsgid");
        must(call(Sys::setfsuid, [2000]), "setfsuid");
        let tcp = must(TcpListener::bind("127.0.0.1:0"), "TCP under fsuid");
        let udp = must(UdpSocket::bind("127.0.0.1:0"), "UDP under fsuid");
        let (left, right) = must(UnixStream::pair(), "socketpair under fsuid");
        expect(owner(&tcp), (2000, 200), "TCP fsuid");
        expect(owner(&udp), (2000, 200), "UDP fsuid");
        expect(owner(&left), (2000, 200), "pair left fsuid");
        expect(owner(&right), (2000, 200), "pair right fsuid");
        must(call(Sys::setfsuid, [0]), "restore fsuid");
        must(call(Sys::setfsgid, [0]), "restore fsgid");

        isolated(|| {
            become_user(2000, 200, &[]);
            check_owned(&tcp, 2000, 200, b"TCP\0", "TCP by fsuid owner");
            check_owned(&udp, 2000, 200, b"UDP\0", "UDP by fsuid owner");
            check_owned(&left, 2000, 200, b"UNIX-STREAM\0", "pair by fsuid owner");
        });
        isolated(|| {
            become_user(1000, 100, &[]);
            expect(
                set(tcp.as_raw_fd() as u64, "user.role", b"other", 0),
                Err(EPERM),
                "TCP by another user",
            );
            expect(
                set(udp.as_raw_fd() as u64, "user.role", b"other", 0),
                Err(EPERM),
                "UDP by another user",
            );
        });
    });
}

/// An accepted TCP or Unix connection belongs to the user that called
/// `accept`, not to the user that created the listener.
fn accepted_owner() {
    let unix_path = "/tmp/socket-xattrs-accept";
    let _ = fs::remove_file(unix_path);
    let [parent_end, child_end] = pair(SOCK_DGRAM);

    // User 1000 creates both listeners and initiates a connection to each.
    isolated(|| {
        become_user(1000, 100, &[]);
        let tcp_listener = must(TcpListener::bind("127.0.0.1:0"), "TCP listener");
        let addr = must(tcp_listener.local_addr(), "TCP addr");
        let tcp_client = must(TcpStream::connect(addr), "TCP client");
        let unix_listener = must(UnixListener::bind(unix_path), "Unix listener");
        let unix_client = must(UnixStream::connect(unix_path), "Unix client");

        expect(owner(&tcp_listener), (1000, 100), "TCP listener owner");
        expect(owner(&unix_listener), (1000, 100), "Unix listener owner");
        must(
            set(tcp_listener.as_raw_fd() as u64, "user.role", b"listen", 0),
            "label TCP listener",
        );
        must(
            set(unix_listener.as_raw_fd() as u64, "user.role", b"listen", 0),
            "label Unix listener",
        );

        let tcp_listener_fd = OwnedFd::from(tcp_listener);
        let tcp_client_fd = OwnedFd::from(tcp_client);
        let unix_listener_fd = OwnedFd::from(unix_listener);
        let unix_client_fd = OwnedFd::from(unix_client);
        send_files(&child_end, b"1", &[&tcp_listener_fd]);
        send_files(&child_end, b"2", &[&tcp_client_fd]);
        send_files(&child_end, b"3", &[&unix_listener_fd]);
        send_files(&child_end, b"4", &[&unix_client_fd]);
    });

    let tcp_listener = TcpListener::from(receive_one(&parent_end));
    let _tcp_client = receive_one(&parent_end);
    let unix_listener = UnixListener::from(receive_one(&parent_end));
    let _unix_client = receive_one(&parent_end);

    // Descriptor passing keeps the creator as owner.
    expect(owner(&tcp_listener), (1000, 100), "passed TCP listener");
    expect(owner(&unix_listener), (1000, 100), "passed Unix listener");

    // A different unprivileged user accepts both connections.
    isolated(|| {
        become_user(2000, 200, &[]);
        expect(
            set(tcp_listener.as_raw_fd() as u64, "user.role", b"nope", 0),
            Err(EPERM),
            "acceptor cannot label TCP listener",
        );
        expect(
            set(unix_listener.as_raw_fd() as u64, "user.role", b"nope", 0),
            Err(EPERM),
            "acceptor cannot label Unix listener",
        );

        let (accepted_tcp, _) = must(tcp_listener.accept(), "accept TCP");
        let (accepted_unix, _) = must(unix_listener.accept(), "accept Unix");
        check_owned(&accepted_tcp, 2000, 200, b"TCP\0", "accepted TCP");
        check_owned(&accepted_unix, 2000, 200, b"UNIX-STREAM\0", "accepted Unix");

        must(
            set(accepted_tcp.as_raw_fd() as u64, "user.role", b"accepted", 0),
            "relabel accepted TCP",
        );
        must(
            set(
                accepted_unix.as_raw_fd() as u64,
                "user.role",
                b"accepted",
                0,
            ),
            "relabel accepted Unix",
        );
        let accepted_tcp_fd = OwnedFd::from(accepted_tcp);
        let accepted_unix_fd = OwnedFd::from(accepted_unix);
        send_files(&child_end, b"5", &[&accepted_tcp_fd]);
        send_files(&child_end, b"6", &[&accepted_unix_fd]);
    });

    let accepted_tcp = receive_one(&parent_end);
    let accepted_unix = receive_one(&parent_end);

    // The listener's owner cannot modify the acceptor's connections.
    isolated(|| {
        become_user(1000, 100, &[]);
        expect(owner(&accepted_tcp), (2000, 200), "TCP accepted owner");
        expect(owner(&accepted_unix), (2000, 200), "Unix accepted owner");
        expect(
            set(accepted_tcp.as_raw_fd() as u64, "user.role", b"nope", 0),
            Err(EPERM),
            "listener owner cannot set accepted TCP label",
        );
        expect(
            remove(accepted_tcp.as_raw_fd() as u64, "user.role"),
            Err(EPERM),
            "listener owner cannot remove accepted TCP label",
        );
        expect(
            set(accepted_unix.as_raw_fd() as u64, "user.role", b"nope", 0),
            Err(EPERM),
            "listener owner cannot set accepted Unix label",
        );
        expect(
            remove(accepted_unix.as_raw_fd() as u64, "user.role"),
            Err(EPERM),
            "listener owner cannot remove accepted Unix label",
        );
        must(
            remove(tcp_listener.as_raw_fd() as u64, "user.role"),
            "listener owner removes TCP listener label",
        );
        must(
            remove(unix_listener.as_raw_fd() as u64, "user.role"),
            "listener owner removes Unix listener label",
        );
    });

    let _ = fs::remove_file(unix_path);
}

fn main() {
    let dir = "/tmp/socket-xattrs";
    must(std::fs::create_dir_all(dir), dir);
    must(mount("none", dir, "tmpfs", 0), "tmpfs");
    listener(&format!("{dir}/socket"));
    let layers = Layers::new(dir);
    layers.mount("");
    listener(&layers.at("merged/socket"));
    layers.unmount();
    must(umount(dir, 0), "unmount tmpfs");

    let tcp = must(TcpListener::bind("127.0.0.1:0"), "TCP listener");
    let fd = tcp.as_raw_fd() as u64;
    label(fd, b"TCP\0", b"tcp");
    let copy = must(tcp.try_clone(), "duplicate listener");
    let name = text("user.role");
    let mut byte = 0u8;
    let args = [fd, at(&name), (&raw mut byte) as u64, 1];
    expect(call(Sys::fgetxattr, args), Err(ERANGE), "short value");
    must(
        remove(copy.as_raw_fd() as u64, "user.role"),
        "remove via dup",
    );
    expect(remove(fd, "user.role"), Err(ENODATA), "shared attributes");
    limits();
    ordinary_user();
    raw_and_packet_owner();
    ping_owner();
    fsuid_owner();
    fchown_and_fowner();
    accepted_owner();
}
