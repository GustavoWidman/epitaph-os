//! `net.ipv4.tcp_migrate_req`: migrating queued and half-open TCP connections
//! of a closed or shut down `SO_REUSEPORT` listener to another listener in its
//! group, and resetting them when disabled or when no live listener remains.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::{become_user, expect, isolated, must};
use cases::net::{
    accept, bind, listen, local_addr, poll_one, raw, set_int, shutdown, socket, PollFd, AF_INET,
    AF_INET6, EAGAIN, POLLIN, SOCK_NONBLOCK, SOCK_STREAM, SOL_SOCKET, SO_REUSEPORT,
};
use cases::networks::Machine;
use cases::raw::{EACCES, EINVAL};
use cases::tunnel::{checksum, Tunnel, IFF_NO_PI, IFF_TUN};

const PATH: &str = "/proc/sys/net/ipv4/tcp_migrate_req";
const SHUT_RD: i32 = 0;
const ECONNRESET: i32 = 104;

const TUN_LOCAL: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);
const TUN_PEER: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);

const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;

fn read_sysctl() -> String {
    must(fs::read_to_string(PATH), PATH)
}

fn write_sysctl(value: &str) -> Result<(), i32> {
    fs::write(PATH, value).map_err(|err| err.raw_os_error().unwrap_or(0))
}

fn netstat_counter(name: &str) -> u64 {
    let text = must(fs::read_to_string("/proc/net/netstat"), "/proc/net/netstat");
    let mut lines = text.lines();
    while let (Some(header), Some(values)) = (lines.next(), lines.next()) {
        if let (Some(names), Some(nums)) = (
            header.strip_prefix("TcpExt: "),
            values.strip_prefix("TcpExt: "),
        ) {
            for (k, v) in names.split_whitespace().zip(nums.split_whitespace()) {
                if k == name {
                    return v.parse().unwrap_or(0);
                }
            }
        }
    }
    0
}

fn reuseport_group(ip: IpAddr, count: usize, backlog: i32) -> (SocketAddr, Vec<OwnedFd>) {
    let family = match ip {
        IpAddr::V4(_) => AF_INET,
        IpAddr::V6(_) => AF_INET6,
    };
    let mut addr = SocketAddr::new(ip, 0);
    let mut listeners = Vec::with_capacity(count);
    for _ in 0..count {
        let fd = must(socket(family, SOCK_STREAM | SOCK_NONBLOCK), "socket");
        must(set_int(&fd, SOL_SOCKET, SO_REUSEPORT, 1), "SO_REUSEPORT");
        must(bind(&fd, addr), &format!("bind {addr}"));
        must(listen(&fd, backlog), "listen");
        addr = must(local_addr(&fd), "getsockname");
        listeners.push(fd);
    }
    (addr, listeners)
}

/// Checks sysctl defaults, validation, permissions, and per-netns isolation.
fn sysctl_isolation() {
    let a = Machine::new();
    let b = Machine::new();
    a.on(|| {
        expect(read_sysctl(), "0\n".to_string(), "default tcp_migrate_req");
        must(write_sysctl("1\n"), "enable in netns a");
        expect(read_sysctl(), "1\n".to_string(), "enabled in netns a");
        for bad in ["2\n", "-1\n", "abc\n"] {
            expect(write_sysctl(bad), Err(EINVAL), "invalid tcp_migrate_req");
        }
        isolated(|| {
            become_user(1000, 100, &[]);
            expect(write_sysctl("0"), Err(EACCES), "non-root write");
        });
    });
    b.on(|| {
        expect(
            read_sysctl(),
            "0\n".to_string(),
            "independent default in netns b",
        );
    });
}

/// Connects `total` clients to `addr` without accepting yet, waits until at
/// least `listeners[0]` has queued connections, stops `listeners[0]` via close
/// or `shutdown(SHUT_RD)`, and checks that all connections survive when
/// `migrate` is enabled or that those on `listeners[0]` reset when disabled.
fn queued_case(ip: IpAddr, migrate: bool, use_shutdown: bool) {
    const TOTAL: usize = 32;
    let machine = Machine::new();
    machine.on(|| {
        must(
            write_sysctl(if migrate { "1\n" } else { "0\n" }),
            "set tcp_migrate_req",
        );
        let (addr, mut listeners) = reuseport_group(ip, 2, 128);
        let mut clients = Vec::with_capacity(TOTAL);
        for i in 0..TOTAL {
            let mut client = must(TcpStream::connect(addr), &format!("connect {i}"));
            must(client.set_nodelay(true), "TCP_NODELAY");
            must(client.write_all(&[i as u8]), "client write");
            clients.push(client);
        }

        // Wait until both listeners have at least one connection queued so we
        // know closing listeners[0] actually exercises migration/reset.
        for (idx, listener) in listeners.iter().enumerate() {
            let ready = must(poll_one(listener, POLLIN, 2000), "poll listener");
            if ready & POLLIN == 0 {
                fail(format!(
                    "listener {idx} had no queued connections out of {TOTAL} on {addr}"
                ));
            }
        }

        let before_ok = netstat_counter("TCPMigrateReqSuccess");
        let before_fail = netstat_counter("TCPMigrateReqFailure");

        let victim = listeners.remove(0);
        let survivor = &listeners[0];
        if use_shutdown {
            must(shutdown(&victim, SHUT_RD), "shutdown(SHUT_RD)");
        } else {
            drop(victim);
        }

        if migrate {
            let mut seen = BTreeSet::new();
            let deadline = Instant::now() + Duration::from_secs(5);
            while seen.len() < TOTAL {
                let left = deadline
                    .saturating_duration_since(Instant::now())
                    .as_millis() as i32;
                if left <= 0 {
                    fail(format!(
                        "only {}/{TOTAL} migrated connections accepted on {addr}",
                        seen.len()
                    ));
                }
                let ready = must(poll_one(survivor, POLLIN, left), "poll survivor");
                if ready & POLLIN == 0 {
                    continue;
                }
                loop {
                    let (fd, _) = match accept(survivor, 0) {
                        Ok(pair) => pair,
                        Err(err) if err.raw_os_error() == Some(EAGAIN) => break,
                        Err(err) => fail(format!("accept on survivor failed: {err}")),
                    };
                    let mut stream = TcpStream::from(fd);
                    must(stream.set_nonblocking(false), "blocking");
                    must(
                        stream.set_read_timeout(Some(Duration::from_secs(2))),
                        "read timeout",
                    );
                    let mut byte = [0u8; 1];
                    must(stream.read_exact(&mut byte), "read tag");
                    must(stream.write_all(&[byte[0].wrapping_add(1)]), "write reply");
                    if !seen.insert(byte[0]) {
                        fail(format!("connection {} accepted twice", byte[0]));
                    }
                }
            }
            for (i, client) in clients.iter_mut().enumerate() {
                must(
                    client.set_read_timeout(Some(Duration::from_secs(2))),
                    "client read timeout",
                );
                let mut reply = [0u8; 1];
                must(
                    client.read_exact(&mut reply),
                    &format!("client {i} read reply without reset"),
                );
                expect(reply[0], (i as u8).wrapping_add(1), "echo reply");
            }
            let after_ok = netstat_counter("TCPMigrateReqSuccess");
            let after_fail = netstat_counter("TCPMigrateReqFailure");
            if after_ok <= before_ok {
                fail(format!(
                    "TCPMigrateReqSuccess did not increase ({before_ok} -> {after_ok})"
                ));
            }
            expect(after_fail, before_fail, "no migration failures");
        } else {
            // Give resets time to reach peers, then drain everything on survivor.
            let mut accepted = BTreeSet::new();
            loop {
                let (fd, _) = match accept(survivor, 0) {
                    Ok(pair) => pair,
                    Err(err) if err.raw_os_error() == Some(EAGAIN) => break,
                    Err(err) => fail(format!("accept on survivor failed: {err}")),
                };
                let mut stream = TcpStream::from(fd);
                must(stream.set_nonblocking(false), "blocking");
                must(
                    stream.set_read_timeout(Some(Duration::from_secs(2))),
                    "read timeout",
                );
                let mut byte = [0u8; 1];
                must(stream.read_exact(&mut byte), "read tag");
                must(stream.write_all(&[byte[0].wrapping_add(1)]), "write reply");
                accepted.insert(byte[0] as usize);
            }
            if accepted.is_empty() || accepted.len() == TOTAL {
                fail(format!(
                    "expected split across two listeners, survivor had {}/{TOTAL}",
                    accepted.len()
                ));
            }
            let mut resets = 0usize;
            for (i, client) in clients.iter_mut().enumerate() {
                must(
                    client.set_read_timeout(Some(Duration::from_secs(2))),
                    "client read timeout",
                );
                let mut buf = [0u8; 1];
                if accepted.contains(&i) {
                    must(client.read_exact(&mut buf), "surviving client reply");
                    expect(buf[0], (i as u8).wrapping_add(1), "surviving reply");
                } else {
                    match client.read(&mut buf) {
                        Err(err) if err.raw_os_error() == Some(ECONNRESET) => resets += 1,
                        other => fail(format!(
                            "client {i} on closed listener expected ECONNRESET, got {other:?}"
                        )),
                    }
                }
            }
            expect(
                accepted.len() + resets,
                TOTAL,
                "every dropped connection was reset",
            );
        }
    });
}

/// Closing the last listener in a group with `tcp_migrate_req = 1` resets all
/// unaccepted connections and increments `TCPMigrateReqFailure`.
fn last_listener_resets() {
    const TOTAL: usize = 8;
    let machine = Machine::new();
    machine.on(|| {
        must(write_sysctl("1\n"), "enable tcp_migrate_req");
        let (addr, mut listeners) = reuseport_group(IpAddr::V4(Ipv4Addr::LOCALHOST), 2, 64);
        let mut clients = Vec::with_capacity(TOTAL);
        for i in 0..TOTAL {
            let mut client = must(TcpStream::connect(addr), "connect");
            must(client.write_all(&[i as u8]), "write");
            clients.push(client);
        }
        // Close first (migrates to second), then close the last listener.
        drop(listeners.remove(0));
        let before_fail = netstat_counter("TCPMigrateReqFailure");
        drop(listeners.remove(0));
        for (i, client) in clients.iter_mut().enumerate() {
            must(
                client.set_read_timeout(Some(Duration::from_secs(2))),
                "read timeout",
            );
            let mut buf = [0u8; 1];
            match client.read(&mut buf) {
                Err(err) if err.raw_os_error() == Some(ECONNRESET) => {}
                other => fail(format!(
                    "client {i} after last listener closed expected ECONNRESET, got {other:?}"
                )),
            }
        }
        let after_fail = netstat_counter("TCPMigrateReqFailure");
        if after_fail < before_fail + TOTAL as u64 {
            fail(format!(
                "TCPMigrateReqFailure did not count all {TOTAL} dropped connections ({before_fail} -> {after_fail})"
            ));
        }
    });
}

/// Three listeners: closing one spreads its queued connections across the two
/// remaining listeners by hash without resetting any.
fn three_listeners_spread() {
    const TOTAL: usize = 48;
    let machine = Machine::new();
    machine.on(|| {
        must(write_sysctl("1\n"), "enable tcp_migrate_req");
        let (addr, mut listeners) = reuseport_group(IpAddr::V4(Ipv4Addr::LOCALHOST), 3, 128);
        let mut clients = Vec::with_capacity(TOTAL);
        for i in 0..TOTAL {
            let mut client = must(TcpStream::connect(addr), "connect");
            must(client.write_all(&[i as u8]), "write");
            clients.push(client);
        }
        let ready = must(poll_one(&listeners[0], POLLIN, 2000), "poll victim");
        if ready & POLLIN == 0 {
            fail("first of three listeners had no queued connections");
        }
        drop(listeners.remove(0));

        let mut seen = BTreeSet::new();
        let mut per_survivor = [0usize; 2];
        while seen.len() < TOTAL {
            let mut fds = [
                PollFd {
                    fd: listeners[0].as_raw_fd(),
                    events: POLLIN,
                    revents: 0,
                },
                PollFd {
                    fd: listeners[1].as_raw_fd(),
                    events: POLLIN,
                    revents: 0,
                },
            ];
            // SAFETY: `fds` holds two valid pollfd entries.
            let ready = unsafe { raw::poll(fds.as_mut_ptr(), fds.len() as u64, 5000) };
            if ready <= 0 {
                fail(format!(
                    "accepted {}/{TOTAL} across two survivors, poll returned {ready}",
                    seen.len()
                ));
            }
            for (idx, listener) in listeners.iter().enumerate() {
                loop {
                    let (fd, _) = match accept(listener, 0) {
                        Ok(pair) => pair,
                        Err(err) if err.raw_os_error() == Some(EAGAIN) => break,
                        Err(err) => fail(format!("accept failed: {err}")),
                    };
                    let mut stream = TcpStream::from(fd);
                    must(stream.set_nonblocking(false), "blocking");
                    let mut tag = [0u8; 1];
                    must(stream.read_exact(&mut tag), "read tag");
                    must(stream.write_all(&tag), "echo tag");
                    if !seen.insert(tag[0]) {
                        fail(format!("connection {} accepted twice", tag[0]));
                    }
                    per_survivor[idx] += 1;
                }
            }
        }
        if per_survivor.contains(&0) {
            fail(format!(
                "connections did not spread across surviving listeners: {per_survivor:?}"
            ));
        }
        for (i, client) in clients.iter_mut().enumerate() {
            let mut reply = [0u8; 1];
            must(client.read_exact(&mut reply), "client reply");
            expect(reply[0], i as u8, "client echo");
        }
    });
}

/// Builds an IPv4+TCP segment with valid IPv4 and TCP checksums.
fn tcp_packet(
    from: (Ipv4Addr, u16),
    to: (Ipv4Addr, u16),
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let (src_ip, src_port) = from;
    let (dst_ip, dst_port) = to;
    let tcp_len = 20 + payload.len();
    let total_len = 20 + tcp_len;
    let mut pkt = Vec::with_capacity(total_len);
    // IPv4 header
    pkt.extend_from_slice(&[0x45, 0]);
    pkt.extend_from_slice(&(total_len as u16).to_be_bytes());
    pkt.extend_from_slice(&[0, 0, 0x40, 0, 64, 6, 0, 0]);
    pkt.extend_from_slice(&src_ip.octets());
    pkt.extend_from_slice(&dst_ip.octets());
    let ip_sum = checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    // TCP header
    let tcp_start = pkt.len();
    pkt.extend_from_slice(&src_port.to_be_bytes());
    pkt.extend_from_slice(&dst_port.to_be_bytes());
    pkt.extend_from_slice(&seq.to_be_bytes());
    pkt.extend_from_slice(&ack.to_be_bytes());
    pkt.push(0x50); // data offset 5 words
    pkt.push(flags);
    pkt.extend_from_slice(&65535u16.to_be_bytes());
    pkt.extend_from_slice(&[0, 0, 0, 0]); // checksum + urgent ptr
    pkt.extend_from_slice(payload);

    // Pseudo-header + TCP segment checksum.
    let mut pseudo = Vec::with_capacity(12 + tcp_len);
    pseudo.extend_from_slice(&src_ip.octets());
    pseudo.extend_from_slice(&dst_ip.octets());
    pseudo.extend_from_slice(&[0, 6]);
    pseudo.extend_from_slice(&(tcp_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&pkt[tcp_start..]);
    let tcp_sum = checksum(&pseudo);
    pkt[tcp_start + 16..tcp_start + 18].copy_from_slice(&tcp_sum.to_be_bytes());
    pkt
}

struct ParsedTcp {
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
}

fn parse_ipv4_tcp(pkt: &[u8]) -> Option<ParsedTcp> {
    if pkt.len() < 40 || (pkt[0] >> 4) != 4 || pkt[9] != 6 {
        return None;
    }
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    if pkt.len() < ihl + 20 {
        return None;
    }
    let tcp = &pkt[ihl..];
    Some(ParsedTcp {
        src_port: u16::from_be_bytes([tcp[0], tcp[1]]),
        dst_port: u16::from_be_bytes([tcp[2], tcp[3]]),
        seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        ack: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
        flags: tcp[13],
    })
}

/// Deterministic half-open (in-handshake) migration test using a TUN device:
/// 1. Send `TOTAL` raw SYNs and collect all `TOTAL` SYN-ACKs (proving every
///    request is in `SYN_RECV` and none has completed the handshake).
/// 2. Close `listeners[0]`.
/// 3. Send the completing ACKs with a 2-byte tag.
///
/// With `migrate = true`, all `TOTAL` connections are accepted on `listeners[1]`
/// and no RST is emitted. With `migrate = false`, connections that hashed to
/// `listeners[0]` receive RST while those on `listeners[1]` are accepted.
fn half_open_case(migrate: bool) {
    const TOTAL: u16 = 24;
    const BASE_PORT: u16 = 41000;
    const CLIENT_ISS: u32 = 0x1000_0000;

    let machine = Machine::new();
    let tun = machine.on(|| Tunnel::nonblocking("tun0", IFF_TUN | IFF_NO_PI));
    machine.address("tun0", "10.77.0.1/24");
    machine.raise("tun0");

    machine.on(|| {
        must(
            write_sysctl(if migrate { "1\n" } else { "0\n" }),
            "set tcp_migrate_req",
        );
        let (addr, mut listeners) = reuseport_group(IpAddr::V4(TUN_LOCAL), 2, 128);
        let server_port = addr.port();

        // Step 1: Send SYNs and read all SYN-ACKs.
        for i in 0..TOTAL {
            let syn = tcp_packet(
                (TUN_PEER, BASE_PORT + i),
                (TUN_LOCAL, server_port),
                CLIENT_ISS + u32::from(i),
                0,
                TCP_SYN,
                &[],
            );
            must(tun.write(&syn), "write SYN");
        }

        let mut syn_acks: BTreeMap<u16, u32> = BTreeMap::new();
        let deadline = Instant::now() + Duration::from_secs(3);
        while syn_acks.len() < usize::from(TOTAL) {
            let left = deadline
                .saturating_duration_since(Instant::now())
                .as_millis() as i32;
            if left <= 0 {
                fail(format!(
                    "received only {}/{TOTAL} SYN-ACKs over tun0",
                    syn_acks.len()
                ));
            }
            let ready = must(poll_one(&tun.file, POLLIN, left), "poll tun0 for SYN-ACK");
            if ready & POLLIN == 0 {
                continue;
            }
            loop {
                let pkt = match tun.read() {
                    Ok(pkt) => pkt,
                    Err(EAGAIN) => break,
                    Err(err) => fail(format!("read tun0 failed: {err}")),
                };
                if let Some(tcp) = parse_ipv4_tcp(&pkt) {
                    if tcp.src_port == server_port
                        && (tcp.flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK)
                    {
                        if let Some(offset) = tcp.dst_port.checked_sub(BASE_PORT) {
                            expect(
                                tcp.ack,
                                CLIENT_ISS + u32::from(offset) + 1,
                                "SYN-ACK ack number",
                            );
                        }
                        syn_acks.insert(tcp.dst_port, tcp.seq);
                    }
                }
            }
        }

        // Neither listener may have an established connection yet.
        for (idx, listener) in listeners.iter().enumerate() {
            match accept(listener, 0) {
                Err(err) if err.raw_os_error() == Some(EAGAIN) => {}
                other => fail(format!(
                    "listener {idx} accepted before final ACK: {other:?}"
                )),
            }
        }

        // Step 2: Close listeners[0] while every connection is still in SYN_RECV.
        drop(listeners.remove(0));
        let survivor = &listeners[0];

        // Step 3: Complete every handshake with ACK + 4-byte tag.
        for i in 0..TOTAL {
            let client_port = BASE_PORT + i;
            let server_seq = syn_acks[&client_port];
            let tag = client_port.to_be_bytes();
            let ack = tcp_packet(
                (TUN_PEER, client_port),
                (TUN_LOCAL, server_port),
                CLIENT_ISS + u32::from(i) + 1,
                server_seq.wrapping_add(1),
                TCP_ACK | TCP_PSH,
                &tag,
            );
            must(tun.write(&ack), "write ACK");
        }

        if migrate {
            let mut seen = BTreeSet::new();
            let deadline = Instant::now() + Duration::from_secs(3);
            while seen.len() < usize::from(TOTAL) {
                let left = deadline
                    .saturating_duration_since(Instant::now())
                    .as_millis() as i32;
                if left <= 0 {
                    fail(format!(
                        "only {}/{TOTAL} half-open connections migrated to survivor",
                        seen.len()
                    ));
                }
                let ready = must(poll_one(survivor, POLLIN, left), "poll survivor");
                if ready & POLLIN == 0 {
                    continue;
                }
                loop {
                    let (fd, _) = match accept(survivor, 0) {
                        Ok(pair) => pair,
                        Err(err) if err.raw_os_error() == Some(EAGAIN) => break,
                        Err(err) => fail(format!("accept failed: {err}")),
                    };
                    let mut stream = TcpStream::from(fd);
                    must(stream.set_nonblocking(false), "blocking");
                    must(
                        stream.set_read_timeout(Some(Duration::from_secs(2))),
                        "read timeout",
                    );
                    let mut tag = [0u8; 2];
                    must(stream.read_exact(&mut tag), "read payload tag");
                    let port = u16::from_be_bytes(tag);
                    if !seen.insert(port) {
                        fail(format!("half-open connection {port} accepted twice"));
                    }
                }
            }
            // Drain tun0 briefly and verify no RST was emitted for any connection.
            while let Ok(pkt) = tun.read() {
                if let Some(tcp) = parse_ipv4_tcp(&pkt) {
                    if tcp.src_port == server_port && (tcp.flags & TCP_RST) != 0 {
                        fail(format!(
                            "unexpected RST for migrated half-open port {}",
                            tcp.dst_port
                        ));
                    }
                }
            }
        } else {
            let mut accepted = BTreeSet::new();
            let mut rsts = BTreeSet::new();
            let deadline = Instant::now() + Duration::from_secs(3);
            while accepted.len() + rsts.len() < usize::from(TOTAL) {
                let left = deadline
                    .saturating_duration_since(Instant::now())
                    .as_millis() as i32;
                if left <= 0 {
                    fail(format!(
                        "half-open with migrate=0 accounted for {} accepted + {} RSTs out of {TOTAL}",
                        accepted.len(),
                        rsts.len()
                    ));
                }
                let mut fds = [
                    PollFd {
                        fd: survivor.as_raw_fd(),
                        events: POLLIN,
                        revents: 0,
                    },
                    PollFd {
                        fd: tun.file.as_raw_fd(),
                        events: POLLIN,
                        revents: 0,
                    },
                ];
                // SAFETY: `fds` holds two valid pollfd entries.
                let _ = unsafe { raw::poll(fds.as_mut_ptr(), fds.len() as u64, left) };
                loop {
                    let (fd, _) = match accept(survivor, 0) {
                        Ok(pair) => pair,
                        Err(err) if err.raw_os_error() == Some(EAGAIN) => break,
                        Err(err) => fail(format!("accept failed: {err}")),
                    };
                    let mut stream = TcpStream::from(fd);
                    must(stream.set_nonblocking(false), "blocking");
                    must(
                        stream.set_read_timeout(Some(Duration::from_secs(2))),
                        "read timeout",
                    );
                    let mut tag = [0u8; 2];
                    must(stream.read_exact(&mut tag), "read payload tag");
                    accepted.insert(u16::from_be_bytes(tag));
                }
                loop {
                    let pkt = match tun.read() {
                        Ok(pkt) => pkt,
                        Err(EAGAIN) => break,
                        Err(err) => fail(format!("read tun0 failed: {err}")),
                    };
                    if let Some(tcp) = parse_ipv4_tcp(&pkt) {
                        if tcp.src_port == server_port && (tcp.flags & TCP_RST) != 0 {
                            rsts.insert(tcp.dst_port);
                        }
                    }
                }
            }
            if accepted.is_empty() || rsts.is_empty() {
                fail(format!(
                    "expected both accepted and RST half-open requests, got {} accepted and {} RST",
                    accepted.len(),
                    rsts.len()
                ));
            }
            for port in &accepted {
                if rsts.contains(port) {
                    fail(format!("port {port} was both accepted and reset"));
                }
            }
        }
    });
}

/// Listeners bound to different addresses (`127.0.0.1` vs `0.0.0.0`) on the
/// same port with `SO_REUSEPORT` belong to separate groups: closing the
/// specific-address listener resets its queued connections rather than
/// migrating them to the wildcard listener.
fn separate_groups_no_migrate() {
    let machine = Machine::new();
    machine.on(|| {
        must(write_sysctl("1\n"), "enable tcp_migrate_req");
        let wild = must(socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK), "wild socket");
        must(set_int(&wild, SOL_SOCKET, SO_REUSEPORT, 1), "SO_REUSEPORT");
        must(
            bind(&wild, SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)),
            "bind wildcard",
        );
        must(listen(&wild, 16), "listen wildcard");
        let port = must(local_addr(&wild), "getsockname").port();

        let exact_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        let exact = must(socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK), "exact socket");
        must(set_int(&exact, SOL_SOCKET, SO_REUSEPORT, 1), "SO_REUSEPORT");
        must(bind(&exact, exact_addr), "bind exact");
        must(listen(&exact, 16), "listen exact");

        let mut client = must(TcpStream::connect(exact_addr), "connect to exact");
        must(client.write_all(b"hi"), "write");
        let ready = must(poll_one(&exact, POLLIN, 2000), "poll exact");
        expect(ready & POLLIN, POLLIN, "queued on exact listener");

        drop(exact);
        must(
            client.set_read_timeout(Some(Duration::from_secs(2))),
            "read timeout",
        );
        let mut buf = [0u8; 1];
        match client.read(&mut buf) {
            Err(err) if err.raw_os_error() == Some(ECONNRESET) => {}
            other => fail(format!(
                "connection on separate reuseport group expected ECONNRESET, got {other:?}"
            )),
        }
        match accept(&wild, 0) {
            Err(err) if err.raw_os_error() == Some(EAGAIN) => {}
            other => fail(format!(
                "wildcard listener should not receive migration from exact listener: {other:?}"
            )),
        }
    });
}

fn main() {
    sysctl_isolation();
    for ip in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ] {
        queued_case(ip, true, false);
        queued_case(ip, true, true);
        queued_case(ip, false, false);
        queued_case(ip, false, true);
    }
    last_listener_resets();
    three_listeners_spread();
    separate_groups_no_migrate();
    half_open_case(true);
    half_open_case(false);
}
