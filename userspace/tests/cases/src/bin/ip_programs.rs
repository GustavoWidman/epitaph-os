//! Control group IP programs and the maps systemd uses with them.

use std::{
    fs::File,
    io::{Read, Write},
    net::{TcpListener, TcpStream, UdpSocket},
    os::fd::{AsRawFd, BorrowedFd},
    sync::atomic::{AtomicI32, Ordering::*},
    thread,
    time::Duration,
};

use cases::groups::Group;
use cases::identity::{become_user, expect, isolated};
use cases::ip_bpf::*;
use cases::net::{get_opt, TcpInfo, IPPROTO_TCP, TCP_INFO};
use cases::packet::{attach, insn, RET_K};
use cases::raw::*;
use cases::supervise::close;

/// The segments that `stream` has sent, by `tcpi_segs_out`.
fn segments_out(stream: &TcpStream) -> u64 {
    #[repr(C)]
    #[derive(Default)]
    struct Info {
        head: TcpInfo,
        // `tcpi_pacing_rate` to `tcpi_bytes_received`.
        bytes: [u64; 4],
        segs_out: u32,
    }
    const _: () = assert!(std::mem::offset_of!(Info, segs_out) == 136);
    let info: Info = get_opt(stream, IPPROTO_TCP, TCP_INFO).unwrap();
    info.segs_out.into()
}

fn maps() {
    expect(map(ARRAY, 8, 2), Err(EINVAL), "array index size");
    expect(map(TRIE, 4, 2), Err(EINVAL), "empty address");
    let array = map(ARRAY, 4, 2).unwrap();
    let fields = info(array);
    assert_eq!(fields[0], ARRAY);
    assert_ne!(fields[1], 0);
    assert_eq!(&fields[2..7], &[4, 8, 2, 0, u32::from_ne_bytes(*b"test")]);
    assert_eq!(element(1, array, &[0], 0, 0), Ok(0));
    assert_eq!(element(2, array, &[0], 35, 1), Err(EEXIST));
    assert_eq!(element(2, array, &[0], 35, 2), Ok(35));
    assert_eq!(element(1, array, &[0], 0, 0), Ok(35));
    assert_eq!(element(3, array, &[0], 0, 0), Err(EINVAL));
    assert_eq!(element(2, array, &[2], 1, 0), Err(E2BIG));
    assert_eq!(element(1, array, &[2], 0, 0), Err(ENOENT));
    assert_eq!(element(4, array, &[], 0, 0), Ok(0));
    assert_eq!(element(4, array, &[0], 0, 0), Ok(1));
    assert_eq!(element(4, array, &[1], 0, 0), Err(ENOENT));
    close(array);
    let trie = map(TRIE, 8, 3).unwrap();
    let ip = |bits, byte| [bits, u32::from_ne_bytes([10, byte, 0, 0])];
    assert_eq!(element(4, trie, &[], 0, 0), Err(ENOENT));
    for (bits, byte) in [(8, 0), (16, 2), (12, 128)] {
        element(2, trie, &ip(bits, byte), bits.into(), 0).unwrap();
    }
    for (bits, byte, found) in [(32, 2, 16), (15, 2, 8), (32, 129, 12), (32, 16, 8)] {
        expect(
            element(1, trie, &ip(bits, byte), 0, 0),
            Ok(found),
            "longest prefix",
        );
    }
    expect(element(2, trie, &ip(16, 1), 4, 0), Err(ENOSPC), "full trie");
    expect(
        element(2, trie, &ip(16, 2), 7, 0),
        Ok(7),
        "replace in a full trie",
    );
    let mut key = Vec::new();
    for (bits, byte) in [(16, 2), (12, 128), (8, 0)] {
        let next = element(4, trie, &key, 0, 0).unwrap();
        key = vec![next as u32, (next >> 32) as u32];
        assert_eq!(key, ip(bits, byte));
    }
    assert_eq!(element(4, trie, &key, 0, 0), Err(ENOENT));
    element(3, trie, &ip(16, 2), 0, 0).unwrap();
    assert_eq!(element(1, trie, &ip(32, 2), 0, 0), Ok(8));
    assert_eq!(element(3, trie, &ip(16, 2), 0, 0), Err(ENOENT));
    close(trie);
}

fn refused() {
    use instruction as i;
    let allow = i(0xb7, 0, 0, 0, 1);
    let probe = load(&[allow, EXIT]).unwrap();
    close(probe);
    let mut a = [0; 36];
    a[..3].copy_from_slice(&[(-EBADF) as u32, (-EBADF) as u32, OUT]);
    assert_eq!(bpf(9, &mut a), Err(EBADF));
    assert_eq!(load(&[EXIT]), Err(EACCES));
    assert_eq!(load(&[allow]), Err(EINVAL));
    assert_eq!(load(&[i(0x61, 2, 1, 4096, 0), allow, EXIT]), Err(EACCES));
    // Linux has 2 KiB of stack where it compiles the program.
    assert_eq!(load(&[i(0x62, 10, 0, -2052, 0), allow, EXIT]), Err(EACCES));
    let array = map(ARRAY, 4, 2).unwrap();
    let p = firewall(false, None, array);
    close(load(&p).unwrap());
    for (at, bad, what) in [
        (14, i(0x15, 1, 0, 2, 0), "clobbered helper register"),
        (14, i(0xb7, 1, 0, 0, 1), "unchecked null"),
        (16, i(0xdb, 0, 1, 8, 0), "past map value"),
    ] {
        let mut wrong = p.clone();
        wrong[at] = bad;
        wrong[7] = i(0x61, 0, 6, 0, 0); // A variable array index may miss.
        expect(load(&wrong), Err(EACCES), what);
    }
    close(array);
    isolated(|| {
        become_user(1000, 100, &[]);
        assert_eq!(map(ARRAY, 4, 2), Err(EPERM));
        assert_eq!(load(&[allow, EXIT]), Err(EPERM));
    });
}

fn main() {
    maps();
    refused();
    attached();
    live();
    window();
    first_segments();
}

fn attached() {
    let group = Group::new("ip-programs", "");
    let child = group.below("child");
    let top = group.open();
    let below = child.open();
    let deny = load(&[instruction(0xb7, 0, 0, 0, 0), EXIT]).unwrap();
    let pass = load(&[instruction(0xb7, 0, 0, 0, 1), EXIT]).unwrap();
    change(8, &top, deny, OUT, OVERRIDE).unwrap();
    isolated(|| {
        become_user(1000, 100, &[]);
        expect(
            change(8, &below, pass, OUT, OVERRIDE),
            Err(EINVAL),
            "attach with inherited descriptors",
        );
        expect(
            change(9, &top, deny, OUT, 0),
            Ok(0),
            "detach with inherited descriptors",
        );
    });
    assert!(query(&below, OUT).is_empty());
    change(8, &top, deny, OUT, OVERRIDE).unwrap();
    change(8, &below, pass, OUT, OVERRIDE).unwrap();
    assert_eq!(query(&below, OUT), [info(pass)[1]]);
    change(9, &below, pass, OUT, 0).unwrap();
    assert_eq!(query(&below, OUT), [info(deny)[1]]);
    change(9, &top, deny, OUT, 0).unwrap();
    assert!(query(&below, OUT).is_empty());

    let allow = localhost();
    let counts = [IN, OUT].map(|hook| {
        let map = map(ARRAY, 4, 2).unwrap();
        let program = load(&firewall(hook == IN, Some(allow), map)).unwrap();
        let fields = info(program);
        assert_eq!(fields[0], 8);
        assert_eq!(fields[13], 3);
        // Nobody else has the descriptors that it was loaded with.
        let [first, second] = allow.map(|fd| info(fd)[1] as i32);
        let read = instructions::<26>(program);
        assert_eq!(read[10], instruction(0x18, 1, 1, 0, first));
        assert_eq!(read[25], instruction(0x18, 1, 1, 0, second));
        change(8, &top, program, hook, MULTI).unwrap();
        assert_eq!(query(&below, hook), [fields[1]]);
        close(program);
        map
    });
    for fd in allow {
        close(fd);
    }
    let root = Group::root();
    child.set("cgroup.procs", 0);
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let to = udp.local_addr().unwrap();
    udp.set_nonblocking(true).unwrap();
    root.set("cgroup.procs", 0);
    let mut buf = [0; 64];
    udp.send_to(b"hello", to).unwrap();
    assert_eq!(udp.recv(&mut buf).unwrap(), 5);
    for fd in counts {
        assert_eq!(counters(fd), [1, 33]);
    }
    // Closing the loader's descriptors and moving the process leave the
    // socket subject to later changes to its original group.
    change(8, &below, deny, OUT, MULTI).unwrap();
    change(8, &below, pass, OUT, MULTI).unwrap();
    assert_eq!(&query(&below, OUT)[..2], &[info(deny)[1], info(pass)[1]]);
    assert_eq!(
        udp.send_to(b"dropped", to).unwrap_err().raw_os_error(),
        Some(EPERM)
    );
    assert_eq!(counters(counts[1]), [2, 68]);
    for fd in [pass, deny] {
        change(9, &below, fd, OUT, 0).unwrap();
    }
    change(8, &below, deny, IN, MULTI).unwrap();
    udp.send_to(b"lost", to).unwrap();
    assert_eq!(
        udp.recv(&mut buf).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    change(9, &below, deny, IN, 0).unwrap();
    child.set("cgroup.procs", 0);
    let v6 = UdpSocket::bind("[::1]:0").unwrap();
    v6.send_to(b"v6", v6.local_addr().unwrap()).unwrap();
    assert_eq!(v6.recv(&mut buf).unwrap(), 2);
    assert_eq!(counters(counts[0]), [3, 115]);
    assert_eq!(counters(counts[1]), [4, 150]);
    for (addr, family) in [
        ("127.0.0.1:0", cases::net::AF_INET),
        ("[::1]:0", cases::net::AF_INET6),
    ] {
        let listener = TcpListener::bind(addr).unwrap();
        let dest = listener.local_addr().unwrap();
        change(8, &below, deny, OUT, MULTI).unwrap();
        expect(
            TcpStream::connect_timeout(&dest, Duration::from_millis(30))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::TimedOut,
            "blocked SYN",
        );
        change(9, &below, deny, OUT, 0).unwrap();
        let mut client = TcpStream::connect(dest).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        let before = counts.map(counters);
        client.write_all(b"data").unwrap();
        peer.read_exact(&mut buf[..4]).unwrap();
        assert_eq!(&buf[..4], b"data");
        for (map, [n, bytes]) in counts.into_iter().zip(before) {
            let after = counters(map);
            assert!(after[0] > n && after[1] >= bytes + 44);
        }
        change(8, &below, deny, IN, MULTI).unwrap();
        client.write_all(b"drop").unwrap();
        assert_eq!(
            cases::net::poll_one(&peer, cases::net::POLLIN, 10).unwrap(),
            0
        );
        change(9, &below, deny, IN, 0).unwrap();
        drop(client);
        drop(peer);
        raw(addr, family, &below, deny, counts);
    }
    root.set("cgroup.procs", 0);
    for fd in [pass, deny, counts[0], counts[1]] {
        close(fd);
    }
}

fn raw(addr: &str, family: i32, dir: &File, deny: i32, counts: [i32; 2]) {
    use cases::net::{connect, poll_one, recv, send, socket_of, POLLIN, SOCK_RAW};
    let socket = socket_of(family, SOCK_RAW, 253).unwrap();
    connect(&socket, addr.parse().unwrap()).unwrap();
    let before = counts.map(counters);
    send(&socket, b"raw", 0).unwrap();
    let mut bytes = [0; 64];
    let size = recv(&socket, &mut bytes, 0).unwrap();
    assert!(bytes[..size].ends_with(b"raw"));
    for (map, [n, _]) in counts.into_iter().zip(before) {
        assert!(counters(map)[0] > n);
    }
    change(8, dir, deny, OUT, MULTI).unwrap();
    assert_eq!(
        send(&socket, b"raw", 0).unwrap_err().raw_os_error(),
        Some(EPERM)
    );
    change(9, dir, deny, OUT, 0).unwrap();
    change(8, dir, deny, IN, MULTI).unwrap();
    send(&socket, b"raw", 0).unwrap();
    assert_eq!(poll_one(&socket, POLLIN, 10).unwrap(), 0);
    change(9, dir, deny, IN, 0).unwrap();
}

/// Policy and membership in a prefix map may change with both sockets open.
/// Count every attempt separately from what the firewall itself accepts.
fn live() {
    let root = Group::root();
    let parent = Group::new("live", "");
    let child = parent.below("client");
    let top = parent.open();
    let below = child.open();
    let allow = localhost();
    let accepted = map(ARRAY, 4, 2).unwrap();
    let attempts = map(ARRAY, 4, 2).unwrap();
    let policy = load(&firewall(false, Some(allow), accepted)).unwrap();
    let count = load(&firewall(false, None, attempts)).unwrap();
    let deny = load(&[instruction(0xb7, 0, 0, 0, 0), EXIT]).unwrap();
    change(8, &below, count, OUT, MULTI).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    child.set("cgroup.procs", 0);
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.connect(udp.local_addr().unwrap()).unwrap();
    root.set("cgroup.procs", 0);
    let mut buf = [0; 1];
    let send = || {
        udp.send(b"x").unwrap();
        assert_eq!(udp.recv(&mut [0]).unwrap(), 1);
    };
    let refused = || assert_eq!(udp.send(b"x").unwrap_err().raw_os_error(), Some(EPERM));
    send();
    change(8, &top, deny, OUT, MULTI).unwrap();
    refused();
    change(9, &top, deny, OUT, 0).unwrap();
    send();
    change(8, &top, policy, OUT, MULTI).unwrap();
    send();
    element(3, allow[0], &[8, 127], 0, 0).unwrap();
    refused();
    element(2, allow[0], &[8, 127], 1, 0).unwrap();
    send();
    assert_eq!(counters(attempts), [6, 174]);
    assert_eq!(counters(accepted), [2, 58]);
    element(2, accepted, &[1], 0, 0).unwrap();
    send();
    assert_eq!(counters(accepted), [3, 29]);

    let sources = localhost();
    let received = map(ARRAY, 4, 2).unwrap();
    let input = load(&firewall(true, Some(sources), received)).unwrap();
    change(8, &top, input, IN, MULTI).unwrap();
    send();
    element(3, sources[0], &[8, 127], 0, 0).unwrap();
    udp.send(b"y").unwrap();
    assert_eq!(
        cases::net::poll_one(&udp, cases::net::POLLIN, 10).unwrap(),
        0
    );
    assert_eq!(counters(received), [1, 29]);
    element(2, sources[0], &[8, 127], 1, 0).unwrap();
    send();
    assert_eq!(counters(received), [2, 58]);
    change(9, &top, input, IN, 0).unwrap();
    for fd in [input, received, sources[0], sources[1]] {
        close(fd);
    }

    // Only the client belongs to the child. The server's ACKs therefore
    // do not contribute to the client's egress totals.
    child.set("cgroup.procs", 0);
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    root.set("cgroup.procs", 0);
    let (mut server, _) = listener.accept().unwrap();
    client.set_nodelay(true).unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    (&client).write_all(b"a").unwrap();
    server.read_exact(&mut buf).unwrap();
    assert_eq!(buf, *b"a");
    // TCP sends a refused segment again, sooner or later. It counts every
    // segment that it hands on, and the program has to meet each of them.
    let tally = || loop {
        let sent = segments_out(&client);
        let met = [counters(attempts)[0], counters(accepted)[0]];
        if segments_out(&client) == sent {
            break (sent, met);
        }
    };
    for parent_rule in [true, false] {
        let (before, [tried, passed]) = tally();
        if parent_rule {
            change(8, &top, deny, OUT, MULTI).unwrap();
        } else {
            element(3, allow[0], &[8, 127], 0, 0).unwrap();
        }
        (&client).write_all(b"b").unwrap();
        assert_eq!(
            cases::net::poll_one(&server, cases::net::POLLIN, 10).unwrap(),
            0
        );
        let (sent, met) = tally();
        let refused = sent - before;
        assert!(refused >= 1, "nothing was sent");
        let accepts = if parent_rule { refused } else { 0 };
        assert_eq!(met, [tried + refused, passed + accepts]);
        if parent_rule {
            change(9, &top, deny, OUT, 0).unwrap();
        } else {
            element(2, allow[0], &[8, 127], 1, 0).unwrap();
        }
        // From here on the program accepts all that it meets.
        let (_, [met, accepts]) = tally();
        let missed = met - accepts;
        server.read_exact(&mut buf).unwrap();
        assert_eq!(buf, *b"b");
        let (all, met) = tally();
        assert!(all > sent, "the segment did not come again");
        let tried = tried + (all - before);
        assert_eq!(met, [tried, tried - missed]);
    }
    for fd in [policy, count, deny, attempts, accepted, allow[0], allow[1]] {
        close(fd);
    }
}

/// A read of a full buffer sends a segment of its own, which tells the writer
/// of the room. A program attached while the data waited has to meet it.
fn window() {
    let root = Group::root();
    let group = Group::new("window", "");
    let dir = group.open();
    let met = map(ARRAY, 4, 2).unwrap();
    let count = load(&firewall(false, None, met)).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    group.set("cgroup.procs", 0);
    let reader = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    root.set("cgroup.procs", 0);
    let (mut writer, _) = listener.accept().unwrap();
    // A socket with a filter gets all its data in segments.
    attach(&reader, &[insn(RET_K, 0, 0, u32::MAX)]).unwrap();
    writer.set_nonblocking(true).unwrap();
    let limit = Some(Duration::from_secs(4));
    reader.set_read_timeout(limit).unwrap();
    let piece = [7; 4096];
    let mut written = 0;
    let end = loop {
        match writer.write(&piece) {
            Ok(count) => written += count,
            Err(error) => break error,
        }
    };
    assert_eq!(end.kind(), std::io::ErrorKind::WouldBlock);
    change(8, &dir, count, OUT, MULTI).unwrap();
    let tally = || loop {
        let sent = segments_out(&reader);
        let met = counters(met)[0];
        if segments_out(&reader) == sent {
            break (sent, met);
        }
    };
    let (sent, before) = tally();
    let mut data = vec![0; written];
    (&reader).read_exact(&mut data).unwrap();
    assert!(data.iter().all(|byte| *byte == 7));
    let (all, after) = tally();
    assert!(all > sent, "the read told nobody of the room");
    assert_eq!(after - before, all - sent);
    for fd in [count, met] {
        close(fd);
    }
}

/// Once the call that attaches a program has returned, the program meets every
/// segment that an open connection sends, from another CPU too, although none
/// did when the connection was made.
fn first_segments() {
    const ROUNDS: usize = 200;
    const NONE: i32 = -1;
    const OVER: i32 = -2;
    let root = Group::root();
    let group = Group::new("first-segments", "");
    let dir = group.open();
    let met = map(ARRAY, 4, 2).unwrap();
    let count = load(&firewall(false, None, met)).unwrap();
    // The server's ends stay in the group of the listener.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let to = listener.local_addr().unwrap();
    group.set("cgroup.procs", 0);
    let cpus = cases::cpu::usable();
    let closing = AtomicI32::new(NONE);
    thread::scope(|scope| {
        scope.spawn(|| {
            cases::cpu::pin(*cpus.last().unwrap());
            loop {
                match closing.load(Acquire) {
                    NONE => thread::yield_now(),
                    OVER => break,
                    fd => {
                        // SAFETY: it is open until its end arrived.
                        let client = unsafe { BorrowedFd::borrow_raw(fd) };
                        cases::net::shutdown(&client, cases::net::SHUT_WR).unwrap();
                        closing.store(NONE, Release);
                    }
                }
            }
        });
        cases::cpu::pin(cpus[0]);
        for round in 0..ROUNDS {
            let client = TcpStream::connect(to).unwrap();
            let (mut server, _) = listener.accept().unwrap();
            let before = counters(met)[0];
            change(8, &dir, count, OUT, MULTI).unwrap();
            closing.store(client.as_raw_fd(), Release);
            assert_eq!(server.read(&mut [0]).unwrap(), 0);
            let segments = counters(met)[0] - before;
            assert!(segments >= 1, "round {round}: nobody met the end");
            while closing.load(Acquire) != NONE {
                thread::yield_now();
            }
            change(9, &dir, count, OUT, 0).unwrap();
        }
        closing.store(OVER, Release);
    });
    root.set("cgroup.procs", 0);
    close(count);
    close(met);
}
