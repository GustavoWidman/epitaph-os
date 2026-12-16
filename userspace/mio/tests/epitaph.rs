//! Exercise the same handoff with WATCH, exclusive TCP and the Linux fallback.
#![cfg(all(target_os = "epitaph", feature = "os-poll", feature = "net"))]

use mio::net::{TcpListener, TcpStream};
use mio::{Events, Interest, Poll, Token, Waker};
use std::io::{IoSliceMut, Read, Write};
use std::net::{self, Shutdown};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
use std::time::Duration;

fn readable(poll: &mut Poll, token: usize) {
    let mut events = Events::with_capacity(1);
    poll.poll(&mut events, Some(Duration::from_secs(1)))
        .unwrap();
    let event = events.iter().next().expect("readable event");
    assert_eq!(event.token(), Token(token));
    assert!(event.is_readable());
}

fn connected() -> (net::TcpStream, TcpStream) {
    let mut listener = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut poll = Poll::new().unwrap();
    poll.registry()
        .register(&mut listener, Token(1), Interest::READABLE)
        .unwrap();
    let mut client = net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    client.write_all(b"abcdef").unwrap();
    readable(&mut poll, 1);
    let (server, peer) = listener.accept().unwrap();
    assert_eq!(peer, client.local_addr().unwrap());
    assert_eq!(server.peer_addr().unwrap(), peer);
    server.set_nodelay(true).unwrap();
    assert!(server.nodelay().unwrap());
    (client, server)
}

#[test]
fn unread_suffix_follows_socket() {
    let (mut client, mut server) = connected();
    let mut first = Poll::new().unwrap();
    first
        .registry()
        .register(&mut server, Token(2), Interest::READABLE)
        .unwrap();
    readable(&mut first, 2);
    let mut peek = [0; 3];
    assert_eq!(server.peek(&mut peek).unwrap(), 3);
    if std::env::var_os("MIO_EPITAPH_TCP").is_some() {
        if let Ok(q) = epitaph::Queue::new(1 << 20) {
            assert_eq!(
                q.attach(server.as_raw_fd()),
                Err(epitaph::Error(libc::EBUSY))
            );
        }
    }
    assert_eq!(&peek, b"abc");
    assert_eq!(server.read(&mut []).unwrap(), 0);
    let mut a = [0; 1];
    let mut bc = [0; 2];
    assert_eq!(
        server
            .read_vectored(&mut [IoSliceMut::new(&mut a), IoSliceMut::new(&mut bc)])
            .unwrap(),
        3
    );
    assert_eq!(&a, b"a");
    assert_eq!(&bc, b"bc");
    first
        .registry()
        .reregister(&mut server, Token(3), Interest::READABLE)
        .unwrap();
    readable(&mut first, 3);
    first.registry().deregister(&mut server).unwrap();
    let mut other = Poll::new().unwrap();
    other
        .registry()
        .register(&mut server, Token(4), Interest::READABLE)
        .unwrap();
    readable(&mut other, 4);
    let mut stale = Events::with_capacity(1);
    first.poll(&mut stale, Some(Duration::ZERO)).unwrap();
    assert!(stale.is_empty());
    let _registry = other.registry().try_clone().unwrap();
    drop(other);
    client.write_all(b"ghi").unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let mut rest = [0; 3];
    server.read_exact(&mut rest).unwrap();
    assert_eq!(&rest, b"def");
    server.read_exact(&mut rest).unwrap();
    assert_eq!(&rest, b"ghi");
    assert_eq!(server.read(&mut rest).unwrap(), 0);
    server.write_all(b"x").unwrap();
}

#[test]
fn raw_descriptor_keeps_the_suffix() {
    if std::env::var_os("MIO_EPITAPH_TCP").is_some() {
        return;
    }
    let (_client, mut server) = connected();
    let mut poll = Poll::new().unwrap();
    poll.registry()
        .register(&mut server, Token(2), Interest::READABLE)
        .unwrap();
    readable(&mut poll, 2);
    let mut head = [0; 2];
    server.read_exact(&mut head).unwrap();
    let mut next = [0u8; 2];
    // SAFETY: next has room for two bytes and server still owns the fd.
    assert_eq!(
        unsafe { libc::recv(server.as_raw_fd(), next.as_mut_ptr().cast(), 2, 0) },
        2
    );
    assert_eq!(&next, b"cd");
    // SAFETY: into_raw_fd transfers sole ownership.
    let server = unsafe { TcpStream::from_raw_fd(server.into_raw_fd()) };
    let mut plain: net::TcpStream = server.into();
    plain.read_exact(&mut next).unwrap();
    assert_eq!(&next, b"ef");
}

#[test]
fn one_event_at_a_time() {
    let mut poll = Poll::new().unwrap();
    let mut streams = (0..40)
        .map(|i| {
            let mut pair = connected();
            poll.registry()
                .register(&mut pair.1, Token(i), Interest::READABLE)
                .unwrap();
            pair
        })
        .collect::<Vec<_>>();
    let wake = Waker::new(poll.registry(), Token(40)).unwrap();
    wake.wake().unwrap();
    let mut seen = [false; 41];
    let mut events = Events::with_capacity(1);
    while seen.contains(&false) {
        poll.poll(&mut events, Some(Duration::from_secs(1)))
            .unwrap();
        let i = events.iter().next().unwrap().token().0;
        assert!(!seen[i]);
        seen[i] = true;
        if let Some((_, stream)) = streams.get_mut(i) {
            let mut msg = [0; 6];
            stream.read_exact(&mut msg).unwrap();
            assert_eq!(&msg, b"abcdef");
        }
    }
}

#[test]
fn slow_readers_leave_room() {
    let mut poll = Poll::new().unwrap();
    let listener = net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut slow = Vec::new();

    let mut writers = Vec::new();
    for i in 0..48 {
        let mut client = net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (socket, _) = listener.accept().unwrap();
        socket.set_nonblocking(true).unwrap();
        let mut server = TcpStream::from_std(socket);
        poll.registry()
            .register(&mut server, Token(i), Interest::READABLE)
            .unwrap();
        assert_eq!(
            server.read(&mut [0]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        slow.push(server);
        writers.push(std::thread::spawn(move || {
            client.write_all(&vec![42; 512 << 10]).unwrap();
            client
        }));
    }
    let mut events = Events::with_capacity(64);
    // A writer can be blocked by its own reader. Wait only for the first
    // readable edge on each connection before trying the other client.
    let mut ready = [false; 48];
    while ready.contains(&false) {
        poll.poll(&mut events, Some(Duration::from_secs(1)))
            .unwrap();
        assert!(!events.is_empty());
        for event in &events {
            ready[event.token().0] = true;
        }
    }
    let (client, mut fast) = connected();
    poll.registry()
        .register(&mut fast, Token(48), Interest::READABLE)
        .unwrap();
    loop {
        poll.poll(&mut events, Some(Duration::from_secs(1)))
            .unwrap();
        assert!(!events.is_empty());
        if events.iter().any(|e| e.token() == Token(48)) {
            break;
        }
    }
    let mut msg = [0; 6];
    fast.read_exact(&mut msg).unwrap();
    assert_eq!(&msg, b"abcdef");
    drop(client);
    drop(poll);
    let mut buf = vec![0; 512 << 10];
    for (mut stream, job) in slow.into_iter().zip(writers) {
        let mut rest = &mut buf[..];
        while !rest.is_empty() {
            match stream.read(rest) {
                Ok(0) => panic!("premature EOF"),
                Ok(n) => rest = &mut rest[n..],
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::yield_now(),
                Err(e) => panic!("{e}"),
            }
        }
        job.join().unwrap();
        assert!(buf.iter().all(|&b| b == 42));
    }
}

#[test]
#[ignore = "requires 40000 descriptors and a large TCP table"]
fn idle_connections() {
    let mut poll = Poll::new().unwrap();
    let listener = net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut pairs = Vec::new();
    for i in 0..20000 {
        let client = net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (socket, _) = listener.accept().unwrap();
        socket.set_nonblocking(true).unwrap();
        let mut stream = TcpStream::from_std(socket);
        poll.registry()
            .register(&mut stream, Token(i), Interest::READABLE)
            .unwrap();
        assert_eq!(
            stream.read(&mut [0]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        pairs.push((client, stream));
    }
    pairs.last_mut().unwrap().0.write_all(b"x").unwrap();
    readable(&mut poll, 19999);
}

#[test]
fn inherited_poll_rejects_the_child() {
    if epitaph::Queue::new(1 << 20).is_err() {
        return;
    }
    let mut poll = Poll::new().unwrap();
    let mut events = Events::with_capacity(1);
    // SAFETY: in the child the native selector only calls getpid and
    // constructs a raw OS error. No locks, allocation or destructors.
    unsafe {
        let child = libc::fork();
        assert!(child >= 0);
        if child == 0 {
            let result = poll.poll(&mut events, Some(Duration::ZERO));
            let refused = result.err().and_then(|e| e.raw_os_error()) == Some(libc::ECHILD);
            libc::_exit(i32::from(!refused));
        }
        let mut status = 0;
        assert_eq!(libc::waitpid(child, &mut status, 0), child);
        assert_eq!(status, 0);
    }
    let wake = Waker::new(poll.registry(), Token(3)).unwrap();
    wake.wake().unwrap();
    readable(&mut poll, 3);
}

#[test]
fn deregister_while_polling() {
    let (mut client, mut server) = connected();
    let mut poll = Poll::new().unwrap();
    let registry = poll.registry().try_clone().unwrap();
    registry
        .register(&mut server, Token(0), Interest::READABLE)
        .unwrap();
    readable(&mut poll, 0);
    server.read_exact(&mut [0; 6]).unwrap();
    let wake = Waker::new(&registry, Token(1)).unwrap();
    let worker = std::thread::spawn(move || {
        let mut events = Events::with_capacity(4);
        loop {
            poll.poll(&mut events, Some(Duration::from_secs(2)))
                .unwrap();
            assert!(!events.is_empty());
            if events.iter().any(|e| e.token() == Token(1)) {
                break;
            }
        }
    });
    client.set_nodelay(true).unwrap();
    let mut bytes = [0; 8192];
    for i in 0..32 {
        assert_eq!(
            server.read(&mut [0]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        client.write_all(&[i; 8192]).unwrap();
        registry.deregister(&mut server).unwrap();
        let mut left = &mut bytes[..];
        while !left.is_empty() {
            match server.read(left) {
                Ok(0) => panic!("premature EOF"),
                Ok(n) => left = &mut left[n..],
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::yield_now(),
                Err(e) => panic!("{e}"),
            }
        }
        assert_eq!(bytes, [i; 8192]);
        registry
            .register(&mut server, Token(0), Interest::READABLE)
            .unwrap();
    }
    wake.wake().unwrap();
    worker.join().unwrap();
}

#[test]
fn accepted_stream_keeps_data_from_the_accept_batch() {
    let mut poll = Poll::new().unwrap();
    let registry = poll.registry();
    let mut listener = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    registry
        .register(&mut listener, Token(0), Interest::READABLE)
        .unwrap();
    let mut client = net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    client.write_all(b"first").unwrap();
    client.shutdown(Shutdown::Write).unwrap();

    // Let a turn see ready watches, then free their slots before taking
    // events. A child reusing a slot can appear in the listener's batch.
    let mut pairs = Vec::new();
    for i in 2..98 {
        let mut pair = mio::net::UnixStream::pair().unwrap();
        registry
            .register(&mut pair.0, Token(i), Interest::WRITABLE)
            .unwrap();
        pairs.push(pair);
    }
    let wake = Waker::new(registry, Token(1)).unwrap();
    wake.wake().unwrap();
    for (socket, _) in &mut pairs {
        registry.deregister(socket).unwrap();
    }
    let mut events = Events::with_capacity(32);
    poll.poll(&mut events, Some(Duration::from_secs(1)))
        .unwrap();
    if !events.iter().any(|e| e.token() == Token(0)) {
        readable(&mut poll, 0);
    }
    let (mut socket, _) = listener.accept().unwrap();
    let mut first = [0; 5];
    socket.read_exact(&mut first).unwrap();
    assert_eq!(&first, b"first");
}
