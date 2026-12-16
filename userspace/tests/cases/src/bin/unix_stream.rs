//! An AF_UNIX stream server on a path with several clients in other
//! processes, the abstract namespace, socket names, shutdown, and the
//! families that do not exist yet.

use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};

use cases::{fail, sys};

const CLIENTS: usize = 4;
const AF_INET: i32 = 2;
const SOCK_STREAM: i32 = 1;
const EAFNOSUPPORT: i32 = 97;
const ECONNREFUSED: i32 = 111;

extern "C" {
    fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
}

fn main() {
    path_server();
    accepted_at_once();
    abstract_names();
    shutdown_and_eof();
    refused();
    both_ends();
}

fn path_server() {
    let path = "/tmp/echo.sock";
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path).unwrap_or_else(|err| fail(format!("bind: {err}")));
    let meta = std::fs::symlink_metadata(path).unwrap_or_else(|err| fail(err));
    use std::os::unix::fs::FileTypeExt;
    if !meta.file_type().is_socket() {
        fail("bind made no socket inode");
    }
    let mut children = Vec::new();
    for client in 0..CLIENTS {
        children.push(sys::spawn(move || {
            let mut stream = match UnixStream::connect(path) {
                Ok(stream) => stream,
                Err(err) => {
                    eprintln!("client {client}: connect: {err}");
                    return 1;
                }
            };
            let message = format!("hello from {client}");
            let mut echo = vec![0u8; message.len()];
            let ok = stream.write_all(message.as_bytes()).is_ok()
                && stream.read_exact(&mut echo).is_ok()
                && echo == message.as_bytes();
            if !ok {
                eprintln!(
                    "client {client}: the echo was {:?}",
                    String::from_utf8_lossy(&echo)
                );
            }
            (!ok) as i32
        }));
    }
    for _ in 0..CLIENTS {
        let (mut stream, peer) = listener
            .accept()
            .unwrap_or_else(|err| fail(format!("accept: {err}")));
        if peer.as_pathname().is_some() {
            fail(format!("an unbound client has the name {peer:?}"));
        }
        let local = stream.local_addr().unwrap_or_else(|err| fail(err));
        if local.as_pathname() != Some(std::path::Path::new(path)) {
            fail(format!("an accepted socket is named {local:?}"));
        }
        let mut buf = [0u8; 64];
        let n = stream.read(&mut buf).unwrap_or_else(|err| fail(err));
        stream.write_all(&buf[..n]).unwrap_or_else(|err| fail(err));
    }
    for child in children {
        if sys::exit_code(sys::wait(child)) != Some(0) {
            fail("a client failed");
        }
    }
    drop(listener);
    match UnixStream::connect(path) {
        Err(err) if err.raw_os_error() == Some(ECONNREFUSED) => {}
        other => fail(format!("connecting to a closed listener gave {other:?}")),
    }
    let _ = std::fs::remove_file(path);
}

/// Whoever waits for a connection on another CPU may have it, write to it and
/// close it before `connect` returns. Both ends are whole by then.
fn accepted_at_once() {
    const ROUNDS: usize = 3000;
    let path = std::path::Path::new("/tmp/at-once.sock");
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path).unwrap_or_else(|err| fail(format!("bind: {err}")));
    listener
        .set_nonblocking(true)
        .unwrap_or_else(|err| fail(err));
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for round in 0..ROUNDS {
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(err) if err.kind() == ErrorKind::WouldBlock => std::thread::yield_now(),
                        Err(err) => fail(format!("accept: {err}")),
                    }
                };
                let local = stream.local_addr().unwrap_or_else(|err| fail(err));
                if local.as_pathname() != Some(path) {
                    fail(format!("round {round}: accepted one named {local:?}"));
                }
                stream.write_all(b"done").unwrap_or_else(|err| fail(err));
            }
        });
        for round in 0..ROUNDS {
            let mut stream = UnixStream::connect(path).unwrap_or_else(|err| fail(err));
            let mut said = Vec::new();
            let end = stream.read_to_end(&mut said);
            if end.is_err() || said != b"done" {
                fail(format!("round {round}: {end:?} with {said:?}"));
            }
            let peer = stream.peer_addr().unwrap_or_else(|err| fail(err));
            if peer.as_pathname() != Some(path) {
                fail(format!("round {round}: the peer is {peer:?}"));
            }
        }
    });
    let _ = std::fs::remove_file(path);
}

fn abstract_names() {
    use std::os::linux::net::SocketAddrExt;
    let name = std::os::unix::net::SocketAddr::from_abstract_name(b"epitaph-test")
        .unwrap_or_else(|err| fail(err));
    let listener =
        UnixListener::bind_addr(&name).unwrap_or_else(|err| fail(format!("bind: {err}")));
    if UnixListener::bind_addr(&name).is_ok() {
        fail("an abstract name bound twice");
    }
    let mut client = UnixStream::connect_addr(&name).unwrap_or_else(|err| fail(err));
    let (mut server, _) = listener.accept().unwrap_or_else(|err| fail(err));
    let peer = client.peer_addr().unwrap_or_else(|err| fail(err));
    if peer.as_abstract_name() != Some(&b"epitaph-test"[..]) {
        fail(format!("the client's peer is {peer:?}"));
    }
    client.write_all(b"ping").unwrap_or_else(|err| fail(err));
    let mut buf = [0u8; 4];
    server.read_exact(&mut buf).unwrap_or_else(|err| fail(err));
    if &buf != b"ping" {
        fail(format!("the server read {buf:?}"));
    }
    drop(listener);
    if UnixStream::connect_addr(&name).is_ok() {
        fail("an abstract name outlived its socket");
    }
}

fn shutdown_and_eof() {
    let (mut a, mut b) = UnixStream::pair().unwrap_or_else(|err| fail(err));
    a.write_all(b"last words").unwrap_or_else(|err| fail(err));
    a.shutdown(std::net::Shutdown::Write)
        .unwrap_or_else(|err| fail(err));
    let mut all = Vec::new();
    b.read_to_end(&mut all).unwrap_or_else(|err| fail(err));
    if all != b"last words" {
        fail(format!("read {all:?} before the end"));
    }
    b.write_all(b"reply").unwrap_or_else(|err| fail(err));
    let mut reply = [0u8; 5];
    a.read_exact(&mut reply).unwrap_or_else(|err| fail(err));
    drop(a);
    // The Rust runtime ignores SIGPIPE, so the write fails with EPIPE.
    match b.write_all(b"x") {
        Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => {}
        other => fail(format!("writing to a closed peer gave {other:?}")),
    }
}

fn refused() {
    // SAFETY: plain call.
    let fd = unsafe { socket(AF_INET, SOCK_STREAM, 0) };
    if fd != -1 || sys::errno() != EAFNOSUPPORT {
        // Linux has AF_INET; only Epitaph refuses it for now.
        if fd >= 0 {
            return;
        }
        fail(format!("socket(AF_INET) gave {fd} errno {}", sys::errno()));
    }
}

/// Each end writes at the moment the other does, again and again.
fn both_ends() {
    let (mut a, mut b) = UnixStream::pair().unwrap_or_else(|err| fail(err));
    let exchange = |end: &mut UnixStream| {
        let mut byte = [0u8];
        for at in 0..20_000u32 {
            let went = end.write_all(&[at as u8]).and(end.read_exact(&mut byte));
            went.unwrap_or_else(|err| fail(format!("exchange {at}: {err}")));
            if byte[0] != at as u8 {
                fail(format!("exchange {at} gave {}", byte[0]));
            }
        }
    };
    std::thread::scope(|scope| {
        scope.spawn(|| exchange(&mut a));
        exchange(&mut b);
    });
}
