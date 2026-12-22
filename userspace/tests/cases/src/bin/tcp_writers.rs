//! Writers that run out of room go on for as long as the reader takes
//! something, however small their send buffer is and however much they write at
//! once: one that blocks, one that waits for an edge, and `sendfile`.

use std::fs::File;
use std::io::{ErrorKind, Read, Seek, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use cases::ev::{self, EPOLLET, EPOLLOUT, O_CLOEXEC};
use cases::namespaces::must;
use cases::net::{set_int, SOL_SOCKET, SO_RCVBUF, SO_SNDBUF};
use cases::networks::Machine;
use cases::{emulated, fail};

const LENGTH: usize = 1 << 20;

extern "C" {
    fn sendfile(to: i32, from: i32, offset: *mut i64, count: usize) -> isize;
}

#[derive(Clone, Copy, Debug)]
enum Way {
    Blocks,
    Edge,
    Sendfile,
}

fn main() {
    // Two machines, as sockets of one may hand data over without segments.
    let (near, far) = (Machine::new(), Machine::new());
    near.join("wire", &far, "wire");
    near.address("wire", "10.9.0.1/24");
    far.address("wire", "10.9.0.2/24");
    // Twice the first is the least that a send buffer may be.
    for room in [2304, 16 << 10, 256 << 10] {
        for piece in [700, 40 << 10, LENGTH] {
            for way in [Way::Blocks, Way::Edge, Way::Sendfile] {
                stream(&near, &far, room, piece, way);
            }
        }
    }
}

fn stream(near: &Machine, far: &Machine, room: i32, piece: usize, way: Way) {
    let listener = must(far.on(|| TcpListener::bind("10.9.0.2:0")), "a listener");
    must(
        set_int(&listener, SOL_SOCKET, SO_RCVBUF, 16 << 10),
        "a window",
    );
    let to = must(listener.local_addr(), "an address");
    let sender = must(near.on(|| TcpStream::connect(to)), "a connection");
    let (mut receiver, _) = must(listener.accept(), "a connection");
    must(set_int(&sender, SOL_SOCKET, SO_SNDBUF, room), "a buffer");
    let reader = thread::spawn(move || {
        // Now less than a segment, now all that there is.
        let mut data = vec![0; 32 << 10];
        let mut total = 0;
        for round in 0.. {
            let length = if round % 3 == 0 { 900 } else { data.len() };
            let count = must(receiver.read(&mut data[..length]), "a stream");
            total += count;
            if count == 0 {
                break;
            }
            if round % 16 == 0 {
                thread::sleep(Duration::from_micros(200));
            }
        }
        total
    });
    let (tell, done) = mpsc::channel();
    thread::spawn(move || {
        match way {
            Way::Blocks => blocks(sender, piece),
            Way::Edge => edge(sender, piece),
            Way::Sendfile => sends_file(sender, piece),
        }
        let _ = tell.send(());
    });
    let most = Duration::from_secs(if emulated() { 60 } else { 10 });
    if done.recv_timeout(most).is_err() {
        fail(format!(
            "{way:?}: writes of {piece} bytes into {room} still wait"
        ));
    }
    let total = reader.join().unwrap_or_else(|_| fail("the reader"));
    if total != LENGTH {
        fail(format!("{way:?}: {total} bytes came"));
    }
}

fn blocks(mut sender: TcpStream, piece: usize) {
    for part in vec![0x5a; LENGTH].chunks(piece) {
        must(sender.write_all(part), "a write");
    }
}

fn edge(mut sender: TcpStream, piece: usize) {
    must(sender.set_nonblocking(true), "O_NONBLOCK");
    // SAFETY: a plain call.
    let epoll = unsafe { ev::epoll_create1(O_CLOEXEC) };
    ev::epoll_add(epoll, sender.as_raw_fd(), EPOLLOUT | EPOLLET, 0);
    let data = vec![0x5a; LENGTH];
    let mut sent = 0;
    while sent < LENGTH {
        let end = (sent + piece).min(LENGTH);
        match sender.write(&data[sent..end]) {
            Ok(count) => sent += count,
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                ev::epoll_events(epoll, -1);
            }
            Err(error) => fail(format!("a write: {error}")),
        }
    }
    // SAFETY: nothing else has this descriptor.
    unsafe { ev::close(epoll) };
}

fn sends_file(sender: TcpStream, piece: usize) {
    let path = format!("/tmp/tcp_writers.{piece}");
    must(std::fs::write(&path, vec![0x5a; LENGTH]), "a file");
    let mut file = must(File::open(&path), "a file");
    must(std::fs::remove_file(&path), "a file");
    let mut left = LENGTH;
    while left > 0 {
        let count = piece.min(left);
        // SAFETY: both descriptors are open, and it uses the file's position.
        let sent = unsafe {
            sendfile(
                sender.as_raw_fd(),
                file.as_raw_fd(),
                std::ptr::null_mut(),
                count,
            )
        };
        if sent <= 0 {
            fail(format!(
                "sendfile: {sent}, {} at {:?}",
                std::io::Error::last_os_error(),
                file.stream_position()
            ));
        }
        left -= sent as usize;
    }
}
