//! Programs that have UNIX sockets between them go on together under one
//! kernel after another. A server has clients that connect, ask and leave all
//! the while, and others pass files and packets to each other. Others wait in a
//! call at a socket, for what the other end does only after the last kernel.
//! The first process has sockets of its own, each in another state, and looks
//! under each kernel whether they are as it left them.

use std::any::Any;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::{fchown, MetadataExt};
use std::os::unix::net::{SocketAddr, UnixDatagram, UnixListener, UnixStream};
use std::thread;
use std::time::Duration;

use cases::ev::{epoll_add, epoll_create1, epoll_events, EPOLLET, EPOLLIN, EPOLLOUT, EPOLLRDHUP};
use cases::fail;
use cases::identity::{expect, must};
use cases::landlock::{add_beneath, open_path, Rules, MAKE_SYM};
use cases::net::{
    get_int, listen, send, set_int, set_opt, shutdown, MSG_DONTWAIT, SOCK_DGRAM, SOCK_STREAM,
    SOL_SOCKET,
};
use cases::raw::{call, Sys, EAGAIN, EBUSY};
use cases::socket_xattrs;
use cases::supervise::{pidfd_open, put_down, ready};
use cases::sys::{self, Pid};
use cases::unix::{
    pair, receive_control, receive_files, send_files, MSG_WAITALL, SCM_CREDENTIALS, SCM_PIDFD,
    SOCK_SEQPACKET, SO_PASSCRED, SO_PASSPIDFD,
};
use disk::next::{self, say, with_proc, Next, INIT};
use disk::objects::{
    file, keep_only, new_pipe, number, poll, read, realtime, write, ERR, HUP, IN, OUT,
};
use disk::together::{now, out, timeout, timeval, Timed, Waiter, Words, Worker};

/// How many kernels they go on under.
const KERNELS: u32 = 6;

const EADDRINUSE: i32 = 98;
const ECONNRESET: i32 = 104;
const EPIPE: i32 = 32;
const MSG_PEEK: i32 = 2;
const MSG_NOSIGNAL: i32 = 0x4000;
const RDHUP: u64 = 0x2000;
const SHUT_WR: i32 = 1;
const SO_ERROR: i32 = 4;
const SO_SNDBUF: i32 = 7;
const SO_RCVBUF: i32 = 8;
const SO_PRIORITY: i32 = 12;
const SO_LINGER: i32 = 13;
const SO_RCVTIMEO: i32 = 20;
const SO_SNDTIMEO: i32 = 21;
const SO_TIMESTAMPNS: i32 = 35;
const SO_PEEK_OFF: i32 = 42;
const SO_PEERPIDFD: i32 = 77;
/// The last of the options that Linux has.
const LAST_OPTION: i32 = 85;

fn main() {
    match std::env::args().next().as_deref() {
        Some(INIT) => go_on(),
        _ => next::start_again(),
    }
}

/// An abstract name, which is gone once nobody has the socket.
fn name(name: &str) -> SocketAddr {
    let name = format!("epitaph sockets {name}");
    must(SocketAddr::from_abstract_name(name), "an abstract name")
}

fn listener(at: &str) -> UnixListener {
    must(UnixListener::bind_addr(&name(at)), "a listener")
}

fn connect(to: &str) -> UnixStream {
    must(UnixStream::connect_addr(&name(to)), "connect")
}

fn accept(listener: &impl AsRawFd) -> File {
    let accepted = call(Sys::accept4, [number(listener), 0, 0, 0]);
    file(accepted, "accept4")
}

/// Bytes that are others at each place.
fn pattern(first: usize, count: usize) -> Vec<u8> {
    let byte = |at: usize| (at.wrapping_mul(0x9e37_79b9) >> 16) as u8;
    (first..first + count).map(byte).collect()
}

/// Sends until there is no room, and returns how many calls it took.
fn fill(socket: &impl AsRawFd) -> usize {
    let mut sent = 0;
    loop {
        match send(socket, &[7; 1000], MSG_DONTWAIT) {
            Ok(1000) => sent += 1,
            // The last part of a stream may be shorter.
            Ok(_) => return sent + 1,
            Err(error) if error.raw_os_error() == Some(EAGAIN) => return sent,
            Err(error) => fail(format!("filling a socket: {error}")),
        }
    }
}

/// Takes all that waits, up to the end if that comes, and leaves whoever sends
/// room.
fn drain(socket: &impl AsRawFd) {
    let mut some = [0; 4096];
    while ready(socket.as_raw_fd(), IN as u32) & IN as u32 != 0 {
        if must(read(socket, &mut some), "draining a socket") == 0 {
            return;
        }
    }
}

fn read_exactly(mut from: impl Read, count: usize) -> Vec<u8> {
    let mut bytes = vec![0; count];
    must(from.read_exact(&mut bytes), "reading a socket");
    bytes
}

fn epoll_at(socket: &impl AsRawFd, events: u32) -> OwnedFd {
    // SAFETY: the call makes a descriptor for the caller alone.
    let epoll = unsafe { OwnedFd::from_raw_fd(epoll_create1(0)) };
    epoll_add(epoll.as_raw_fd(), socket.as_raw_fd(), events, 7);
    epoll
}

/// Those whose call ends only once the first process does something at the other
/// end.
fn waiters() -> Vec<Waiter> {
    let mut all = that_receive();
    all.extend(that_send());
    all.extend(at_listeners());
    all
}

fn that_receive() -> Vec<Waiter> {
    let mut all = Vec::new();
    let mut push = |waiter| all.push(waiter);

    for (name, kind) in [
        ("read of a stream", SOCK_STREAM),
        ("read of a datagram", SOCK_DGRAM),
        ("read of a packet", SOCK_SEQPACKET),
    ] {
        let [own, other] = pair(kind);
        let wait = || {
            keep_only(&[number(&own)]);
            let mut some = [0; 8];
            let count = read(&own, &mut some)?;
            expect(&some[..3], b"yes", name);
            Ok(count)
        };
        push(Waiter::new(name, Ok(3), wait, move |_| {
            expect(write(&other, b"yes"), Ok(3), "a write to a socket");
            other
        }));
    }

    let [own, other] = pair(SOCK_STREAM);
    expect(write(&other, b"some"), Ok(4), "a write to a socket");
    let wait = || {
        keep_only(&[number(&own)]);
        let mut all = [0; 10];
        let whole = [number(&own), out(&mut all), 10, MSG_WAITALL as u64, 0, 0];
        let count = call(Sys::recvfrom, whole)?;
        expect(&all, b"some more.", "the whole of a stream");
        Ok(count)
    };
    let name = "recv of a whole stream";
    push(Waiter::new(name, Ok(10), wait, move |_| {
        expect(write(&other, b" more."), Ok(6), "a write to a socket");
        other
    }));

    let [own, other] = pair(SOCK_STREAM);
    let wait = || {
        keep_only(&[number(&own)]);
        read(&own, &mut [0; 8])
    };
    let name = "read until the end of a stream";
    push(Waiter::new(name, Ok(0), wait, move |_| drop(other)));

    let [own, other] = pair(SOCK_STREAM);
    let wait = || {
        keep_only(&[number(&own)]);
        poll(&own, RDHUP)
    };
    let name = "poll for the end of a stream";
    push(Waiter::new(name, Ok(RDHUP), wait, move |_| {
        must(shutdown(&other, SHUT_WR), "shutdown");
        other
    }));

    let [own, other] = pair(SOCK_SEQPACKET);
    let wait = || {
        keep_only(&[number(&own)]);
        poll(&own, 0)
    };
    let name = "poll until the other end is closed";
    push(Waiter::new(name, Ok(HUP), wait, move |_| drop(other)));

    let [own, other] = pair(SOCK_STREAM);
    let epoll = epoll_at(&own, EPOLLIN | EPOLLRDHUP | EPOLLET);
    let kept = [number(&own), number(&epoll)];
    let wait = || {
        keep_only(&kept);
        Ok(epoll_events(epoll.as_raw_fd(), -1)[0].0.into())
    };
    let name = "epoll_wait at a stream by its edge";
    push(Waiter::new(name, Ok(IN), wait, move |_| {
        expect(write(&other, b"yes"), Ok(3), "a write to a socket");
        other
    }));
    all
}

fn that_send() -> Vec<Waiter> {
    let mut all = Vec::new();
    for (name, kind) in [
        ("write to a full stream", SOCK_STREAM),
        ("write to a socket full of datagrams", SOCK_DGRAM),
        ("write to a socket full of packets", SOCK_SEQPACKET),
    ] {
        let [own, other] = pair(kind);
        fill(&own);
        let wait = || {
            keep_only(&[number(&own)]);
            write(&own, b"more")
        };
        all.push(Waiter::new(name, Ok(4), wait, move |_| {
            drain(&other);
            other
        }));
    }

    let [own, other] = pair(SOCK_STREAM);
    fill(&own);
    let wait = || {
        keep_only(&[number(&own)]);
        poll(&own, OUT)
    };
    let name = "poll of a full stream";
    all.push(Waiter::new(name, Ok(OUT), wait, move |_| {
        drain(&other);
        other
    }));

    let [own, other] = pair(SOCK_DGRAM);
    fill(&own);
    let epoll = epoll_at(&own, EPOLLOUT);
    let kept = [number(&own), number(&epoll)];
    let wait = || {
        keep_only(&kept);
        Ok(epoll_events(epoll.as_raw_fd(), -1)[0].0.into())
    };
    let name = "epoll_wait at a socket full of datagrams";
    all.push(Waiter::new(name, Ok(OUT), wait, move |_| {
        drain(&other);
        other
    }));

    let [own, other] = pair(SOCK_STREAM);
    fill(&own);
    let wait = || {
        keep_only(&[number(&own)]);
        send(&own, b"more", MSG_NOSIGNAL).map_or_else(
            |error| Err(error.raw_os_error().unwrap_or(0)),
            |count| Ok(count as u64),
        )
    };
    // What nobody read makes it a reset.
    let name = "write to one that closes";
    let reset = Err(ECONNRESET);
    all.push(Waiter::new(name, reset, wait, move |_| drop(other)));
    all
}

fn at_listeners() -> Vec<Waiter> {
    let mut all = Vec::new();

    let own = listener("accept");
    let wait = || {
        keep_only(&[number(&own)]);
        read(&accept(&own), &mut [0; 8])
    };
    all.push(Waiter::new("accept", Ok(3), wait, |_| {
        let client = connect("accept");
        expect(write(&client, b"yes"), Ok(3), "a write to a socket");
        client
    }));

    let own = must(UnixListener::bind("/accept"), "a listener");
    let wait = || {
        keep_only(&[number(&own)]);
        read(&accept(&own), &mut [0; 8])
    };
    let name = "accept at a path";
    all.push(Waiter::new(name, Ok(3), wait, |_| {
        let client = must(UnixStream::connect("/accept"), "connect");
        expect(write(&client, b"yes"), Ok(3), "a write to a socket");
        client
    }));

    let own = listener("poll");
    let wait = || {
        keep_only(&[number(&own)]);
        poll(&own, IN)
    };
    let name = "poll of a listener";
    all.push(Waiter::new(name, Ok(IN), wait, |_| connect("poll")));

    let own = listener("epoll");
    let epoll = epoll_at(&own, EPOLLIN | EPOLLET);
    let kept = [number(&own), number(&epoll)];
    let wait = || {
        keep_only(&kept);
        Ok(epoll_events(epoll.as_raw_fd(), -1)[0].0.into())
    };
    let name = "epoll_wait at a listener";
    all.push(Waiter::new(name, Ok(IN), wait, |_| connect("epoll")));

    let own = listener("full");
    must(listen(&own, 0), "listen");
    let first = connect("full");
    let wait = || {
        keep_only(&[]);
        write(&connect("full"), b"me")
    };
    let name = "connect to a full listener";
    all.push(Waiter::new(name, Ok(2), wait, move |_| {
        drop((accept(&own), first));
        let second = accept(&own);
        expect(read_exactly(&second, 2), b"me".to_vec(), "who connected");
        own
    }));
    all
}

/// Those whose call ends under the next kernel, at the time of the socket.
fn timed(words: &mut Words) -> Vec<Timed> {
    let limit = timeval(timeout());
    let [reader, _other] = pair(SOCK_STREAM);
    must(set_opt(&reader, SOL_SOCKET, SO_RCVTIMEO, &limit), "a limit");
    let [writer, _full] = pair(SOCK_STREAM);
    fill(&writer);
    must(set_opt(&writer, SOL_SOCKET, SO_SNDTIMEO, &limit), "a limit");
    vec![
        Timed::new("a read with a limit", Err(EAGAIN), words, || {
            read(&reader, &mut [0; 8])
        }),
        Timed::new("a write with a limit", Err(EAGAIN), words, || {
            write(&writer, b"more")
        }),
    ]
}

/// A process that is there until it is killed.
struct Helper(Pid);

impl Helper {
    fn new(work: impl FnOnce()) -> Self {
        Self(sys::spawn(|| {
            work();
            0
        }))
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        put_down(self.0);
    }
}

/// Processes that never stop: the clients of a server, and two pairs.
struct Busy {
    workers: Vec<Worker>,
    _helpers: Vec<Helper>,
}

impl Busy {
    fn new(words: &mut Words) -> Self {
        let server = listener("server");
        let [to_echo, echo] = pair(SOCK_SEQPACKET);
        let [to_giver, giver] = pair(SOCK_STREAM);
        let serve = || {
            keep_only(&[number(&server)]);
            loop {
                let client = accept(&server);
                let mut asked = read_exactly(&client, 8);
                asked.reverse();
                must((&client).write_all(&asked), "an answer");
            }
        };
        let send_back = || {
            keep_only(&[number(&echo)]);
            let mut packet = vec![0; 1 << 16];
            loop {
                let count = must(read(&echo, &mut packet), "a packet") as usize;
                let sent = must(write(&echo, &packet[..count]), "a packet");
                expect(sent, count as u64, "the length of a packet");
            }
        };
        let write_into = || {
            keep_only(&[number(&giver)]);
            loop {
                expect(poll(&giver, IN), Ok(IN), "a socket with a file");
                let mut byte = [0];
                let (count, _, files) = receive_files(&giver, &mut byte, 24, 0);
                expect((count, files.len()), (1, 1), "a byte with a file");
                expect(write(&files[0], &[byte[0]; 100]), Ok(100), "a pipe");
            }
        };
        let helpers = vec![
            Helper::new(serve),
            Helper::new(send_back),
            Helper::new(write_into),
        ];

        let ask = |first: u64| {
            let mut asked = first;
            move || {
                asked += 1;
                let mut client = connect("server");
                must(client.write_all(&asked.to_le_bytes()), "a question");
                let mut answer = Vec::new();
                must(client.read_to_end(&mut answer), "an answer");
                expect(answer, asked.to_be_bytes().to_vec(), "an answer");
            }
        };
        let mut count = 0;
        let send_packets = || {
            count = (count + 977) % 30_000;
            let packet = pattern(count, count + 1);
            expect(write(&to_echo, &packet), Ok(count as u64 + 1), "a packet");
            let mut back = vec![0; count + 2];
            expect(read(&to_echo, &mut back), Ok(count as u64 + 1), "it back");
            back.pop();
            expect(back == packet, true, "the bytes of a packet");
        };
        let mut byte = 0_u8;
        let give_pipes = || {
            byte = byte.wrapping_add(1);
            let (mut reader, writer) = new_pipe();
            let writer = OwnedFd::from(writer);
            send_files(&to_giver, &[byte], &[&writer]);
            drop(writer);
            let mut got = Vec::new();
            // The end comes once nobody has the file, in no message either.
            must(reader.read_to_end(&mut got), "a pipe");
            expect(got, vec![byte; 100], "what came through a pipe");
        };
        let workers = vec![
            Worker::new("asks a server", words, ask(1 << 40)),
            Worker::new("asks it as well", words, ask(1 << 50)),
            Worker::new("sends packets", words, send_packets),
            Worker::new("gives pipes away", words, give_pipes),
        ];
        Self {
            workers,
            _helpers: helpers,
        }
    }

    fn look(&mut self) {
        self.workers.iter_mut().for_each(Worker::look);
    }

    fn end(self) {
        self.workers.into_iter().for_each(Worker::end);
    }
}

/// All that a socket tells of itself without a change to it.
#[derive(Clone, Debug, PartialEq)]
struct Told {
    file: [u64; 6],
    flags: u64,
    names: [Result<Vec<u8>, i32>; 2],
    options: Vec<(i32, Result<Vec<u8>, i32>)>,
    /// The inode of the pidfd of who made the other end.
    peer: Result<u64, i32>,
    waiting: [Result<i32, i32>; 2],
    events: u32,
}

impl Told {
    fn by(socket: &OwnedFd) -> Self {
        const F_GETFL: u64 = 3;
        const FIONREAD: u64 = 0x541b;
        const SIOCOUTQ: u64 = 0x5411;
        let own = number(socket);
        let of_file = must(fs::metadata(format!("/proc/self/fd/{own}")), "stat");
        let name = |call_it: Sys| {
            let (mut name, mut len) = ([0_u8; 110], 110_u32);
            call(call_it, [own, out(&mut name), out(&mut len)])?;
            Ok(name[..len as usize].to_vec())
        };
        let option = |name: i32| {
            let (mut value, mut len) = ([0_u8; 256], 256_u32);
            let at = [own, SOL_SOCKET as u64, name as u64];
            let args = [at[0], at[1], at[2], out(&mut value), out(&mut len)];
            call(Sys::getsockopt, args)?;
            Ok(value[..len as usize].to_vec())
        };
        // One is taken by who asks, and one makes a descriptor.
        let is_told = |name: &i32| ![SO_ERROR, SO_PEERPIDFD].contains(name);
        let options = (1..=LAST_OPTION).filter(is_told);
        let peer = option(SO_PEERPIDFD).map(|pidfd| {
            let pidfd = i32::from_ne_bytes(must(pidfd.as_slice().try_into(), "a pidfd"));
            let pidfd = file(Ok(pidfd as u64), "a pidfd");
            must(pidfd.metadata(), "fstat of a pidfd").ino()
        });
        let count = |request: u64| {
            let mut count = 0_i32;
            call(Sys::ioctl, [own, request, out(&mut count)])?;
            Ok(count)
        };
        let all = IN | OUT | ERR | HUP | RDHUP;
        Self {
            file: [
                of_file.dev(),
                of_file.ino(),
                of_file.mode().into(),
                of_file.nlink(),
                of_file.uid().into(),
                of_file.gid().into(),
            ],
            flags: must(call(Sys::fcntl, [own, F_GETFL]), "F_GETFL"),
            names: [name(Sys::getsockname), name(Sys::getpeername)],
            options: options.map(|name| (name, option(name))).collect(),
            peer,
            waiting: [count(FIONREAD), count(SIOCOUTQ)],
            events: ready(socket.as_raw_fd(), all as u32),
        }
    }
}

/// The sockets of the first process, which it leaves alone until the end.
struct Kept {
    /// With what they told under the first kernel.
    all: Vec<(&'static str, OwnedFd, Told)>,
    /// The inode of the pidfd of the child that sent something and is gone.
    gone: (Pid, u64),
    /// When the datagrams were sent.
    sent: [Duration; 2],
}

const LONG: usize = 150_000;
const XATTR: &str = "user.role";

impl Kept {
    fn new() -> Self {
        let mut all = Vec::new();
        let mut keep = |name, socket: OwnedFd| all.push((name, socket));

        // Bytes of which some are taken, and a file with the last.
        let [a, b] = pair(SOCK_STREAM);
        let set = |name, value| must(set_int(&a, SOL_SOCKET, name, value), "an option");
        for (name, value) in [
            (SO_SNDBUF, 100_000),
            (SO_RCVBUF, 50_000),
            (SO_PRIORITY, 3),
            (SO_PASSCRED, 1),
            (SO_PASSPIDFD, 1),
        ] {
            set(name, value);
        }
        must(set_opt(&a, SOL_SOCKET, SO_LINGER, &[1, 30]), "SO_LINGER");
        // `struct timeval`
        let limit = [12_u64, 345_000];
        must(set_opt(&a, SOL_SOCKET, SO_RCVTIMEO, &limit), "a limit");
        must(fchown(&a, Some(12), Some(34)), "fchown of a socket");
        let label = socket_xattrs::set(number(&a), XATTR, b"kept", 0);
        must(label, "an attribute of a socket");
        expect(write(&b, &pattern(0, 1000)), Ok(1000), "a stream");
        expect(
            read_exactly(File::from(must(a.try_clone(), "dup")), 300),
            pattern(0, 300),
            "a stream",
        );
        // Whoever reads moves it back.
        set(SO_PEEK_OFF, 2);
        let (reader, writer) = new_pipe();
        expect(write(&writer, b"in a pipe"), Ok(9), "a write to a pipe");
        send_files(&b, b"with a file", &[&OwnedFd::from(reader)]);
        keep("a stream", a);
        keep("its other end", b);

        let [a, b] = pair(SOCK_STREAM);
        expect(write(&a, &pattern(0, LONG)), Ok(LONG as u64), "a stream");
        must(shutdown(&a, SHUT_WR), "shutdown");
        keep("one that sends no more", a);
        keep("one with many bytes", b);

        let [a, b] = pair(SOCK_STREAM);
        expect(write(&a, b"unread"), Ok(6), "a stream");
        drop(b);
        keep("one whose other end is gone", a);

        // Each of the two has the other in its queue, and nobody else has them.
        let [[a, own], [b, other]] = [(); 2].map(|()| pair(SOCK_STREAM));
        send_files(&other, b".", &[&a]);
        send_files(&own, b".", &[&b]);
        drop((a, b));
        keep("the end of a circle", own);
        keep("the end of another circle", other);

        // One that is on its way to itself, with one that is open nowhere else.
        let [a, b] = pair(SOCK_DGRAM);
        send_files(&b, b"itself", &[&a]);
        let [x, y] = pair(SOCK_STREAM);
        expect(write(&y, b"left behind"), Ok(11), "a stream");
        drop(y);
        send_files(&b, b"another", &[&x]);
        keep("one that has itself", a);
        keep("who sent it", b);

        let receiver = must(UnixDatagram::bind_addr(&name("mail")), "a name");
        for option in [SO_PASSCRED, SO_PASSPIDFD, SO_TIMESTAMPNS] {
            must(set_int(&receiver, SOL_SOCKET, option, 1), "an option");
        }
        let before = realtime();
        let post = |from: &str, bytes: &[u8]| {
            let socket = must(UnixDatagram::bind_addr(&name(from)), "a name");
            must(socket.connect_addr(&name("mail")), "connect");
            must(socket.send(bytes), "a datagram");
            socket
        };
        let sender = post("a sender", b"");
        // Its sender is gone by the time that somebody reads it.
        let listener = listener("nobody accepts");
        let child = sys::spawn(|| {
            post("a child", b"of a child");
            let client = connect("nobody accepts");
            must((&client).write_all(b"was here"), "a stream");
            41
        });
        let pidfd = file(pidfd_open(child, 0).map(|fd| fd as u64), "pidfd_open");
        let gone = (child, must(pidfd.metadata(), "fstat of a pidfd").ino());
        expect(sys::wait(child), 41 << 8, "how a child ended");
        let sent = [before, realtime()];
        let client = connect("nobody accepts");
        expect(write(&client, b"is here"), Ok(7), "a stream");
        keep("one with mail", receiver.into());
        keep("who sent mail", sender.into());
        keep("a listener", listener.into());
        keep("one that nobody accepted", client.into());

        let told = |(name, socket)| {
            let told = Told::by(&socket);
            (name, socket, told)
        };
        Self {
            all: with_proc(|| all.into_iter().map(told).collect()),
            gone,
            sent,
        }
    }

    fn look(&self) {
        for (name, socket, told) in &self.all {
            expect(&Told::by(socket), told, name);
        }
        let taken = UnixListener::bind_addr(&name("nobody accepts"));
        let taken = taken.map(drop).map_err(|error| error.raw_os_error());
        expect(taken, Err(Some(EADDRINUSE)), "a name that is taken");
        let mut value = [0; 8];
        let name = cases::raw::text(XATTR);
        let args = [
            number(self.get("a stream")),
            cases::raw::at(&name),
            out(&mut value),
            8,
        ];
        expect(call(Sys::fgetxattr, args), Ok(4), "the length of a value");
        expect(&value[..4], b"kept", "the value of an attribute");
    }

    fn get(&self, wanted: &str) -> &OwnedFd {
        let found = self.all.iter().find(|(name, ..)| *name == wanted);
        &found
            .unwrap_or_else(|| fail(format!("{wanted} is not kept")))
            .1
    }

    fn end(self) {
        self.read_streams();
        self.leave_circles();
        self.read_mail();
        self.accept();
    }

    fn read_streams(&self) {
        let own = self.get("a stream");
        let mut peeked = [0; 100];
        let peek = [number(own), out(&mut peeked), 100, MSG_PEEK as u64, 0, 0];
        expect(call(Sys::recvfrom, peek), Ok(100), "a peek");
        expect(&peeked[..], &pattern(302, 100)[..], "a peek at an offset");
        let mut bytes = [0; 700];
        let (count, _, control) = receive_control(own, &mut bytes, 256);
        expect(count, 700, "the rest of a stream");
        expect(&bytes[..], &pattern(300, 700)[..], "the rest of a stream");
        let kinds: Vec<i32> = control.iter().map(|(kind, _)| *kind).collect();
        expect(kinds, vec![SCM_CREDENTIALS, SCM_PIDFD], "who sent it");
        let mut bytes = [0; 64];
        for name in [SO_PASSCRED, SO_PASSPIDFD] {
            must(set_int(own, SOL_SOCKET, name, 0), "an option");
        }
        let (count, _, files) = receive_files(own, &mut bytes, 24, 0);
        expect(&bytes[..count], b"with a file", "what came with a file");
        let mut in_pipe = [0; 16];
        expect(read(&files[0], &mut in_pipe), Ok(9), "a file on its way");
        expect(&in_pipe[..9], b"in a pipe", "a file on its way");
        expect(read(&files[0], &mut in_pipe), Ok(0), "its end");
        let other = self.get("its other end");
        expect(write(own, b"back"), Ok(4), "the way back");
        expect(read(other, &mut in_pipe), Ok(4), "the way back");

        let many = self.get("one with many bytes");
        let read_many = File::from(must(many.try_clone(), "dup"));
        let same = read_exactly(read_many, LONG) == pattern(0, LONG);
        expect(same, true, "many bytes");
        expect(read(many, &mut [0]), Ok(0), "the end of a stream");
        let shut = self.get("one that sends no more");
        let sent = send(shut, b".", MSG_NOSIGNAL).map_err(|error| error.raw_os_error());
        expect(sent, Err(Some(EPIPE)), "a write after shutdown");
        expect(write(many, b"back"), Ok(4), "the way that is open");
        expect(read(shut, &mut [0; 8]), Ok(4), "the way that is open");

        let reset = self.get("one whose other end is gone");
        let error = must(get_int(reset, SOL_SOCKET, SO_ERROR), "SO_ERROR");
        expect(error, ECONNRESET, "the error of one that was reset");
        expect(read(reset, &mut [0]), Ok(0), "the end of a stream");
    }

    /// The ends of circles are open for as long as those are there.
    fn leave_circles(&self) {
        for name in ["the end of a circle", "the end of another circle"] {
            expect(write(self.get(name), b"more"), Ok(4), name);
        }
        let own = self.get("one that has itself");
        let mut bytes = [0; 16];
        let (count, _, files) = receive_files(own, &mut bytes, 24, 0);
        expect(&bytes[..count], b"itself", "what came with a file");
        let (_, _, behind) = receive_files(&files[0], &mut bytes, 24, 0);
        let behind = File::from(must(behind[0].try_clone(), "dup"));
        let mut left = String::new();
        must((&behind).read_to_string(&mut left), "what is left");
        expect(left.as_str(), "left behind", "what is left");
    }

    fn read_mail(&self) {
        let own = self.get("one with mail");
        for (text, from) in [("", std::process::id() as Pid), ("of a child", self.gone.0)] {
            let mut bytes = [0; 64];
            let (count, _, control) = receive_control(own, &mut bytes, 256);
            expect(&bytes[..count], text.as_bytes(), "a datagram");
            let find = |wanted: i32| {
                let found = control.iter().find(|(kind, _)| *kind == wanted);
                let what = || fail(format!("no control message {wanted}: {control:?}"));
                &found.unwrap_or_else(what).1
            };
            let number_at = |bytes: &[u8]| i32::from_ne_bytes(bytes[..4].try_into().unwrap());
            expect(number_at(find(SCM_CREDENTIALS)), from, "who sent mail");
            let pidfd = file(Ok(number_at(find(SCM_PIDFD)) as u64), "a pidfd");
            if from == self.gone.0 {
                let named = must(pidfd.metadata(), "fstat of a pidfd").ino();
                expect(named, self.gone.1, "the pidfd of one that is gone");
            }
            let part = |at: usize| {
                let bytes = find(SO_TIMESTAMPNS)[at..at + 8].try_into();
                u64::from_ne_bytes(must(bytes, "a time"))
            };
            let at = Duration::new(part(0), part(8) as u32);
            let is_then = self.sent[0] <= at && at <= self.sent[1];
            expect(is_then, true, "when a datagram came");
        }
        let sender = self.get("who sent mail");
        expect(write(sender, b"more"), Ok(4), "more mail");
        let [_, queued] = Told::by(sender).waiting;
        expect(queued.is_ok_and(|bytes| bytes > 0), true, "mail on its way");
        expect(read(own, &mut [0; 8]), Ok(4), "more mail");
        let [_, queued] = Told::by(sender).waiting;
        expect(queued, Ok(0), "no mail on its way");
    }

    fn accept(&self) {
        let listener = self.get("a listener");
        let first = accept(listener);
        expect(
            read_all_of(&first).as_str(),
            "was here",
            "a client that is gone",
        );
        let peer = cases::ucred::peer(&first.into());
        expect(peer.pid, self.gone.0, "who a client was");
        let second = accept(listener);
        expect(read_exactly(&second, 7), b"is here".to_vec(), "a client");
        expect(write(&second, b"yes"), Ok(3), "an answer");
        let client = self.get("one that nobody accepted");
        expect(read(client, &mut [0; 8]), Ok(3), "an answer");
    }
}

fn read_all_of(mut from: impl Read) -> String {
    let mut all = String::new();
    must(from.read_to_string(&mut all), "reading a socket");
    all
}

/// With such a socket they cannot go on, and all stays as it is.
fn refuse() {
    type Open = fn() -> Box<dyn Any>;
    let cases: [(&str, Open); 2] = [
        ("a socket that a rule on a process confines", || {
            let mut confined = None;
            thread::scope(|scope| {
                let make = scope.spawn(|| {
                    let rules = Rules::files(MAKE_SYM);
                    let (ruleset, own) = (rules.0.as_raw_fd(), open_path("/proc/1"));
                    let added = add_beneath(ruleset, own.as_raw_fd(), MAKE_SYM);
                    expect(added, Ok(0), "a rule");
                    rules.enforce();
                    pair(SOCK_STREAM)
                });
                confined = make.join().ok();
            });
            Box::new(confined.unwrap_or_else(|| fail("no socket")))
        }),
        ("a file of no kind that goes on, on its way", || {
            let [a, b] = pair(SOCK_STREAM);
            let group = file(call(Sys::fanotify_init, [0, 0]), "fanotify_init");
            send_files(&a, b".", &[&group.into()]);
            Box::new((a, b))
        }),
    ];
    for (name, open) in cases {
        let held = open();
        expect(next::reboot(), Err(EBUSY), name);
        drop(held);
    }
}

fn go_on() -> ! {
    let next = Next::found();
    let mut words = Words::shared();
    // Whoever starts later has the sockets of the first process open as well,
    // and only those who wait close them.
    let mut busy = Busy::new(&mut words);
    let mut waiters = waiters();
    let kept = Kept::new();
    let used = words.used();
    for number in 1..=KERNELS {
        next.load(number);
        if number == 1 {
            with_proc(refuse);
        }
        let timed = timed(&mut words);
        // They wait by the time that the next kernel starts.
        thread::sleep(Duration::from_millis(300));
        with_proc(|| waiters.iter_mut().for_each(|it| it.looks[0].take_asleep()));
        expect(next::reboot(), Ok(0), "starting the next kernel");
        let after = now();
        next::look_at_count(number);
        with_proc(|| {
            waiters.iter_mut().for_each(|it| it.looks[1].take_asleep());
            kept.look();
        });
        for waiter in &waiters {
            let [before, after] = &waiter.looks;
            before.compare(after);
        }
        busy.look();
        timed.into_iter().for_each(|one| one.end(after));
        words.free(used);
        say(&format!("sockets go on under kernel {number}"));
    }
    Timed::all_went_on();
    waiters.into_iter().for_each(Waiter::end);
    busy.end();
    with_proc(|| kept.end());
    say(&format!("sockets went on under {KERNELS} kernels"));
    loop {
        thread::park();
    }
}
