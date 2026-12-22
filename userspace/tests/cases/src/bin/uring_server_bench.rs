//! A server whose main loop is a ring, beside one with epoll: 64 bytes come
//! and 64 go back, over TCP on the loopback device. One connection waits for
//! each answer, 64 ask at a time, or each has one question only. Printed are the
//! answers per second and the CPU time of the server's thread for each. The
//! numbers are not judged: the test passes whenever it runs to the end.

use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

use cases::cputime::{clock, CLOCK_THREAD};
use cases::identity::{expect, must};
use cases::memory::{Region, MAP_PRIVATE, PAGE};
use cases::raw::{call, Sys, EAGAIN};
use cases::uring::{enter, register, setup, BufferRing, Op, Ring, Sqe};
use cases::{bench, cpu, sys};

const MESSAGE: usize = 64;
/// How long is measured, and how long before that nothing is.
const WHILE: Duration = Duration::from_millis(400);
const BEFORE: Duration = Duration::from_millis(100);
const PORT: u16 = 7070;

const MULTISHOT_ACCEPT: u16 = 1 << 0;
const MULTISHOT_RECV: u16 = 1 << 1;
const ENOBUFS: i32 = 105;
const ECONNRESET: i32 = 104;

/// Who asks: so many connections for good, or new ones all the time.
#[derive(Clone, Copy, PartialEq)]
enum Load {
    Lasting(usize),
    Fleeting,
}

/// A server: answers until it has measured how many a second, and at how many
/// nanoseconds of its CPU time each.
type Serve = fn(TcpListener) -> (f64, f64);

/// Counts answers, and says when there were enough.
struct Meter {
    start: Instant,
    answers: u64,
    from: Option<(Instant, Duration, u64)>,
}

impl Meter {
    /// Between two looks at the clock.
    const STEP: u64 = 256;

    fn new() -> Meter {
        Meter {
            start: Instant::now(),
            answers: 0,
            from: None,
        }
    }

    /// Answers per second and nanoseconds for each, once it is over.
    fn count(&mut self) -> Option<(f64, f64)> {
        self.answers += 1;
        if !self.answers.is_multiple_of(Meter::STEP) {
            return None;
        }
        let now = Instant::now();
        let Some((start, spent, before)) = self.from else {
            if now - self.start > BEFORE {
                self.from = Some((now, clock(CLOCK_THREAD), self.answers));
            }
            return None;
        };
        let elapsed = now - start;
        let answers = (self.answers - before) as f64;
        (elapsed > WHILE).then(|| {
            let spent = clock(CLOCK_THREAD) - spent;
            (
                answers / elapsed.as_secs_f64(),
                spent.as_secs_f64() * 1e9 / answers,
            )
        })
    }
}

/// Asks over `count` connections at a time until the server is gone.
fn ask(to: SocketAddr, count: usize) {
    let mut streams: Vec<TcpStream> = (0..count)
        .map(|_| must(TcpStream::connect(to), "connect"))
        .collect();
    for stream in &streams {
        must(stream.set_nodelay(true), "TCP_NODELAY");
    }
    let mut buf = [1; MESSAGE];
    loop {
        for stream in &mut streams {
            if stream.write_all(&buf).is_err() {
                return;
            }
        }
        for stream in &mut streams {
            if stream.read_exact(&mut buf).is_err() {
                return;
            }
        }
    }
}

/// Asks once over each connection until the server is gone. `network` is which
/// of the servers that is, and `turn` which of the askers this is.
///
/// A connection that is over keeps its port for a minute, and to find one that
/// is free among many of them takes longer. So no server gets an address that
/// another one had, and an asker goes on to the next in time.
fn ask_and_leave(network: u8, turn: u8) {
    /// There are some 28,000 ports for each address.
    const EACH: u32 = 10_000;
    let mut buf = [1; MESSAGE];
    for at in 0_u32.. {
        let address = [127, network, turn, 1 + (at / EACH) as u8];
        let mut stream = match TcpStream::connect(SocketAddr::from((address, PORT))) {
            Ok(stream) => stream,
            Err(error) => {
                let is_gone = matches!(
                    error.kind(),
                    ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset
                );
                expect(is_gone, true, &format!("connection {at}: {error}"));
                return;
            }
        };
        let asked = stream.write_all(&buf);
        if asked.and_then(|()| stream.read_exact(&mut buf)).is_err() {
            return;
        }
    }
}

/// What `server` measures under `load`. It has a CPU of its own, and connections
/// that do not last go to addresses of `network`.
fn under(load: Load, server: Serve, network: u8) -> (f64, f64) {
    let cpus = cpu::usable();
    let others = (cpus.len() - 1).max(1);
    let askers = match load {
        Load::Lasting(all) => all.min(others),
        Load::Fleeting => others,
    };
    let listener = must(TcpListener::bind((Ipv4Addr::UNSPECIFIED, PORT)), "bind");
    let (mut says, said) = must(std::io::pipe(), "pipe");
    // Its end closes every connection.
    let serves = sys::spawn(|| {
        cpu::pin(cpus[0]);
        let (rate, cost) = server(must(listener.try_clone(), "dup"));
        let bytes = [rate.to_le_bytes(), cost.to_le_bytes()].concat();
        i32::from((&said).write_all(&bytes).is_err())
    });
    let start = |at: usize| {
        let count = match load {
            Load::Lasting(all) => (all + askers - 1 - at) / askers,
            Load::Fleeting => 1,
        };
        let cpu = cpus[(at + 1) % cpus.len()];
        let to = SocketAddr::from((Ipv4Addr::LOCALHOST, PORT));
        let fd = listener.as_raw_fd();
        sys::spawn(move || {
            cpu::pin(cpu);
            must(call(Sys::close, [fd as u64]), "close");
            match load {
                Load::Lasting(_) => ask(to, count),
                Load::Fleeting => ask_and_leave(network, at as u8),
            }
            0
        })
    };
    let children: Vec<_> = (0..askers).map(start).collect();
    drop(listener);
    let mut measured = [0; 16];
    must(says.read_exact(&mut measured), "read");
    for child in children.into_iter().chain([serves]) {
        expect(sys::wait(child), 0, "a process of the test");
    }
    let number = |at: usize| measured[at..at + 8].try_into().map(f64::from_le_bytes);
    (must(number(0), "a rate"), must(number(8), "a cost"))
}

mod epoll {
    use super::*;
    use cases::ev::{epoll_add, EpollEvent, EPOLLIN};

    pub fn serve(listener: TcpListener) -> (f64, f64) {
        must(listener.set_nonblocking(true), "O_NONBLOCK");
        let epoll = must(call(Sys::epoll_create1, [0]), "epoll_create1");
        // SAFETY: the descriptor is new.
        let epoll = unsafe { OwnedFd::from_raw_fd(epoll as RawFd) };
        let watch = |fd: RawFd| epoll_add(epoll.as_raw_fd(), fd, EPOLLIN, fd as u64);
        watch(listener.as_raw_fd());
        let mut streams: Vec<Option<TcpStream>> = Vec::new();
        let mut meter = Meter::new();
        let mut events = [EpollEvent::default(); 256];
        let mut buf = [0; 2048];
        loop {
            let args = [
                epoll.as_raw_fd() as u64,
                events.as_mut_ptr() as u64,
                events.len() as u64,
                u64::MAX,
                0,
                0,
            ];
            let count = must(call(Sys::epoll_pwait, args), "epoll_pwait") as usize;
            for event in &events[..count] {
                let fd = event.data as usize;
                if fd == listener.as_raw_fd() as usize {
                    while let Some(stream) = accepted(&listener) {
                        let fd = stream.as_raw_fd();
                        watch(fd);
                        if streams.len() <= fd as usize {
                            streams.resize_with(fd as usize + 1, || None);
                        }
                        streams[fd as usize] = Some(stream);
                    }
                    continue;
                }
                let Some(stream) = &mut streams[fd] else {
                    continue;
                };
                let got = stream.read(&mut buf).unwrap_or(0);
                if got == 0 || stream.write_all(&buf[..got]).is_err() {
                    streams[fd] = None;
                    continue;
                }
                if let Some(measured) = meter.count() {
                    return measured;
                }
            }
        }
    }

    fn accepted(listener: &TcpListener) -> Option<TcpStream> {
        match listener.accept() {
            Ok((stream, _)) => {
                must(stream.set_nonblocking(true), "O_NONBLOCK");
                must(stream.set_nodelay(true), "TCP_NODELAY");
                Some(stream)
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => None,
            Err(error) => cases::fail(format!("accept: {error}")),
        }
    }
}

mod ring {
    use super::*;

    const GROUP: u16 = 1;
    const COUNT: u16 = 256;
    const SIZE: usize = 2048;

    /// What a result is of, in the upper half of its number.
    const ACCEPT: u64 = 1;
    const RECV: u64 = 2;
    const SEND: u64 = 3;
    const CLOSE: u64 = 4;

    fn name(kind: u64, buffer: u16, fd: RawFd) -> u64 {
        kind << 56 | u64::from(buffer) << 32 | fd as u64
    }

    /// A ring of provided buffers, their memory behind it.
    struct Buffers {
        memory: Region,
        tail: u16,
    }

    impl Buffers {
        fn new(ring: &Ring) -> Buffers {
            let pages = (usize::from(COUNT) * 16).div_ceil(PAGE);
            let memory = Region::anonymous(pages + usize::from(COUNT) * SIZE / PAGE, MAP_PRIVATE);
            let about = BufferRing {
                ring_addr: memory.at as u64,
                ring_entries: COUNT.into(),
                bgid: GROUP,
                ..BufferRing::default()
            };
            let registered = ring.register(register::PBUF_RING, &raw const about as u64, 1);
            must(registered, "register a buffer ring");
            let mut buffers = Buffers { memory, tail: 0 };
            (0..COUNT).for_each(|id| buffers.give(id));
            buffers.show();
            buffers
        }

        fn at(&self, id: u16) -> u64 {
            let ring = (usize::from(COUNT) * 16).next_multiple_of(PAGE);
            self.memory.at as u64 + (ring + usize::from(id) * SIZE) as u64
        }

        fn give(&mut self, id: u16) {
            let entry = self.memory.at as u64 + u64::from(self.tail % COUNT) * 16;
            // SAFETY: the entry is in the ring, and not the kernel's yet. Its
            // last field is the tail, in the first entry.
            unsafe {
                (entry as *mut u64).write_volatile(self.at(id));
                ((entry + 8) as *mut u32).write_volatile(SIZE as u32);
                ((entry + 12) as *mut u16).write_volatile(id);
            }
            self.tail = self.tail.wrapping_add(1);
        }

        fn show(&self) {
            // SAFETY: the tail is an aligned half word of the ring.
            let tail = unsafe { &*((self.memory.at as u64 + 14) as *const AtomicU16) };
            tail.store(self.tail, Ordering::Release);
        }
    }

    pub fn serve(listener: TcpListener, flags: u32) -> (f64, f64) {
        let ring = Ring::with(1024, flags);
        let mut buffers = Buffers::new(&ring);
        let accept = Sqe::new(Op::ACCEPT, name(ACCEPT, 0, 0)).on(&listener);
        let accept = accept.ioprio(MULTISHOT_ACCEPT);
        let recv = |fd: RawFd| {
            let recv = Sqe::new(Op::RECV, name(RECV, 0, fd)).fd(fd);
            recv.ioprio(MULTISHOT_RECV).select(GROUP)
        };
        let mut meter = Meter::new();
        ring.push(accept);
        loop {
            must(
                ring.enter(ring.unsubmitted(), 1, enter::GETEVENTS),
                "io_uring_enter",
            );
            while let Some(end) = ring.peek() {
                let fd = end.user_data as u32 as RawFd;
                match end.user_data >> 56 {
                    ACCEPT => {
                        let fd = must(u32::try_from(end.res), "accept") as RawFd;
                        // SAFETY: only the ring has the descriptor.
                        let stream =
                            std::mem::ManuallyDrop::new(unsafe { TcpStream::from_raw_fd(fd) });
                        must(stream.set_nodelay(true), "TCP_NODELAY");
                        ring.push(recv(fd));
                        if !end.has_more() {
                            ring.push(accept);
                        }
                    }
                    RECV if end.res > 0 => {
                        let id = end.buffer().expect("data is in a buffer");
                        let send = Sqe::new(Op::SEND, name(SEND, id, fd)).fd(fd);
                        ring.push(send.at(buffers.at(id), end.res as u32));
                        if !end.has_more() {
                            ring.push(recv(fd));
                        }
                    }
                    RECV if end.res == -ENOBUFS || end.res == -EAGAIN => ring.push(recv(fd)),
                    RECV => {
                        let is_over = end.res == 0 || end.res == -ECONNRESET;
                        expect(is_over, true, &format!("recv: {}", end.res));
                        ring.push(Sqe::new(Op::CLOSE, name(CLOSE, 0, 0)).fd(fd));
                    }
                    SEND => {
                        buffers.give((end.user_data >> 32) as u16);
                        if let Some(measured) = meter.count() {
                            return measured;
                        }
                    }
                    _ => expect(end.res, 0, "close"),
                }
            }
            buffers.show();
        }
    }
}

fn main() {
    let mut report = bench::report();
    let servers: [(&str, Serve); 3] = [
        ("epoll", epoll::serve),
        ("ring", |listener| ring::serve(listener, 0)),
        ("ring_deferred", |listener| {
            ring::serve(listener, setup::SINGLE_ISSUER | setup::DEFER_TASKRUN)
        }),
    ];
    let loads = [
        ("1", Load::Lasting(1)),
        ("64", Load::Lasting(64)),
        ("new", Load::Fleeting),
    ];
    for (load_name, load) in loads {
        for (network, (server_name, server)) in (1..).zip(servers) {
            let (rate, cost) = under(load, server, network);
            let name = format!("server_{server_name}_{load_name}");
            report(&format!("{name}_rate"), rate, "answers/s");
            report(&format!("{name}_cpu"), cost, "ns");
        }
    }
}
