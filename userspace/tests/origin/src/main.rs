//! `origin ADDRESS [THREADS]`: the web server behind a proxy that is
//! measured. `GET /bytes/<n>` gets `n` bytes and any other path none, over
//! connections that stay open. It does next to nothing for a request, so that
//! one CPU of it feeds a proxy on another.

use std::collections::HashMap;
use std::env;
use std::io::{self, ErrorKind, IoSlice, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex};
use std::thread;

use cases::ev::{epoll_add, epoll_create1, epoll_events, EPOLLET, EPOLLIN, EPOLLOUT, EPOLLRDHUP};
use cases::identity::must;

/// The longest body.
const MOST: usize = 16 << 20;
/// The longest request, or many short ones at once.
const REQUEST: usize = 16 << 10;

fn main() {
    let mut args = env::args().skip(1);
    let address = args.next().expect("the address to listen on");
    let threads = args
        .next()
        .map_or(1, |count| count.parse().expect("a number of threads"));
    let listener = must(TcpListener::bind(&address), &address);
    let body = Arc::new(body());
    let threads: Vec<_> = (0..threads).map(|_| Worker::start(&body)).collect();
    for worker in threads.iter().cycle() {
        // A client that is gone before its turn is no reason to stop.
        if let Ok((stream, _)) = listener.accept() {
            worker.take(stream);
        }
    }
}

/// Eight bytes that count up, over and over, so that a part of a body that is
/// missing, twice there or elsewhere changes its checksum.
fn body() -> Vec<u8> {
    (0..(MOST / 8) as u64).flat_map(u64::to_le_bytes).collect()
}

/// A thread with the connections it serves.
struct Worker {
    epoll: i32,
    /// Accepted, and not seen by the thread yet.
    fresh: Arc<Mutex<HashMap<u64, Connection>>>,
}

impl Worker {
    fn start(body: &Arc<Vec<u8>>) -> Self {
        // SAFETY: plain call.
        let epoll = unsafe { epoll_create1(0) };
        assert!(epoll >= 0, "epoll_create1: {}", io::Error::last_os_error());
        let fresh = Arc::new(Mutex::new(HashMap::new()));
        let (body, waiting) = (body.clone(), fresh.clone());
        thread::spawn(move || serve(epoll, &waiting, &body));
        Self { epoll, fresh }
    }

    fn take(&self, stream: TcpStream) {
        must(stream.set_nonblocking(true), "O_NONBLOCK");
        must(stream.set_nodelay(true), "TCP_NODELAY");
        let fd = stream.as_raw_fd();
        let connection = Connection::new(stream);
        let mut fresh = self.fresh.lock().expect("no thread panics");
        fresh.insert(fd as u64, connection);
        drop(fresh);
        epoll_add(
            self.epoll,
            fd,
            EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET,
            fd as u64,
        );
    }
}

fn serve(epoll: i32, fresh: &Mutex<HashMap<u64, Connection>>, body: &[u8]) {
    let mut open = HashMap::new();
    loop {
        for (events, fd) in epoll_events(epoll, -1) {
            if !open.contains_key(&fd) {
                let found = fresh.lock().expect("no thread panics").remove(&fd);
                open.extend(found.map(|connection| (fd, connection)));
            }
            // Closing the descriptor takes it out of the epoll.
            if let Some(connection) = open.get_mut(&fd) {
                if !connection.advance(events, body).unwrap_or(false) {
                    open.remove(&fd);
                }
            }
        }
    }
}

struct Connection {
    stream: TcpStream,
    /// What has come of requests that are not answered.
    input: Box<[u8]>,
    filled: usize,
    /// What is left to send of the answer's head, and how much of the body.
    head: Vec<u8>,
    length: usize,
    sent: usize,
}

impl Connection {
    fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            input: vec![0; REQUEST].into(),
            filled: 0,
            head: Vec::with_capacity(128),
            length: 0,
            sent: 0,
        }
    }

    /// Answers what there is to answer until the socket has no more to read
    /// or no room. Whether the connection is still of use.
    fn advance(&mut self, events: u32, body: &[u8]) -> io::Result<bool> {
        // A read that leaves room took all there was. What comes later is
        // another event, but an end that came with this one is not.
        let ended = events & EPOLLRDHUP != 0;
        let mut empty = false;
        loop {
            if !self.flush(body)? {
                return Ok(true);
            }
            if self.answer_next()? {
                continue;
            }
            if empty && !ended {
                return Ok(true);
            }
            match self.stream.read(&mut self.input[self.filled..]) {
                Ok(0) => return Ok(false),
                Ok(count) => {
                    self.filled += count;
                    empty = self.filled < self.input.len();
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => return Ok(true),
                Err(err) => return Err(err),
            }
        }
    }

    /// Whether all of the answer is sent.
    fn flush(&mut self, body: &[u8]) -> io::Result<bool> {
        let whole = self.head.len() + self.length;
        while self.sent < whole {
            let head = &self.head[self.sent.min(self.head.len())..];
            let body = &body[self.sent.saturating_sub(self.head.len())..self.length];
            match self
                .stream
                .write_vectored(&[IoSlice::new(head), IoSlice::new(body)])
            {
                Ok(count) => self.sent += count,
                Err(err) if err.kind() == ErrorKind::WouldBlock => return Ok(false),
                Err(err) => return Err(err),
            }
        }
        Ok(true)
    }

    /// Takes the next request out of the input and prepares its answer.
    /// Whether there was one.
    fn answer_next(&mut self) -> io::Result<bool> {
        let input = &self.input[..self.filled];
        let Some(end) = input.windows(4).position(|four| four == b"\r\n\r\n") else {
            let room = self.filled < self.input.len();
            return room.then_some(false).ok_or(ErrorKind::InvalidData.into());
        };
        self.length = asked_for(input);
        self.sent = 0;
        self.head.clear();
        write!(
            self.head,
            "HTTP/1.1 200 OK\r\ncontent-type: application/octet-stream\r\ncontent-length: {}\r\n\r\n",
            self.length
        )?;
        self.input.copy_within(end + 4..self.filled, 0);
        self.filled -= end + 4;
        Ok(true)
    }
}

/// How many bytes a request line `GET /bytes/<n> HTTP/1.1` asks for.
fn asked_for(request: &[u8]) -> usize {
    let line = request
        .split(|&byte| byte == b'\r')
        .next()
        .unwrap_or_default();
    std::str::from_utf8(line)
        .ok()
        .and_then(|line| {
            line.strip_prefix("GET /bytes/")?
                .split(' ')
                .next()?
                .parse()
                .ok()
        })
        .map_or(0, |length: usize| length.min(MOST))
}
