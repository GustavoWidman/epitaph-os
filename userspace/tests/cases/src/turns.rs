//! A program that serves its connections with a queue of Epitaph's.

use std::{
    collections::VecDeque,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    os::fd::AsRawFd,
    time::{Duration, Instant},
};

use epitaph::{Event, Label, Names, Op, Queue};

use crate::{
    identity::{expect, must},
    net::{get_opt, set_opt, TcpInfo, IPPROTO_TCP, SOL_SOCKET, SO_LINGER, TCP_CLOSE, TCP_INFO},
    networks::eventually,
    pty::{self, FIONREAD},
};

/// `ENOSYS`, which a kernel without these calls fails them with.
pub const NO_CALL: i32 = 38;

/// A queue, what it is to do in the next turn and what it said.
pub struct Turns {
    pub queue: Queue,
    pub ops: Vec<Op>,
    /// What the ops send that is made for them.
    made: Vec<Vec<u8>>,
    events: VecDeque<Event>,
}

impl Turns {
    /// Skips the test on a kernel that has no such calls.
    pub fn new(bytes: u64) -> Turns {
        match Queue::new(bytes) {
            Ok(queue) => Turns {
                queue,
                ops: Vec::new(),
                made: Vec::new(),
                events: VecDeque::new(),
            },
            Err(epitaph::Error(NO_CALL)) if !is_epitaph() => crate::skip("only Epitaph has queues"),
            Err(error) => crate::fail(format!("a queue: {error}")),
        }
    }

    /// Does what there is to do and returns the next thing that happened, if
    /// something does within `patience`.
    pub fn next_within(&mut self, patience: Duration) -> Option<Event> {
        let until = Instant::now() + patience;
        let mut left = patience;
        while self.events.is_empty() {
            let mut events = [Event::default(); 32];
            // SAFETY: what the ops name is the caller's until they are done.
            let count = unsafe { self.queue.turn(&self.ops, &mut events, Some(left)) };
            self.ops.clear();
            self.made.clear();
            self.events.extend(&events[..must(count, "a turn")]);
            // The start of another kernel ends a turn before its time.
            left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
        }
        self.events.pop_front()
    }

    /// The next thing that happens.
    pub fn event(&mut self) -> Event {
        let event = self.next_within(Duration::from_secs(10));
        event.unwrap_or_else(|| crate::fail("nothing happens"))
    }

    /// The next thing, which is of `kind`.
    pub fn expect(&mut self, kind: u32, what: &str) -> Event {
        let event = self.event();
        if event.kind != kind {
            crate::fail(format!("{what}: {event:?} rather than a {kind}"));
        }
        event
    }

    /// Nothing more happens for a moment.
    pub fn expect_silence(&mut self, what: &str) {
        if let Some(event) = self.next_within(Duration::from_millis(30)) {
            crate::fail(format!("{what}: {event:?}"));
        }
    }

    /// Does what there is to do.
    pub fn flush(&mut self) {
        let mut events = [Event::default(); 32];
        // SAFETY: as in `next_within`.
        let count = unsafe {
            self.queue
                .turn(&self.ops, &mut events, Some(Duration::ZERO))
        };
        self.ops.clear();
        self.made.clear();
        self.events.extend(&events[..must(count, "a turn")]);
    }

    pub fn attach(&self, socket: &impl AsRawFd) -> u32 {
        must(self.queue.attach(socket.as_raw_fd()), "attach")
    }

    pub fn attach_datagrams(&self, socket: &impl AsRawFd) -> u32 {
        let handle = self.queue.attach_datagrams(socket.as_raw_fd());
        must(handle, "attach a socket of datagrams")
    }

    /// The label of the run that `event` tells of.
    pub fn label(&self, event: &Event) -> Label {
        expect(event.kind, epitaph::RUN, "a run");
        // SAFETY: as for `lent`.
        *unsafe { self.queue.label(event) }
    }

    /// Sends `data`, which is one run with this `label`.
    pub fn send_run(&mut self, handle: u32, label: &Label, data: &[u8]) {
        self.send_labeled(handle, label, data, Op::default());
    }

    /// Sends what `event` lent on to `handle`, as a run with this `label`.
    pub fn give_run(&mut self, handle: u32, label: &Label, event: &Event) {
        let lent = Op {
            code: epitaph::GIVES,
            lent: self.queue.address(event) + size_of::<Label>() as u64,
            lent_len: event.len,
            from: event.handle,
            credit: event.credit(),
            ..Op::default()
        };
        self.send_labeled(handle, label, &[], lent);
    }

    fn send_labeled(&mut self, handle: u32, label: &Label, data: &[u8], lent: Op) {
        // SAFETY: a label is integers without padding.
        let label: [u8; size_of::<Label>()] = unsafe { std::mem::transmute(*label) };
        let made = [&label, data].concat();
        self.ops.push(Op {
            code: epitaph::SEND | epitaph::LABELED | lent.code,
            handle,
            data: made.as_ptr() as u64,
            data_len: made.len() as u32,
            ..lent
        });
        self.made.push(made);
    }

    /// What `event` lends.
    pub fn lent(&self, event: &Event) -> &'static [u8] {
        // SAFETY: the tests release it after they looked.
        unsafe { self.queue.lent(event) }
    }

    pub fn names(&self, event: &Event) -> Names {
        assert_eq!(event.len as usize, size_of::<Names>());
        // SAFETY: the event lends this.
        unsafe { (self.queue.address(event) as *const Names).read_unaligned() }
    }

    /// Sends `data` in the next turn.
    pub fn send(&mut self, handle: u32, data: &'static [u8]) {
        self.ops.push(Op {
            code: epitaph::SEND,
            handle,
            data: data.as_ptr() as u64,
            data_len: data.len() as u32,
            ..Op::default()
        });
    }

    /// Sends what `event` lent on to `handle`.
    pub fn give(&mut self, handle: u32, event: &Event) {
        self.ops.push(Op {
            code: epitaph::SEND | epitaph::GIVES,
            handle,
            lent: self.queue.address(event),
            lent_len: event.len,
            from: event.handle,
            credit: event.len,
            ..Op::default()
        });
    }

    pub fn release(&mut self, event: &Event) {
        self.ops.push(Op {
            code: epitaph::RELEASE,
            lent: self.queue.address(event),
            from: event.handle,
            credit: event.credit(),
            ..Op::default()
        });
    }

    pub fn tell(&mut self, code: u32, handle: u32) {
        self.ops.push(Op {
            code,
            handle,
            ..Op::default()
        });
    }

    /// Reads `handle` to the end of its stream.
    pub fn read_to_end(&mut self, handle: u32) -> Vec<u8> {
        self.read_to(epitaph::END, handle).0
    }

    /// Reads `handle` until it fails, and returns with what.
    pub fn read_to_error(&mut self, handle: u32) -> (Vec<u8>, u32) {
        self.read_to(epitaph::ERROR, handle)
    }

    fn read_to(&mut self, last: u32, handle: u32) -> (Vec<u8>, u32) {
        let mut all = Vec::new();
        loop {
            let event = self.event();
            match event.kind {
                _ if event.handle != handle => crate::fail(format!("of another: {event:?}")),
                epitaph::DATA => {
                    all.extend_from_slice(self.lent(&event));
                    self.release(&event);
                }
                kind if kind == last => return (all, event.value),
                _ => crate::fail(format!("reading: {event:?}")),
            }
        }
    }
}

/// Whether the kernel is Epitaph.
pub fn is_epitaph() -> bool {
    let release = must(
        std::fs::read_to_string("/proc/sys/kernel/osrelease"),
        "osrelease",
    );
    release.contains("epitaph")
}

/// Two ends of a connection through `address`, which is one of this network.
pub fn pair(address: &str) -> (TcpStream, TcpStream) {
    let listener = must(TcpListener::bind((address, 0)), "listen");
    let address: SocketAddr = must(listener.local_addr(), "address");
    let near = must(TcpStream::connect(address), "connect");
    let (far, _) = must(listener.accept(), "accept");
    (near, far)
}

/// `len` bytes that are different everywhere, for tests that keep them.
pub fn noise(len: usize, seed: u64) -> &'static [u8] {
    let mut state = seed | 1;
    let mut bytes = Vec::with_capacity(len + 8);
    while bytes.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        bytes.extend_from_slice(&state.to_le_bytes());
    }
    bytes.truncate(len);
    bytes.leak()
}

/// Reads `socket` to the end, `step` bytes at a time.
pub fn read_all(mut socket: TcpStream, step: usize) -> Vec<u8> {
    let (mut all, mut part) = (Vec::new(), vec![0; step]);
    loop {
        match must(socket.read(&mut part), "read") {
            0 => return all,
            count => all.extend_from_slice(&part[..count]),
        }
    }
}

/// Closes `socket` with a reset.
pub fn reset(socket: TcpStream) {
    let at_once = [1i32, 0];
    let option = set_opt(&socket, SOL_SOCKET, SO_LINGER, &at_once);
    must(option, "SO_LINGER");
}

/// Resets the connection of `near` from its other end once `unread` bytes wait
/// at `near`, and waits until the reset is there too.
pub fn reset_behind(near: &TcpStream, other: TcpStream, unread: usize) {
    eventually("all bytes are there", || {
        must(pty::get(near.as_raw_fd(), FIONREAD), "FIONREAD") as usize == unread
    });
    reset(other);
    eventually("the reset is there", || {
        let info: TcpInfo = must(get_opt(near, IPPROTO_TCP, TCP_INFO), "TCP_INFO");
        info.state == TCP_CLOSE
    });
}

/// Writes all of `data` to `socket` and ends the stream.
pub fn write_all(mut socket: TcpStream, data: &[u8]) {
    must(socket.write_all(data), "write");
}
