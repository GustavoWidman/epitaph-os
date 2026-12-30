//! A program that sends back what it gets, with a queue, and those that ask it.

use std::collections::HashMap;
use std::io::{PipeReader, PipeWriter, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use cases::identity::{expect, must};
use cases::sys::{self, Pid};
use disk::objects::new_pipe;
use disk::together::{around, Words, Worker};
use disk::written::Rng;
use epitaph::{
    Event, Op, Queue, ACCEPTED, BEHIND, CLOSE, DATA, END, ERROR, GIVES, READY, RELEASE, ROOM, SEND,
    WAKE, WOKEN,
};

use super::listen;

pub struct Service {
    server: Pid,
    clients: Vec<Worker>,
    /// What is written there ends the server.
    stop: (PipeReader, PipeWriter),
}

impl Service {
    /// Two threads that take turns, and questions that come in one piece, as
    /// two pieces of one connection could go to different threads.
    pub fn short(words: &mut Words) -> Self {
        Self::new(words, 2, ["asks for little"; 6], 1000)
    }

    /// One thread, and questions that are longer than what a connection has
    /// room for.
    pub fn long(words: &mut Words) -> Self {
        Self::new(words, 1, ["asks for a lot"; 3], 300_000)
    }

    fn new<const N: usize>(
        words: &mut Words,
        threads: usize,
        names: [&'static str; N],
        most: usize,
    ) -> Self {
        let (listener, address) = listen();
        let stop = new_pipe();
        let server = sys::spawn(|| {
            let queue = must(Queue::new(16 << 20), "a queue");
            must(queue.attach(listener.as_raw_fd()), "attach");
            must(queue.watch(stop.0.as_raw_fd()), "WATCH");
            let is_over = AtomicBool::new(false);
            thread::scope(|scope| {
                for _ in 0..threads {
                    scope.spawn(|| serve(&queue, &is_over));
                }
            });
            0
        });
        let clients = names.into_iter().enumerate().map(|(at, name)| {
            let mut rng = Rng(at as u64 + 1);
            let mut stream = connect(address);
            let mut count = 0u64;
            Worker::new(name, words, move || {
                count += 1;
                if count.is_multiple_of(50) {
                    stream = connect(address);
                }
                let len = 8 + rng.below(most);
                let mut bytes = rng.bytes(len);
                bytes[..8].copy_from_slice(&count.to_ne_bytes());
                around(&stream, &bytes, name);
            })
        });
        Self {
            server,
            clients: clients.collect(),
            stop,
        }
    }

    pub fn look(&mut self) {
        self.clients.iter_mut().for_each(Worker::look);
    }

    pub fn end(mut self) {
        self.clients.into_iter().for_each(Worker::end);
        must(self.stop.1.write_all(b"."), "a write to a pipe");
        expect(sys::wait(self.server), 0, "how a server ended");
    }
}

fn connect(address: SocketAddr) -> TcpStream {
    must(TcpStream::connect(address), "connect")
}

/// Sends back what comes until a file is ready, of which one thread hears. That
/// one wakes the next.
fn serve(queue: &Queue, is_over: &AtomicBool) {
    let mut ops = Vec::new();
    let mut events = [Event::default(); 64];
    // What waits until connections that are behind have room.
    let mut later: HashMap<u32, Vec<Op>> = HashMap::new();
    while !is_over.load(Ordering::SeqCst) {
        // SAFETY: the ops name only what was lent, each once.
        let count = must(unsafe { queue.turn(&ops, &mut events, None) }, "a turn");
        ops.clear();
        for event in &events[..count] {
            let handle = event.handle;
            let lent = Op {
                handle,
                lent: queue.address(event),
                from: handle,
                credit: event.len,
                ..Op::default()
            };
            let op = match event.kind {
                DATA => Op {
                    code: SEND | GIVES,
                    lent_len: event.len,
                    ..lent
                },
                ACCEPTED => Op {
                    code: RELEASE,
                    ..lent
                },
                END | ERROR => {
                    // Sending to one that failed only gives the memory back.
                    ops.extend(later.remove(&handle).unwrap_or_default());
                    Op {
                        code: CLOSE,
                        handle,
                        ..Op::default()
                    }
                }
                BEHIND => {
                    later.entry(handle).or_default();
                    continue;
                }
                ROOM => {
                    ops.extend(later.remove(&handle).unwrap_or_default());
                    continue;
                }
                READY | WOKEN => {
                    is_over.store(true, Ordering::SeqCst);
                    continue;
                }
                kind => cases::fail(format!("{kind} rather than what a server expects")),
            };
            later.get_mut(&handle).unwrap_or(&mut ops).push(op);
        }
    }
    let wake = Op {
        code: WAKE,
        ..Op::default()
    };
    // SAFETY: it names no memory.
    must(unsafe { queue.turn(&[wake], &mut [], None) }, "a WAKE");
}
