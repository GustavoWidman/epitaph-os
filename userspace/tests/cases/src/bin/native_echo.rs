//! The echo server of `docs/native.md` gives back every byte, also to somebody
//! who reads slowly, and goes on when somebody goes away in between.

use std::{
    collections::HashMap,
    io::Write,
    net::{Shutdown, TcpListener, TcpStream},
    os::fd::AsRawFd,
    thread,
    time::Duration,
};

use cases::{
    identity::{expect, must},
    turns::{noise, read_all, reset, Turns},
};
use epitaph::{
    Event, Op, Queue, ACCEPTED, BEHIND, CLOSE, DATA, END, ERROR, GIVES, RELEASE, ROOM, SEND,
};

epitaph::native!();

fn main() {
    drop(Turns::new(1 << 20));
    let listener = must(TcpListener::bind("127.0.0.1:0"), "listen");
    let address = must(listener.local_addr(), "address");
    thread::spawn(move || serve(listener));
    let data = noise(8_000_000, 6);
    let start = || {
        let stream = must(TcpStream::connect(address), "connect");
        let other = must(stream.try_clone(), "another descriptor");
        let writer = thread::spawn(move || {
            let mut other = other;
            let _ = other.write_all(data);
            let _ = other.shutdown(Shutdown::Write);
        });
        (stream, writer)
    };
    for _ in 0..4 {
        let (gone, writer) = start();
        let (slow, other) = start();
        // Both are behind by then.
        thread::sleep(Duration::from_millis(30));
        must(gone.shutdown(Shutdown::Both), "shutdown");
        writer.join().expect("a writer");
        reset(gone);
        expect(read_all(slow, 100_000) == data, true, "what came back");
        other.join().expect("a writer");
    }
}

fn serve(listener: TcpListener) {
    let queue = must(Queue::new(16 << 20), "a queue");
    must(queue.attach(listener.as_raw_fd()), "attach");
    let mut ops = Vec::new();
    let mut events = [Event::default(); 256];
    // What waits until connections that are behind have room.
    let mut later: HashMap<u32, Vec<Op>> = HashMap::new();
    loop {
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
            if matches!(event.kind, ROOM | ERROR) {
                // Sending to one that failed only gives the memory back.
                ops.extend(later.remove(&handle).unwrap_or_default());
            }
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
                END | ERROR => Op {
                    code: CLOSE,
                    handle,
                    ..Op::default()
                },
                BEHIND => {
                    later.insert(handle, Vec::new());
                    continue;
                }
                _ => continue,
            };
            later.get_mut(&handle).unwrap_or(&mut ops).push(op);
        }
    }
}
