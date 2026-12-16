//! Several threads take turns at one queue, with room for events and without,
//! and wait for as long as it takes. Each byte is lent once, every stream ends
//! once, and who hears of the last wakes the others.

use std::{
    io::Write,
    net::{TcpListener, TcpStream},
    sync::atomic::{AtomicU64, AtomicUsize, Ordering::SeqCst},
    thread,
};

use cases::{
    fail,
    identity::must,
    turns::{noise, Turns},
};
use epitaph::*;

epitaph::native!();

const WORKERS: usize = 4;
const WRITERS: usize = 8;
const STREAMS: usize = 12;
const LENGTH: usize = 300_000;

fn main() {
    let turns = Turns::new(2 << 20);
    let listener = must(TcpListener::bind("127.0.0.1:0"), "listen");
    let address = must(listener.local_addr(), "address");
    turns.attach(&listener);
    let data = noise(LENGTH, 3);
    let (count, sum, ended) = (AtomicU64::new(0), AtomicU64::new(0), AtomicUsize::new(0));
    let queue = &turns.queue;
    let wake = Op {
        code: WAKE,
        ..Op::default()
    };
    thread::scope(|scope| {
        for writer in 0..WRITERS {
            scope.spawn(move || {
                for stream in 0..STREAMS {
                    let mut socket = must(TcpStream::connect(address), "connect");
                    for part in data.chunks(100 + 7919 * (writer * stream % 13)) {
                        must(socket.write_all(part), "write");
                    }
                }
            });
        }
        for worker in 0..WORKERS {
            let (count, sum, ended) = (&count, &sum, &ended);
            scope.spawn(move || {
                let mut ops: Vec<Op> = Vec::new();
                let mut events = [Event::default(); 64];
                while ended.load(SeqCst) < WRITERS * STREAMS {
                    // One of them asks for events in a turn of its own.
                    if worker == 0 && !ops.is_empty() {
                        // SAFETY: nobody looks at what the ops give back.
                        must(unsafe { queue.turn(&ops, &mut [], None) }, "a turn");
                        ops.clear();
                    }
                    // SAFETY: as above.
                    let turn = unsafe { queue.turn(&ops, &mut events, None) };
                    let got = must(turn, "a turn");
                    ops.clear();
                    for event in &events[..got] {
                        match event.kind {
                            DATA => {
                                // SAFETY: it is released in the next turn.
                                let bytes = unsafe { queue.lent(event) };
                                let total: u64 = bytes.iter().map(|&byte| u64::from(byte)).sum();
                                count.fetch_add(bytes.len() as u64, SeqCst);
                                sum.fetch_add(total, SeqCst);
                            }
                            ACCEPTED => {}
                            WOKEN => continue,
                            END => {
                                ops.push(Op {
                                    code: CLOSE,
                                    handle: event.handle,
                                    ..Op::default()
                                });
                                ended.fetch_add(1, SeqCst);
                                continue;
                            }
                            _ => fail(format!("an event: {event:?}")),
                        }
                        ops.push(Op {
                            code: RELEASE,
                            lent: queue.address(event),
                            from: event.handle,
                            credit: event.len,
                            ..Op::default()
                        });
                    }
                }
                // One of the others may wait for something to happen.
                ops.push(wake);
                // SAFETY: as above.
                must(unsafe { queue.turn(&ops, &mut [], None) }, "the last turn");
            });
        }
    });
    let one: u64 = data.iter().map(|&byte| u64::from(byte)).sum();
    let streams = (WRITERS * STREAMS) as u64;
    let (count, sum) = (count.into_inner(), sum.into_inner());
    if (count, sum) != (streams * LENGTH as u64, streams * one) {
        fail(format!(
            "{count} bytes of {}, that add up to {sum}",
            streams * LENGTH as u64
        ));
    }
}
