//! 256 MiB from one thread to another over 127.0.0.1 in 64 KiB writes, with
//! the byte count and a Fletcher sum of the stream compared on both sides.
//! Prints the throughput.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::thread;
use std::time::Instant;

use cases::fail;
use cases::net::{must, Fletcher};

const TOTAL: usize = 256 << 20;
const CHUNK: usize = 64 << 10;

fn main() {
    let listener = must(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)), "bind");
    let addr = must(listener.local_addr(), "getsockname");
    let start = Instant::now();
    let sender = thread::spawn(move || {
        let mut stream = must(TcpStream::connect(addr), "connect");
        let mut chunk: Vec<u8> = (0..CHUNK).map(|i| (i * 31 % 251) as u8).collect();
        let mut sum = Fletcher::default();
        for n in 0..TOTAL / CHUNK {
            // Each chunk differs from the one before in its first word.
            chunk[..8].copy_from_slice(&(n as u64).to_le_bytes());
            sum.update(&chunk);
            must(stream.write_all(&chunk), "write");
        }
        sum
    });
    let (mut stream, _) = must(listener.accept(), "accept");
    let mut buf = vec![0u8; CHUNK];
    let mut sum = Fletcher::default();
    let mut received = 0usize;
    let mut pending = 0usize;
    loop {
        let n = must(stream.read(&mut buf[pending..]), "read");
        if n == 0 {
            break;
        }
        received += n;
        pending += n;
        let whole = pending / 8 * 8;
        sum.update(&buf[..whole]);
        buf.copy_within(whole..pending, 0);
        pending -= whole;
    }
    let elapsed = start.elapsed();
    let sent = sender
        .join()
        .unwrap_or_else(|_| fail("the sending thread panicked"));
    if received != TOTAL || pending != 0 {
        fail(format!("received {received} bytes, expected {TOTAL}"));
    }
    if sum != sent {
        fail(format!(
            "the receiver's sum is {sum:x?}, the sender's {sent:x?}"
        ));
    }
    eprintln!(
        "{} MiB in {:.0} ms: {:.0} MiB/s",
        TOTAL >> 20,
        elapsed.as_secs_f64() * 1e3,
        TOTAL as f64 / (1 << 20) as f64 / elapsed.as_secs_f64()
    );
}
