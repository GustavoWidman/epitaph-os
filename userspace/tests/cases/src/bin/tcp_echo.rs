//! A TCP echo server with a thread per connection and 32 client threads,
//! each sending 64 messages of 1 byte to 64 KiB and checking every byte that
//! comes back; over 127.0.0.1, then over ::1.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::thread;

use cases::fail;
use cases::net::{must, pattern};

const CLIENTS: usize = 32;
const MESSAGES: usize = 64;
const MAX_MESSAGE: usize = 64 << 10;

fn main() {
    echo(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    echo(SocketAddr::from((Ipv6Addr::LOCALHOST, 0)));
}

/// The length of message `round` of `client`: powers of two from 1 byte to
/// 64 KiB, less a few bytes that differ by client.
fn length(client: usize, round: usize) -> usize {
    let size = 1usize << (round % 17);
    size.saturating_sub(client % 7).clamp(1, MAX_MESSAGE)
}

fn echo(bind: SocketAddr) {
    let listener = must(TcpListener::bind(bind), &format!("bind to {bind}"));
    let addr = must(listener.local_addr(), "getsockname");
    let server = thread::spawn(move || {
        let mut connections = Vec::new();
        for _ in 0..CLIENTS {
            let (stream, _) = must(listener.accept(), &format!("accept on {addr}"));
            connections.push(thread::spawn(move || serve(stream)));
        }
        for connection in connections {
            connection
                .join()
                .unwrap_or_else(|_| fail("a server thread panicked"));
        }
    });
    let clients: Vec<_> = (0..CLIENTS)
        .map(|client| thread::spawn(move || run_client(addr, client)))
        .collect();
    for client in clients {
        client
            .join()
            .unwrap_or_else(|_| fail("a client thread panicked"));
    }
    server
        .join()
        .unwrap_or_else(|_| fail("the server thread panicked"));
}

/// Reads messages framed by a little-endian `u32` length and writes back
/// each payload once all of it is in, until the client closes.
fn serve(mut stream: TcpStream) {
    let mut payload = vec![0u8; MAX_MESSAGE];
    loop {
        let mut header = [0u8; 4];
        match stream.read(&mut header[..1]) {
            Ok(0) => return,
            Ok(_) => {}
            Err(err) => fail(format!("server: reading a header: {err}")),
        }
        must(
            stream.read_exact(&mut header[1..]),
            "server: reading a header",
        );
        let len = u32::from_le_bytes(header) as usize;
        if len > MAX_MESSAGE {
            fail(format!(
                "server: a header says {len} bytes, at most {MAX_MESSAGE} were sent"
            ));
        }
        must(
            stream.read_exact(&mut payload[..len]),
            "server: reading a message",
        );
        must(
            stream.write_all(&payload[..len]),
            "server: echoing a message",
        );
    }
}

fn run_client(addr: SocketAddr, client: usize) {
    let mut stream = must(
        TcpStream::connect(addr),
        &format!("client {client}: connect to {addr}"),
    );
    let mut echo = vec![0u8; MAX_MESSAGE];
    for round in 0..MESSAGES {
        let len = length(client, round);
        let message = pattern((client * MESSAGES + round) as u64, len);
        // One write for the header and the message: two small writes in a
        // row would wait for the server's delayed acknowledgement.
        let mut framed = (len as u32).to_le_bytes().to_vec();
        framed.extend_from_slice(&message);
        must(stream.write_all(&framed), "client: writing a message");
        must(
            stream.read_exact(&mut echo[..len]),
            "client: reading an echo",
        );
        if let Some(at) = (0..len).find(|&i| echo[i] != message[i]) {
            fail(format!(
                "{addr}: client {client} message {round} of {len} bytes came back with byte {at} {:#04x}, expected {:#04x}",
                echo[at], message[at]
            ));
        }
    }
    must(
        stream.shutdown(std::net::Shutdown::Write),
        "client: shutdown",
    );
    let mut rest = Vec::new();
    must(stream.read_to_end(&mut rest), "client: reading to the end");
    if !rest.is_empty() {
        fail(format!(
            "{addr}: client {client} got {} bytes after its last echo",
            rest.len()
        ));
    }
}
