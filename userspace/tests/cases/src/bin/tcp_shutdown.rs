//! TCP half-close: a client that shuts down its writing side still reads the
//! server's reply, a read after `SHUT_RD` returns 0, a send after `SHUT_WR`
//! fails with `EPIPE`, and an unconnected socket cannot shut down.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::thread;

use cases::fail;
use cases::net::*;

fn main() {
    half_close();
    read_after_shut_rd();
    send_after_shut_wr();
    unconnected();
}

fn pair() -> (TcpStream, TcpStream) {
    let listener = must(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)), "bind");
    let addr = must(listener.local_addr(), "getsockname");
    let client = must(TcpStream::connect(addr), "connect");
    let (server, _) = must(listener.accept(), "accept");
    (client, server)
}

/// The client writes and shuts down its writing side; the server reads to
/// the end of the stream, then replies, and the client reads the reply and
/// then the end of the stream.
fn half_close() {
    let (mut client, mut server) = pair();
    let server = thread::spawn(move || {
        let mut request = Vec::new();
        must(server.read_to_end(&mut request), "server: read to EOF");
        if request != b"request" {
            fail(format!(
                "the server read {request:?} before EOF, expected \"request\""
            ));
        }
        must(
            server.write_all(b"reply"),
            "server: write after the client's SHUT_WR",
        );
    });
    must(client.write_all(b"request"), "client: write");
    must(shutdown(&client, SHUT_WR), "shutdown(SHUT_WR)");
    let mut reply = Vec::new();
    must(
        client.read_to_end(&mut reply),
        "client: read the reply to EOF",
    );
    if reply != b"reply" {
        fail(format!(
            "the client read {reply:?} after its SHUT_WR, expected \"reply\""
        ));
    }
    server
        .join()
        .unwrap_or_else(|_| fail("the server thread panicked"));
}

fn read_after_shut_rd() {
    let (mut client, _server) = pair();
    must(shutdown(&client, SHUT_RD), "shutdown(SHUT_RD)");
    let mut buf = [0u8; 16];
    match client.read(&mut buf) {
        Ok(0) => {}
        other => fail(format!(
            "a read after SHUT_RD gave {other:?}, expected Ok(0)"
        )),
    }
}

fn send_after_shut_wr() {
    let (client, _server) = pair();
    must(shutdown(&client, SHUT_WR), "shutdown(SHUT_WR)");
    must_fail(
        send(&client, b"x", MSG_NOSIGNAL),
        EPIPE,
        "send with MSG_NOSIGNAL after SHUT_WR",
    );
}

fn unconnected() {
    let socket = must(socket(AF_INET, SOCK_STREAM), "socket");
    must_fail(
        shutdown(&socket, SHUT_WR),
        ENOTCONN,
        "shutdown of an unconnected socket",
    );
}
