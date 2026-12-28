//! TCP half-close: a client that shuts down its writing side still reads the
//! server's reply, a read after `SHUT_RD` returns 0, a send after `SHUT_WR`
//! fails with `EPIPE`, data that comes after both resets the connection, and an
//! unconnected socket cannot shut down.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::thread;

use cases::fail;
use cases::net::*;

const ECONNRESET: i32 = 104;

fn main() {
    half_close();
    read_after_shut_rd();
    send_after_shut_wr();
    data_after_both();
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

/// Nobody will read what the peer still sends, which hears of it, and so does
/// the program that shut the socket. One that only shut its reading side goes on
/// to send.
fn data_after_both() {
    let (mut client, mut server) = pair();
    must(shutdown(&server, SHUT_RD), "shutdown(SHUT_RD)");
    must(client.write_all(b"unread"), "client: write to one way");
    must(server.write_all(b"reply"), "server: write after SHUT_RD");
    let mut reply = [0; 5];
    must(client.read_exact(&mut reply), "client: read the reply");

    let (mut client, mut server) = pair();
    must(shutdown(&server, SHUT_RDWR), "shutdown(SHUT_RDWR)");
    let mut buf = [0; 8];
    for socket in [&mut client, &mut server] {
        let read = must(socket.read(&mut buf), "read after SHUT_RDWR");
        if read != 0 {
            fail(format!("{read} bytes after SHUT_RDWR"));
        }
    }
    must(client.write_all(b"more"), "client: write to neither way");
    let events = must(poll_one(&server, 0, 5000), "poll the server");
    if events & POLLERR == 0 {
        fail(format!("data after SHUT_RDWR gave the events {events:#x}"));
    }
    must_fail(server.read(&mut buf), ECONNRESET, "server: read");
    must_fail(send(&client, b"x", MSG_NOSIGNAL), EPIPE, "client: send");
}

fn unconnected() {
    let socket = must(socket(AF_INET, SOCK_STREAM), "socket");
    must_fail(
        shutdown(&socket, SHUT_WR),
        ENOTCONN,
        "shutdown of an unconnected socket",
    );
}
