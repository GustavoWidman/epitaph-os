//! What a connection that the other end resets still has to say: the bytes
//! that came before, then the error, once, and then the end.

use std::{
    io::{Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    os::fd::AsRawFd,
    time::Duration,
};

use cases::{
    identity::{expect, must},
    net::{get_int, set_opt, SOL_SOCKET, SO_ERROR, SO_LINGER},
    raw::{call, Sys},
};

const EPIPE: i32 = 32;
const ECONNRESET: i32 = 104;
const MSG_WAITALL: u64 = 0x100;

fn main() {
    for address in ["127.0.0.1", "::1"] {
        for flags in [0, MSG_WAITALL] {
            after_bytes(address, flags);
        }
        after_the_end(address);
    }
}

fn pair(address: &str) -> (TcpStream, TcpStream) {
    let listener = must(TcpListener::bind((address, 0)), "listen");
    let address = must(listener.local_addr(), "address");
    let near = must(TcpStream::connect(address), "connect");
    let (far, _) = must(listener.accept(), "accept");
    (near, far)
}

/// Closes `socket` with a reset, and waits until that is there.
fn reset(socket: TcpStream) {
    let at_once = [1i32, 0];
    let option = set_opt(&socket, SOL_SOCKET, SO_LINGER, &at_once);
    must(option, "SO_LINGER");
    drop(socket);
    std::thread::sleep(Duration::from_millis(20));
}

fn after_bytes(address: &str, flags: u64) {
    let (near, mut far) = pair(address);
    must(far.write_all(b"last"), "write");
    reset(far);
    expect(
        receive(&near, flags),
        Ok(b"last".to_vec()),
        "what came before",
    );
    expect(receive(&near, flags), Err(ECONNRESET), "then the reset");
    expect(receive(&near, flags), Ok(Vec::new()), "and then the end");
}

/// Who read the end of the stream hears nothing of a reset by reading.
fn after_the_end(address: &str) {
    let (mut near, mut far) = pair(address);
    must(far.write_all(b"last"), "write");
    must(far.shutdown(Shutdown::Write), "shutdown");
    let mut all = Vec::new();
    must(near.read_to_end(&mut all), "read");
    reset(far);
    expect(receive(&near, 0), Ok(Vec::new()), "the end again");
    let error = must(get_int(&near, SOL_SOCKET, SO_ERROR), "SO_ERROR");
    expect(error, EPIPE, "a reset after the end");
}

fn receive(socket: &TcpStream, flags: u64) -> Result<Vec<u8>, i32> {
    let mut bytes = vec![0; 100];
    let args = [
        socket.as_raw_fd() as u64,
        bytes.as_mut_ptr() as u64,
        100,
        flags,
        0,
        0,
    ];
    let count = call(Sys::recvfrom, args)?;
    bytes.truncate(count as usize);
    Ok(bytes)
}
