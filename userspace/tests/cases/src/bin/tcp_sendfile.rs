//! `sendfile` of a 4 MiB tmpfs file into a TCP socket, and `splice` from a
//! pipe into one, with the receiver checking every byte.

use std::fs::File;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd};
use std::thread::{self, JoinHandle};

use cases::net::{must, pattern};
use cases::{fail, sys};

const SIZE: usize = 4 << 20;
const PATH: &str = "/tmp/tcp_sendfile";
const SPLICE_F_MOVE: u32 = 1;
const SPLICE_F_MORE: u32 = 4;

extern "C" {
    fn sendfile(out_fd: i32, in_fd: i32, offset: *mut i64, count: usize) -> isize;
    fn splice(
        fd_in: i32,
        off_in: *mut i64,
        fd_out: i32,
        off_out: *mut i64,
        len: usize,
        flags: u32,
    ) -> isize;
}

fn main() {
    from_file();
    from_pipe();
}

/// A connection whose far end a thread reads to the end and compares with
/// `expected`.
fn checked_connection(expected: Vec<u8>, what: &'static str) -> (TcpStream, JoinHandle<()>) {
    let listener = must(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)), "bind");
    let addr = must(listener.local_addr(), "getsockname");
    let receiver = thread::spawn(move || {
        let (mut stream, _) = must(listener.accept(), "accept");
        let mut got = Vec::with_capacity(SIZE);
        must(stream.read_to_end(&mut got), "read to EOF");
        if got.len() != expected.len() {
            fail(format!(
                "{what}: received {} bytes, expected {}",
                got.len(),
                expected.len()
            ));
        }
        if let Some(at) = (0..got.len()).find(|&i| got[i] != expected[i]) {
            fail(format!(
                "{what}: byte {at} is {:#04x}, expected {:#04x}",
                got[at], expected[at]
            ));
        }
    });
    (must(TcpStream::connect(addr), "connect"), receiver)
}

fn from_file() {
    let data = pattern(1, SIZE);
    must(std::fs::write(PATH, &data), "writing the file");
    let file = must(File::open(PATH), "opening the file");
    let (socket, receiver) = checked_connection(data, "sendfile");
    let mut sent = 0;
    while sent < SIZE {
        // SAFETY: plain call; a null offset uses and moves the file's.
        let n = unsafe {
            sendfile(
                socket.as_raw_fd(),
                file.as_raw_fd(),
                std::ptr::null_mut(),
                SIZE - sent,
            )
        };
        if n <= 0 {
            fail(format!(
                "sendfile returned {n} after {sent} of {SIZE} bytes: {}",
                std::io::Error::last_os_error()
            ));
        }
        sent += n as usize;
    }
    drop(socket);
    receiver
        .join()
        .unwrap_or_else(|_| fail("the receiving thread panicked"));
    let _ = std::fs::remove_file(PATH);
}

fn from_pipe() {
    let data = pattern(2, SIZE);
    let (read_end, write_end) = sys::pipe_pair();
    let writer = {
        let data = data.clone();
        thread::spawn(move || {
            // SAFETY: the thread owns the write end from here on.
            let mut pipe = unsafe { File::from_raw_fd(write_end) };
            must(pipe.write_all(&data), "writing the pipe");
        })
    };
    let (socket, receiver) = checked_connection(data, "splice");
    let mut moved = 0;
    loop {
        // SAFETY: plain call; neither end takes an offset.
        let n = unsafe {
            splice(
                read_end,
                std::ptr::null_mut(),
                socket.as_raw_fd(),
                std::ptr::null_mut(),
                64 << 10,
                SPLICE_F_MOVE | SPLICE_F_MORE,
            )
        };
        match n {
            0 => break,
            n if n > 0 => moved += n as usize,
            _ => fail(format!(
                "splice returned {n} after {moved} of {SIZE} bytes: {}",
                std::io::Error::last_os_error()
            )),
        }
    }
    if moved != SIZE {
        fail(format!("splice moved {moved} bytes, expected {SIZE}"));
    }
    drop(socket);
    // SAFETY: closes a descriptor this test owns.
    unsafe { sys::close(read_end) };
    writer
        .join()
        .unwrap_or_else(|_| fail("the writing thread panicked"));
    receiver
        .join()
        .unwrap_or_else(|_| fail("the receiving thread panicked"));
}
