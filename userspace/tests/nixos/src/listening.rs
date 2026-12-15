//! `listening <port> <file>` waits until a server on `port` of 127.0.0.1
//! answers an HTTP request, and writes to `file` the milliseconds that had
//! passed since the kernel started its clock.

use std::ffi::{c_int, c_long};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

const CLOCK_MONOTONIC: c_int = 1;
const POLL: Duration = Duration::from_millis(1);

#[repr(C)]
struct Timespec {
    seconds: i64,
    nanoseconds: c_long,
}

extern "C" {
    fn clock_gettime(clock: c_int, time: *mut Timespec) -> c_int;
}

fn uptime() -> Duration {
    let mut time = Timespec {
        seconds: 0,
        nanoseconds: 0,
    };
    // SAFETY: `time` is a `struct timespec` the kernel writes.
    unsafe { clock_gettime(CLOCK_MONOTONIC, &mut time) };
    Duration::new(time.seconds as u64, time.nanoseconds as u32)
}

fn answers(port: u16) -> std::io::Result<bool> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.write_all(b"GET / HTTP/1.0\r\n\r\n")?;
    let mut head = [0; 5];
    stream.read_exact(&mut head)?;
    Ok(&head == b"HTTP/")
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let (Some(Ok(port)), Some(file)) = (args.next().map(|port| port.parse()), args.next()) else {
        eprintln!("usage: listening <port> <file>");
        return ExitCode::from(2);
    };
    while !answers(port).unwrap_or(false) {
        thread::sleep(POLL);
    }
    let ms = uptime().as_millis();
    match std::fs::write(&file, format!("{ms}\n")) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("listening: {file}: {err}");
            ExitCode::FAILURE
        }
    }
}
