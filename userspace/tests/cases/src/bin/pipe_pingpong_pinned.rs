//! Two threads kept on different CPUs bounce a byte over two pipes: every
//! wakeup crosses CPUs. Each side checks every round that it runs on the
//! CPU it was pinned to and that the byte is the one it expects. Skips with
//! one CPU.

use std::ffi::c_int;
use std::thread;

use cases::{cpu, fail, sys};

const ROUNDS: usize = 2_000;

fn main() {
    let cpus = cpu::need(2);
    let (ping_read, ping_write) = sys::pipe_pair();
    let (pong_read, pong_write) = sys::pipe_pair();
    let (here, there) = (cpus[0], cpus[1]);
    let other = thread::spawn(move || bounce(there, pong_write, ping_read, false));
    bounce(here, ping_write, pong_read, true);
    other
        .join()
        .unwrap_or_else(|_| fail("the other thread panicked"));
}

/// Pins to `cpu` and plays `ROUNDS` rounds, writing to `out` and reading
/// from `input`; the serving side writes first.
fn bounce(cpu: usize, out: c_int, input: c_int, serve: bool) {
    cpu::pin(cpu);
    for round in 0..ROUNDS {
        let byte = round as u8;
        if serve {
            send(out, byte);
        }
        let got = receive(input);
        if got != byte {
            fail(format!("round {round}: read byte {got}, expected {byte}"));
        }
        let on = cpu::current();
        if on != cpu {
            fail(format!(
                "round {round}: running on CPU {on}, pinned to {cpu}"
            ));
        }
        if !serve {
            send(out, byte);
        }
    }
}

fn send(fd: c_int, byte: u8) {
    if let Err(err) = sys::write_all(fd, &[byte]) {
        fail(format!("pipe write failed: {err}"));
    }
}

fn receive(fd: c_int) -> u8 {
    let mut byte = 0u8;
    loop {
        // SAFETY: `byte` is valid for one byte.
        match unsafe { sys::read(fd, (&mut byte as *mut u8).cast(), 1) } {
            1 => return byte,
            0 => fail("the pipe ended early"),
            _ if sys::errno() == sys::EINTR => {}
            _ => fail(format!(
                "pipe read failed: {}",
                std::io::Error::last_os_error()
            )),
        }
    }
}
