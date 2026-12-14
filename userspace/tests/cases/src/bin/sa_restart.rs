//! A `read` blocked on an empty pipe and interrupted by a handled signal
//! continues with `SA_RESTART` and returns the data written later, and fails
//! with `EINTR` without it.

use std::ffi::c_int;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use cases::fail;
use cases::sys;

/// The child signals the parent this many times, this far apart, before it
/// writes, so that at least one signal lands while the parent's read blocks.
const SIGNALS: u32 = 20;
const INTERVAL: Duration = Duration::from_millis(25);

static HANDLED: AtomicU32 = AtomicU32::new(0);

extern "C" fn handler(_signal: c_int) {
    HANDLED.fetch_add(1, Ordering::SeqCst);
}

/// Starts a child that signals this process, then writes `data` to the pipe,
/// and returns the read end and the child.
fn signal_then_write(data: &'static [u8]) -> (c_int, sys::Pid) {
    let (read_end, write_end) = sys::pipe_pair();
    let child = sys::spawn(|| {
        // SAFETY: plain libc calls.
        let parent = unsafe { sys::getppid() };
        for _ in 0..SIGNALS {
            std::thread::sleep(INTERVAL);
            // SAFETY: plain libc call.
            unsafe { sys::kill(parent, sys::SIGUSR1) };
        }
        match sys::write_all(write_end, data) {
            Ok(()) => 0,
            Err(_) => 1,
        }
    });
    // SAFETY: closes the parent's copy of the write end.
    unsafe { sys::close(write_end) };
    (read_end, child)
}

fn read_once(fd: c_int) -> Result<Vec<u8>, i32> {
    let mut buf = [0u8; 64];
    // SAFETY: `buf` is valid for its length.
    let n = unsafe { sys::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 {
        Err(sys::errno())
    } else {
        Ok(buf[..n as usize].to_vec())
    }
}

fn main() {
    let handler = handler as extern "C" fn(c_int) as usize;

    sys::set_handler(sys::SIGUSR1, handler, sys::SA_RESTART);
    HANDLED.store(0, Ordering::SeqCst);
    let (read_end, child) = signal_then_write(b"restarted");
    match read_once(read_end) {
        Ok(data) if data == b"restarted" => {}
        Ok(data) => fail(format!(
            "read with SA_RESTART returned {:?}",
            String::from_utf8_lossy(&data)
        )),
        Err(errno) => fail(format!(
            "read with SA_RESTART failed with errno {errno}, expected the data written after the signals"
        )),
    }
    sys::wait(child);
    if HANDLED.load(Ordering::SeqCst) == 0 {
        fail("the SIGUSR1 handler never ran during the SA_RESTART read");
    }
    // SAFETY: closes a descriptor this program owns.
    unsafe { sys::close(read_end) };

    sys::set_handler(sys::SIGUSR1, handler, 0);
    HANDLED.store(0, Ordering::SeqCst);
    let (read_end, child) = signal_then_write(b"late");
    match read_once(read_end) {
        Err(sys::EINTR) => {}
        Err(errno) => fail(format!(
            "read without SA_RESTART failed with errno {errno}, expected EINTR"
        )),
        Ok(data) => fail(format!(
            "read without SA_RESTART returned {:?} after the signals, expected EINTR",
            String::from_utf8_lossy(&data)
        )),
    }
    if HANDLED.load(Ordering::SeqCst) == 0 {
        fail("read failed with EINTR but the SIGUSR1 handler never ran");
    }
    sys::wait(child);
}
