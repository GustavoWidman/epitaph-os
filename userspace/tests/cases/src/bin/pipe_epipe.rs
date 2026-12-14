//! A write to a pipe whose read end is closed fails with `EPIPE` while
//! `SIGPIPE` is ignored, and kills the writer with `SIGPIPE` by default.

use cases::fail;
use cases::sys;

fn main() {
    // The Rust runtime ignores SIGPIPE; set it again so the test does not
    // depend on that.
    sys::set_handler(sys::SIGPIPE, sys::SIG_IGN, 0);
    let (read_end, write_end) = sys::pipe_pair();
    // SAFETY: closes a descriptor this program owns.
    unsafe { sys::close(read_end) };
    // SAFETY: the buffer is valid for one byte.
    let n = unsafe { sys::write(write_end, b"x".as_ptr().cast(), 1) };
    let errno = sys::errno();
    if n != -1 || errno != sys::EPIPE {
        fail(format!(
            "write with no reader returned {n} errno {errno}, expected EPIPE"
        ));
    }
    // SAFETY: closes a descriptor this program owns.
    unsafe { sys::close(write_end) };

    let (read_end, write_end) = sys::pipe_pair();
    let child = sys::spawn(|| {
        sys::set_handler(sys::SIGPIPE, sys::SIG_DFL, 0);
        // SAFETY: closes the child's copy of the read end; the parent closes
        // its own before it waits.
        unsafe { sys::close(read_end) };
        loop {
            // SAFETY: the buffer is valid for one byte.
            let n = unsafe { sys::write(write_end, b"x".as_ptr().cast(), 1) };
            if n == -1 && sys::errno() != sys::EINTR {
                eprintln!(
                    "write returned errno {} instead of raising SIGPIPE",
                    sys::errno()
                );
                return 1;
            }
        }
    });
    // SAFETY: closes descriptors this program owns.
    unsafe {
        sys::close(read_end);
        sys::close(write_end);
    }
    let status = sys::wait(child);
    if sys::term_signal(status) != Some(sys::SIGPIPE) {
        fail(format!(
            "child writing to a pipe with no reader has wait status {status:#x}, expected killed by SIGPIPE"
        ));
    }
}
