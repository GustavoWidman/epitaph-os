//! Polls of `io_submit` that another thread calls off at any time from their
//! start: none keeps its file open once it is over.

use std::io::{self, ErrorKind, Write};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::thread;
use std::time::{Duration, Instant};

use cases::aio::{Context, Iocb, POLL};
use cases::fail;
use cases::identity::{expect, must};
use cases::raw::{EINPROGRESS, EINVAL};

const POLLIN: u64 = 1;
const LASTS: Duration = Duration::from_millis(700);

fn main() {
    let context = Context::new(4);
    // The address of the request to call off, or 0.
    let submitted = AtomicU64::new(0);
    let is_over = AtomicBool::new(false);
    thread::scope(|scope| {
        scope.spawn(|| {
            while !is_over.load(SeqCst) {
                let address = submitted.load(SeqCst);
                if address != 0 {
                    call_off(&context, address);
                    submitted.store(0, SeqCst);
                }
                // The other thread may have the same CPU.
                thread::yield_now();
            }
        });
        let start = Instant::now();
        while start.elapsed() < LASTS {
            is_let_go_of(&context, &submitted);
        }
        is_over.store(true, SeqCst);
    });
}

/// Tries until the request is there and waits.
fn call_off(context: &Context, address: u64) {
    loop {
        match context.cancel(address) {
            Err(EINPROGRESS) => return,
            // It is not there yet, or has somebody look at its file.
            Err(EINVAL) => thread::yield_now(),
            other => fail(format!("io_cancel: {other:?}")),
        }
    }
}

fn is_let_go_of(context: &Context, submitted: &AtomicU64) {
    let (out, mut into) = must(io::pipe(), "pipe");
    let mut iocbs = [Iocb {
        buf: POLLIN,
        ..Iocb::new(POLL, out.as_raw_fd(), 1)
    }];
    submitted.store(&raw const iocbs[0] as u64, SeqCst);
    expect(context.submit(&mut iocbs), Ok(1), "a poll of a pipe");
    expect(context.results(1), vec![(1, 0)], "the poll, called off");
    while submitted.load(SeqCst) != 0 {
        thread::yield_now();
    }
    drop(out);
    // The kernel may let go of the file a little later.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match into.write_all(b"x") {
            Err(error) if error.kind() == ErrorKind::BrokenPipe => return,
            other => must(other, "write"),
        }
        if Instant::now() > deadline {
            fail("a poll that was called off keeps its file open");
        }
        thread::sleep(Duration::from_micros(200));
    }
}
