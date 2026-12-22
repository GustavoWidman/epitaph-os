//! Those who wait for one pipe: what comes wakes as many as can use it, and
//! is not lost with one that gives up.

use std::io::{pipe, PipeReader, PipeWriter, Read, Write};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

use cases::identity::{expect, must};
use cases::ipc::{catch, expect_success, until_asleep, Waiting};
use cases::pty::{self, FIONREAD, O_NONBLOCK, O_WRONLY, POLLOUT};
use cases::raw::{call, Sys, EAGAIN, EINTR};
use cases::supervise::{close, put_down, shared, PATIENCE};
use cases::sys::{self, EPIPE};
use cases::{fail, turns::is_epitaph};

const BLOCK: usize = 4096;
const WAITERS: usize = 8;
const ROUNDS: usize = 300;
/// How many each of a crowd writes.
const PIECES: usize = 500;
/// What a pipe holds.
const CAPACITY: usize = 16 * BLOCK;
/// How long writers of all sizes go on.
const TIME: Duration = Duration::from_secs(1);

/// A child that reads `len` bytes at most, and gets `want`.
fn reader(from: &PipeReader, len: usize, want: usize) -> sys::Pid {
    let mut from = from;
    sys::spawn(|| {
        let read = must(from.read(&mut [0; BLOCK][..len]), "read");
        expect(read, want, "what came");
        0
    })
}

fn write(to: &PipeWriter, bytes: &[u8]) -> Result<u64, i32> {
    let args = [
        to.as_raw_fd() as u64,
        bytes.as_ptr() as u64,
        bytes.len() as u64,
    ];
    call(Sys::write, args)
}

/// A pipe that takes nothing more.
fn full_pipe() -> (PipeReader, PipeWriter) {
    let (from, mut to) = must(pipe(), "pipe");
    must(to.write_all(&[0; CAPACITY]), "filling a pipe");
    (from, to)
}

fn readers() {
    let (from, mut to) = must(pipe(), "pipe");
    let children = (0..WAITERS).map(|_| {
        let child = reader(&from, 1, 1);
        // They wait in this order.
        until_asleep(child);
        child
    });
    let mut waiting = Waiting::new(children);
    for _ in 0..3 {
        must(to.write_all(&[1]), "write");
        waiting.expect_ends(1, "a reader");
    }
    must(to.write_all(&[1; 3]), "write");
    waiting.expect_ends(3, "readers of what came at once");

    put_down(waiting.take_first());
    must(to.write_all(&[1]), "write");
    waiting.expect_ends(1, "a reader behind one that was killed");
}

fn writers() {
    let (mut from, to) = full_pipe();
    let children = (0..WAITERS).map(|_| {
        let child = sys::spawn(|| {
            expect(write(&to, &[1; BLOCK]), Ok(BLOCK as u64), "write");
            0
        });
        until_asleep(child);
        child
    });
    let mut waiting = Waiting::new(children);
    let mut take = |blocks: usize| {
        must(from.read_exact(&mut vec![0; blocks * BLOCK]), "read");
    };
    for _ in 0..3 {
        take(1);
        waiting.expect_ends(1, "a writer");
    }
    take(3);
    waiting.expect_ends(3, "writers with room for all of them");

    put_down(waiting.take_first());
    take(1);
    waiting.expect_ends(1, "a writer behind one that was killed");
}

/// The end of the other side is for all of them.
fn ends() {
    let (from, to) = must(pipe(), "pipe");
    let children = (0..WAITERS).map(|_| {
        sys::spawn(|| {
            close(to.as_raw_fd());
            expect(must((&from).read(&mut [0]), "read"), 0, "the end");
            0
        })
    });
    let mut waiting = Waiting::new(children);
    drop(to);
    waiting.expect_ends(WAITERS, "readers without a writer");

    let (from, to) = full_pipe();
    let children = (0..WAITERS).map(|_| {
        sys::spawn(|| {
            close(from.as_raw_fd());
            expect(write(&to, &[1]), Err(EPIPE), "write");
            0
        })
    });
    let mut waiting = Waiting::new(children);
    drop(from);
    waiting.expect_ends(WAITERS, "writers without a reader");
}

/// A byte that comes as a signal ends the read of the first who waits is for
/// the next, if the first does not take it.
fn signals() {
    let (from, mut to) = must(pipe(), "pipe");
    let took = shared::<1>();
    catch(sys::SIGUSR1, 0);
    let first = |took: &AtomicU64| {
        let args = [from.as_raw_fd() as u64, [0u8].as_mut_ptr() as u64, 1];
        match call(Sys::read, args) {
            Ok(1) => took.store(1, Relaxed),
            other => expect(other, Err(EINTR), "read"),
        }
        0
    };
    for round in 0..ROUNDS {
        took[0].store(0, Relaxed);
        let one = sys::spawn(|| first(&took[0]));
        until_asleep(one);
        let other = reader(&from, 1, 1);
        until_asleep(other);
        let kill = || must(call(Sys::kill, [one as u64, sys::SIGUSR1 as u64]), "kill");
        if round % 2 == 0 {
            kill();
            must(to.write_all(&[1]), "write");
        } else {
            must(to.write_all(&[1]), "write");
            kill();
        }
        expect_success(one, "the first reader");
        if took[0].load(Relaxed) == 1 {
            must(to.write_all(&[1]), "write");
        }
        expect_success(other, "the second reader");
    }
}

/// Many read and write pieces of all sizes, and all of it arrives.
fn crowd() {
    let (from, to) = must(pipe(), "pipe");
    let sums = shared::<2>();
    let mut children = Vec::new();
    for writer in 1..=WAITERS {
        children.push(sys::spawn(|| {
            for piece in 1..=PIECES {
                let len = piece * writer * 97 % BLOCK + 1;
                expect(write(&to, &[1; BLOCK][..len]), Ok(len as u64), "write");
                sums[0].fetch_add(len as u64, Relaxed);
            }
            0
        }));
    }
    for reader in 1..=WAITERS {
        children.push(sys::spawn(|| {
            close(to.as_raw_fd());
            loop {
                let read = (&from).read(&mut [0; 2 * BLOCK][..reader * 1000]);
                match must(read, "read") {
                    0 => return 0,
                    read => sums[1].fetch_add(read as u64, Relaxed),
                };
            }
        }));
    }
    drop((from, to));
    for child in children {
        expect_success(child, "one of a crowd");
    }
    expect(sums[1].load(Relaxed), sums[0].load(Relaxed), "what arrived");
}

/// One writer waits for room for a block, one for room for a few bytes, and
/// one takes what room it finds without waiting. The reader takes a block only
/// once nothing more fits, so it needs each that has something that fits.
fn sizes() {
    const FEW: usize = 100;
    const MOST: usize = BLOCK - 2 * FEW;
    let (from, to) = full_pipe();
    let path = format!("/proc/self/fd/{}", to.as_raw_fd());
    let hasty = must(pty::open(&path, O_WRONLY | O_NONBLOCK), "open");
    let waits = |len: usize| {
        sys::spawn(|| loop {
            expect(write(&to, &[1; BLOCK][..len]), Ok(len as u64), "write");
        })
    };
    let writers = [
        waits(BLOCK),
        waits(FEW),
        sys::spawn(|| loop {
            match pty::write(hasty, &[1; MOST]) {
                Err(EAGAIN) => std::thread::yield_now(),
                written => expect(written, Ok(MOST), "write"),
            }
        }),
    ];
    // Linux gives each write to a full pipe a page of its own, and says when
    // there is none.
    let counts_bytes = is_epitaph();
    let is_full = || match counts_bytes {
        true => {
            let held = must(pty::get(from.as_raw_fd(), FIONREAD), "FIONREAD");
            held as usize + FEW > CAPACITY
        }
        false => pty::poll(to.as_raw_fd(), 0) & POLLOUT == 0,
    };
    let start = Instant::now();
    let mut blocks = 0;
    while start.elapsed() < TIME {
        let since = Instant::now();
        while !is_full() {
            if since.elapsed() > PATIENCE {
                fail(format!("block {blocks}: a writer sleeps beside its room"));
            }
            std::thread::yield_now();
        }
        must((&from).read_exact(&mut [0; BLOCK]), "read");
        blocks += 1;
    }
    println!("{blocks} blocks from writers of all sizes");
    writers.into_iter().for_each(put_down);
    pty::close(hasty);
}

fn main() {
    readers();
    writers();
    ends();
    signals();
    crowd();
    sizes();
}
