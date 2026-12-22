//! A pipe that several take bytes from, one of them with a `splice` that
//! waits for room on its other side: each byte goes to one of them. A file
//! that is sent there keeps its offset free for the others.

use std::fs::{self, File};
use std::io::{pipe, ErrorKind, PipeReader, Read, Seek, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use cases::identity::{expect, must};
use cases::ipc::{catch, expect_success, until_asleep};
use cases::raw::{call, Sys, EINTR};
use cases::supervise::{put_down, shared, until};
use cases::turns::is_epitaph;
use cases::{fail, sys};

const BLOCK: usize = 4096;
/// How much goes through the pipe that everybody takes from.
const STREAM: usize = 2 << 20;

fn splice(from: &impl AsRawFd, to: &impl AsRawFd, len: usize) -> Result<u64, i32> {
    let (from, to) = (from.as_raw_fd() as u64, to.as_raw_fd() as u64);
    call(Sys::splice, [from, 0, to, 0, len as u64, 0])
}

/// A stream that takes nothing more, its other end, and how much is in it.
fn full_stream() -> (UnixStream, UnixStream, usize) {
    let (mut full, other) = must(UnixStream::pair(), "socketpair");
    must(full.set_nonblocking(true), "O_NONBLOCK");
    let mut filled = 0;
    loop {
        match full.write(&[0; BLOCK]) {
            Ok(written) => filled += written,
            Err(err) if err.kind() == ErrorKind::WouldBlock => break,
            Err(err) => fail(format!("filling a socket: {err}")),
        }
    }
    must(full.set_nonblocking(false), "O_NONBLOCK");
    (full, other, filled)
}

/// How many bytes of each value there are.
fn tally(bytes: &[u8]) -> [usize; 256] {
    let mut tally = [0; 256];
    for &byte in bytes {
        tally[usize::from(byte)] += 1;
    }
    tally
}

fn sleeps(pid: sys::Pid) -> bool {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    let state = stat.rsplit(')').next().unwrap_or_default().trim();
    // Linux has the others wait for the lock of the pipe.
    state.starts_with(['S', 'D'])
}

/// A child that reads a block, and says in `got` how much came and of what.
fn reader(from: &PipeReader, got: &'static [AtomicU64; 2]) -> sys::Pid {
    sys::spawn(|| {
        let mut block = [0; BLOCK];
        let mut from = from;
        let read = must(from.read(&mut block), "read");
        if block[..read].iter().any(|byte| *byte != block[0]) {
            fail("a block in pieces");
        }
        got[0].store(block[0].into(), Relaxed);
        got[1].store(read as u64 + 1, Relaxed);
        0
    })
}

/// Another reader gets other bytes than a splice that waits.
fn beside_a_reader() {
    let got = shared::<2>();
    let (from, mut to) = must(pipe(), "pipe");
    let (full, mut other, filled) = full_stream();
    must(to.write_all(&[1; BLOCK]), "write");
    must(to.write_all(&[2; BLOCK]), "write");
    let splicer = sys::spawn(|| {
        expect(splice(&from, &full, BLOCK), Ok(BLOCK as u64), "splice");
        0
    });
    until_asleep(splicer);
    let reader = reader(&from, got);
    if is_epitaph() {
        until("a read beside a splice", || got[1].load(Relaxed) != 0);
        expect(sleeps(splicer), true, "the splice waits");
    } else {
        until("a read that waits", || sleeps(reader));
    }
    let mut passed = vec![0; filled + BLOCK];
    must(other.read_exact(&mut passed), "receive");
    expect_success(splicer, "the splice");
    expect_success(reader, "the read");
    let passed = tally(&passed[filled..]);
    let values = got[0].load(Relaxed) as usize;
    expect(passed[1] + passed[2], BLOCK, "what was spliced");
    expect(got[1].load(Relaxed), BLOCK as u64 + 1, "what was read");
    expect(passed[values], 0, "bytes that came twice");
}

/// A signal ends a splice that waits, and what it did not pass on is for the
/// next reader. One that waits meanwhile takes a pipe without writers for no
/// end of file.
fn interrupted() {
    let got = shared::<2>();
    let (from, mut to) = must(pipe(), "pipe");
    let (full, _other, _) = full_stream();
    must(to.write_all(&[3; BLOCK]), "write");
    drop(to);
    catch(sys::SIGUSR1, 0);
    let splicer = sys::spawn(|| {
        expect(splice(&from, &full, BLOCK), Err(EINTR), "splice");
        0
    });
    until_asleep(splicer);
    let reader = reader(&from, got);
    until("a read that waits", || {
        sleeps(reader) || got[1].load(Relaxed) != 0
    });
    let args = [splicer as u64, sys::SIGUSR1 as u64];
    must(call(Sys::kill, args), "kill");
    expect_success(splicer, "the splice");
    expect_success(reader, "the read");
    let got = [0, 1].map(|at| got[at].load(Relaxed));
    expect(got, [3, BLOCK as u64 + 1], "what the splice left");
}

/// A splice that is killed leaves the bytes too, in their order.
fn killed() {
    let (mut from, mut to) = must(pipe(), "pipe");
    let (full, _other, _) = full_stream();
    let bytes: Vec<u8> = (0..3 * BLOCK).map(|at| (at / 7) as u8).collect();
    must(to.write_all(&bytes), "write");
    drop(to);
    let splicer = sys::spawn(|| {
        let _ = splice(&from, &full, 2 * BLOCK + 5);
        1
    });
    until_asleep(splicer);
    put_down(splicer);
    let mut left = Vec::new();
    must(from.read_to_end(&mut left), "read");
    expect(left == bytes, true, "what a killed splice left");
}

/// The offset of a file is there for others while a `sendfile` from it waits.
/// They do not change what it sends, and it leaves the offset where it ended.
fn beside_a_sendfile() {
    const PATH: &str = "/tmp/splice_shared";
    let got = shared::<1>();
    let bytes: Vec<u8> = (0..STREAM + BLOCK).map(|at| (at / 7) as u8).collect();
    must(fs::write(PATH, &bytes), "a file");
    let mut file = must(File::open(PATH), "open");
    let (full, mut other, filled) = full_stream();
    let sender = sys::spawn(|| {
        let (to, from) = (full.as_raw_fd() as u64, file.as_raw_fd() as u64);
        let len = bytes.len() as u64;
        expect(call(Sys::sendfile, [to, from, 0, len]), Ok(len), "sendfile");
        0
    });
    until_asleep(sender);
    let reader = sys::spawn(|| {
        let mut file = &file;
        must(file.read_exact(&mut [0; 10]), "read");
        got[0].store(must(file.stream_position(), "lseek"), Relaxed);
        0
    });
    until("a read beside a sendfile", || got[0].load(Relaxed) != 0);
    expect(got[0].load(Relaxed), 10, "the offset beside a sendfile");
    expect_success(reader, "the read");

    let mut passed = vec![0; filled + bytes.len()];
    let (first, rest) = passed.split_at_mut(filled + STREAM * 3 / 4);
    must(other.read_exact(first), "receive");
    let offset = must(file.stream_position(), "lseek");
    expect(offset, 10, "the offset amid a sendfile");
    must(other.read_exact(rest), "receive");
    expect_success(sender, "the sendfile");
    expect(passed[filled..] == bytes, true, "what was sent");
    let end = must(file.stream_position(), "lseek");
    expect(end, bytes.len() as u64, "the offset after a sendfile");
    must(fs::remove_file(PATH), "unlink");
}

/// Two splices and a reader share a stream of bytes.
fn shared_out() {
    let mut seed = 1u32;
    let stream: Vec<u8> = (0..STREAM)
        .map(|_| {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (seed >> 24) as u8
        })
        .collect();
    let sums = shared::<256>();
    let add = |bytes: &[u8]| {
        for (sum, more) in sums.iter().zip(tally(bytes)) {
            sum.fetch_add(more as u64, Relaxed);
        }
    };
    let drain = |from: &mut dyn Read| {
        let mut block = [0; 3000];
        loop {
            match must(from.read(&mut block), "read") {
                0 => return 0,
                read => add(&block[..read]),
            }
        }
    };
    let (from, mut to) = must(pipe(), "pipe");
    let mut children = vec![sys::spawn(|| {
        for block in stream.chunks(5000) {
            must(to.write_all(block), "write");
        }
        0
    })];
    drop(to);
    for _ in 0..2 {
        let (end, mut other) = must(UnixStream::pair(), "socketpair");
        let room = BLOCK as i32;
        let args = [end.as_raw_fd() as u64, 1, 7, &raw const room as u64, 4];
        must(call(Sys::setsockopt, args), "SO_SNDBUF");
        children.push(sys::spawn(|| loop {
            if must(splice(&from, &end, 3 * BLOCK), "splice") == 0 {
                break 0;
            }
        }));
        drop(end);
        children.push(sys::spawn(|| drain(&mut other)));
    }
    children.push(sys::spawn(|| drain(&mut &from)));
    drop(from);
    for child in children {
        expect_success(child, "one of those that share a pipe");
    }
    let came: Vec<_> = sums.iter().map(|sum| sum.load(Relaxed) as usize).collect();
    expect(came.iter().sum(), STREAM, "how many bytes came");
    expect(came == tally(&stream), true, "each byte came once");
}

fn main() {
    beside_a_reader();
    interrupted();
    killed();
    beside_a_sendfile();
    shared_out();
}
