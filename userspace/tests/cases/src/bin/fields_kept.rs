//! A call that waits writes to the structure it was given only what it has to
//! say. What another thread or process changes in the rest meanwhile stays.

use std::fs::File;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicU64, Ordering};

use cases::identity::{expect, must};
use cases::ipc::until_asleep;
use cases::net::SOCK_DGRAM;
use cases::raw::{call, Sys};
use cases::supervise::shared;
use cases::sys;
use cases::unix::pair;
use cases::uring::{Op, Ring, Sqe};

const POLLIN: u64 = 1;
const POLLPRI: u64 = 2;

/// Has a child make `wait`, which sleeps until `wake`, and runs `change`
/// while it does.
fn meanwhile(wait: impl FnOnce() -> Result<u64, i32>, change: impl FnOnce(), wake: impl FnOnce()) {
    let child = sys::spawn(|| {
        expect(wait(), Ok(1), "the call");
        0
    });
    until_asleep(child);
    change();
    wake();
    expect(sys::exit_code(sys::wait(child)), Some(0), "the child");
}

fn poll() {
    let entries = shared::<2>();
    let (reader, mut writer) = must(std::io::pipe(), "pipe");
    let entry =
        |fd: i32, events: u64, revents: u64| u64::from(fd as u32) | events << 32 | revents << 48;
    for word in entries {
        word.store(entry(reader.as_raw_fd(), POLLIN, 0), Ordering::SeqCst);
    }
    let at = entries.as_ptr() as u64;
    meanwhile(
        || call(Sys::ppoll, [at, 1, 0, 0, 0]),
        || entries[0].store(entry(-1, POLLPRI, 0), Ordering::SeqCst),
        || must(writer.write_all(b"x"), "write"),
    );
    let found = entries[0].load(Ordering::SeqCst);
    expect(found, entry(-1, POLLPRI, POLLIN), "the entry of poll");
}

/// Where the fields of `struct mmsghdr` are, in words of 8 bytes.
const NAMELEN: usize = 1;
const VECTORS: usize = 2;
const VECTORS_LEN: usize = 3;
const CONTROL: usize = 4;
const CONTROL_LEN: usize = 5;
const LENGTH: usize = 7;

/// Has `call` receive from the socket it gets into the header at the address
/// that it gets.
fn receive(what: &str, is_many: bool, call: impl FnOnce(&File, u64) -> Result<u64, i32>) {
    let words = shared::<16>();
    let [receiver, sender] = pair(SOCK_DGRAM).map(File::from);
    let word = |index: usize| -> &AtomicU64 { &words[index] };
    // The vector and its buffer are behind the header.
    word(VECTORS).store(word(8) as *const _ as u64, Ordering::SeqCst);
    word(VECTORS_LEN).store(1, Ordering::SeqCst);
    word(8).store(word(10) as *const _ as u64, Ordering::SeqCst);
    word(9).store(8, Ordering::SeqCst);
    let at = words.as_ptr() as u64;
    meanwhile(
        || call(&receiver, at),
        || {
            for index in [NAMELEN, VECTORS, VECTORS_LEN, CONTROL, CONTROL_LEN] {
                word(index).store(index as u64 * 100, Ordering::SeqCst);
            }
        },
        || must((&sender).write_all(b"x"), "write"),
    );
    let found = |index: usize| word(index).load(Ordering::SeqCst);
    // Without a buffer for the sender's name, its length is not written.
    for index in [NAMELEN, VECTORS, VECTORS_LEN, CONTROL] {
        let field = format!("word {index} of the header of {what}");
        expect(found(index), index as u64 * 100, &field);
    }
    expect(found(CONTROL_LEN), 0, "the length of the control data");
    if is_many {
        expect(found(LENGTH), 1, "the length of the message");
    }
}

fn main() {
    poll();
    receive("recvmsg", false, |socket, header| {
        call(Sys::recvmsg, [socket.as_raw_fd() as u64, header, 0])
    });
    receive("recvmmsg", true, |socket, header| {
        let socket = socket.as_raw_fd() as u64;
        call(Sys::recvmmsg, [socket, header, 1, 0, 0])
    });
    let ring = Ring::new(4);
    receive("a receive of io_uring", false, |socket, header| {
        let receive = Sqe::new(Op::RECVMSG, 1).on(socket).at(header, 1);
        u64::try_from(ring.run(receive)).map_err(|_| 0)
    });
}
