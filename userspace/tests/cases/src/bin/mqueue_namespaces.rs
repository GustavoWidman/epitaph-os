//! The message queues of an IPC namespace go with it, and what they count
//! against the limit of their user with them. One that somebody has open stays
//! as it is.

use std::ffi::c_int;

use cases::identity::{expect, must};
use cases::raw::{at, call, text, Sys, EMFILE};
use cases::supervise::{close, until};
use cases::{fail, sys};

const CLONE_NEWIPC: u64 = 0x0800_0000;
const RDWR: u64 = 2;
const CREAT: u64 = 0o100;
const NONBLOCK: u64 = 0o4000;
/// More namespaces than there may be queues of the usual size.
const ROUNDS: usize = 40;

/// The queue `name`, new with the usual room.
fn queue(name: &str) -> Result<c_int, i32> {
    let name = text(name);
    let args = [at(&name), RDWR | CREAT | NONBLOCK, 0o600, 0];
    call(Sys::mq_open, args).map(|fd| fd as c_int)
}

fn send(queue: c_int, byte: u8) {
    let args = [queue as u64, &raw const byte as u64, 1, 0, 0];
    must(call(Sys::mq_timedsend, args), "mq_timedsend");
}

fn receive(queue: c_int) -> u8 {
    let mut room = [0u8; 8192];
    let args = [
        queue as u64,
        room.as_mut_ptr() as u64,
        room.len() as u64,
        0,
        0,
    ];
    expect(call(Sys::mq_timedreceive, args), Ok(1), "mq_timedreceive");
    std::hint::black_box(&room)[0]
}

fn new_namespace() {
    must(call(Sys::unshare, [CLONE_NEWIPC]), "unshare");
}

/// Makes a queue as soon as the user may have one more. Linux takes a
/// namespace apart some time after its last process.
fn queue_in_time(name: &str, what: &str) -> c_int {
    let mut made = Err(EMFILE);
    until(what, || {
        made = queue(name);
        made != Err(EMFILE)
    });
    must(made, what)
}

fn main() {
    for round in 0..ROUNDS {
        let child = sys::spawn(|| {
            new_namespace();
            let what = format!("a queue in namespace {round}");
            send(queue_in_time("left-behind", &what), 1);
            0
        });
        if sys::wait(child) != 0 {
            fail(format!("the process in namespace {round}"));
        }
    }
    let own = sys::spawn(|| {
        new_namespace();
        let open = queue_in_time("kept", "a queue that stays open");
        send(open, 7);
        // The namespace of the queue goes with this.
        new_namespace();
        for round in 0..ROUNDS {
            let next = queue_in_time("next", &format!("a queue after it, {round}"));
            close(must(queue("next"), "the queue by its name"));
            close(next);
            new_namespace();
        }
        send(open, 8);
        expect([receive(open), receive(open)], [7, 8], "the open queue");
        0
    });
    expect(sys::wait(own), 0, "the process with an open queue");
}
