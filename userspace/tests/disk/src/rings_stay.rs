//! Programs with rings of `io_uring` go on under one kernel after another. Some
//! read and write a disk through theirs all the while, others wait for results
//! that come only under the last kernel or for a time that is over under the
//! next one, and the first process has rings of each kind with results that it
//! did not take and entries that it did not submit.

#[path = "rings_stay/kept.rs"]
mod kept;
#[path = "rings_stay/transfers.rs"]
mod transfers;
#[path = "rings_stay/waits.rs"]
mod waits;

use std::thread;

use cases::identity::{expect, must};
use cases::raw::{call, Sys, EBUSY};
use cases::uring::{Op, Ring, Sqe};
use disk::next::{self, say, Next};
use disk::objects::new_pipe;
use disk::stay::{mount, NOSUID, RDONLY, REMOUNT};
use disk::together::{now, Timed, Waiter, Words};
use kept::{Bare, Kept};
use transfers::Transfers;

/// How many kernels they go on under.
const KERNELS: u32 = 6;

fn main() -> ! {
    let next = Next::on_disk();
    mount("devtmpfs", "/dev", "devtmpfs", NOSUID, "");
    let mut words = Words::shared();
    let mut transfers = Transfers::new(&mut words);
    let waiters = waits::for_the_last();
    let mut kept = kept::all();
    let bare = Bare::new();
    let used = words.used();
    for number in 1..=KERNELS {
        let options = match number {
            KERNELS => "epitaph.handover=tight",
            _ => "",
        };
        next.load_with(number, options);
        kept.iter_mut().for_each(Kept::prepare);
        is_refused();
        let timed = waits::timed(&mut words);
        Timed::begin(&timed);
        expect(next::reboot(), Ok(0), "starting the next kernel");
        let start = now();
        next::look_at_count(number);
        kept.iter_mut().for_each(Kept::look);
        bare.look();
        timed.into_iter().for_each(|one| one.end(start));
        words.free(used);
        transfers.look();
        say(&format!("rings go on under kernel {number}"));
    }
    Timed::all_went_on();
    waiters.into_iter().for_each(Waiter::end);
    transfers.end();
    bare.end();
    mount("none", "/", "", REMOUNT | RDONLY, "");
    say(&format!("rings went on under {KERNELS} kernels"));
    loop {
        thread::park();
    }
}

/// A ring with a request that waits keeps the next kernel from starting, and
/// everybody goes on under this one.
fn is_refused() {
    const READABLE: u32 = 1;
    let (reader, _writer) = new_pipe();
    let ring = Ring::new(4);
    ring.start(&[Sqe::new(Op::POLL_ADD, 1).on(&reader).op_flags(READABLE)]);
    expect(next::reboot(), Err(EBUSY), "a start with a poll that waits");
    ring.expect_none("a poll of a pipe that nobody writes to");
    ring.start(&[Sqe::new(Op::ASYNC_CANCEL, 2).at(1, 0)]);
    ring.collect(2);
}

/// Runs `body` in a thread of its own.
fn in_thread<T: Send>(body: impl FnOnce() -> T + Send) -> T {
    thread::scope(|scope| scope.spawn(body).join().expect("it does not panic"))
}

/// Memory of `pages` that this program and those it starts share.
fn shared(pages: usize) -> u64 {
    const READ_WRITE: u64 = 3;
    const SHARED_ANONYMOUS: u64 = 0x21;
    let len = (pages * 4096) as u64;
    let args = [0, len, READ_WRITE, SHARED_ANONYMOUS, u64::MAX, 0];
    must(call(Sys::mmap, args), "mmap")
}
