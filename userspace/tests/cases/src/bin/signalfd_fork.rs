//! A child reads only its own pending signals through an inherited signalfd.

use cases::ev::O_NONBLOCK;
use cases::identity::{expect, must};
use cases::raw::{call, Sys, EAGAIN};
use cases::sys::{self, SIGUSR1};

fn main() {
    cases::signals::block(&[SIGUSR1]);
    let mask = 1u64 << (SIGUSR1 - 1);
    let fd = must(
        call(
            Sys::signalfd4,
            [u64::MAX, &raw const mask as u64, 8, O_NONBLOCK as u64],
        ),
        "signalfd",
    );
    let send = || {
        must(
            call(Sys::kill, [std::process::id() as u64, SIGUSR1 as u64]),
            "send",
        )
    };
    let sender = || {
        let mut record = [0u32; 32];
        let args = [fd, record.as_mut_ptr() as u64, size_of_val(&record) as u64];
        call(Sys::read, args).map(|_| record[3])
    };
    send();
    let child = sys::spawn(|| {
        expect(sender(), Err(EAGAIN), "parent's signal");
        send();
        expect(sender(), Ok(std::process::id()), "child's signal");
        0
    });
    expect(sys::exit_code(sys::wait(child)), Some(0), "child");
    expect(sender(), Ok(std::process::id()), "still pending in parent");
}
