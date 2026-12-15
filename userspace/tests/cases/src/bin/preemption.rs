//! A task that has had a CPU to itself for long gives way to one that comes
//! to run there.

use std::hint::black_box;
use std::thread;
use std::time::{Duration, Instant};

use cases::identity::must;
use cases::raw::{call, Sys};
use cases::supervise::end_with_parent;
use cases::{cpu, fail, sys};

const SIGALRM: i32 = 14;

extern "C" fn nothing(_: i32) {}

fn main() {
    cpu::pin(0);
    let hog = sys::spawn(|| {
        end_with_parent();
        // Interrupts that find nobody else waiting.
        sys::set_handler(SIGALRM, nothing as *const () as usize, sys::SA_RESTART);
        let every = [0i64, 3000, 0, 3000];
        must(
            call(Sys::setitimer, [0, every.as_ptr() as u64]),
            "setitimer",
        );
        loop {
            cpu::spin(black_box(100_000));
        }
    });
    for _ in 0..12 {
        let start = Instant::now();
        thread::sleep(Duration::from_millis(45));
        let took = start.elapsed();
        if took > Duration::from_secs(2) {
            fail(format!("{took:?} for a sleep of 45 ms on a busy CPU"));
        }
    }
    must(call(Sys::kill, [hog as u64, 9]), "kill");
    sys::wait(hog);
}
