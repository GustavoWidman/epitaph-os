//! Leaves out the time in which nothing happens, for tests that wait until a
//! limit of the kernel has passed.
//!
//! While one asks for it, the clock goes on to the next timer of all CPUs once
//! each of them halts and has nothing to run. On that clock a limit is as long
//! as ever, and what runs takes the time that it takes.
//!
//! The devices of the machine know nothing of this clock. It skips nothing
//! while a disk has a command or the serial port has output, but a test must
//! not wait for any other device meanwhile: the limit for its answer would pass
//! at once.

use core::{
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
    time::Duration,
};

use super::{wall, Instant};
use crate::{
    block::watchdog,
    console::port,
    percpu::{self, PerCpu},
    sched, time,
};

/// How many ask for it.
static ASKED: AtomicUsize = AtomicUsize::new(0);
/// The CPUs that are about to halt or do, and did not come out of it since the
/// clock last skipped.
static HALTED: AtomicU64 = AtomicU64::new(0);

/// How many nanoseconds the clock left out since the start.
static LEFT_OUT: AtomicU64 = AtomicU64::new(0);

/// A shorter time is not worth the interrupts that tell the other CPUs.
const LEAST: Duration = Duration::from_micros(100);

/// The clock leaves out idle time for as long as there is one of these.
#[must_use]
pub(crate) struct Skips(());

pub(crate) fn idle_time() -> Skips {
    ASKED.fetch_add(1, Ordering::AcqRel);
    Skips(())
}

impl Drop for Skips {
    fn drop(&mut self) {
        ASKED.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Has the clock go on by `time` at once, for a CPU that waits without rest.
pub(crate) fn pass(time: Duration) {
    go_to(time::now() + time);
}

/// How much time the clock left out since the start.
pub(crate) fn left_out() -> Duration {
    Duration::from_nanos(LEFT_OUT.load(Ordering::Relaxed))
}

fn go_to(next: Instant) {
    LEFT_OUT.fetch_add(wall::go_to(next), Ordering::Relaxed);
}

/// `cpu`, the calling one, is about to halt, with interrupts masked. The last
/// one to do so has the clock skip what they would all wait for.
///
/// A CPU that an interrupt wakes may still count as halted. What it is about to
/// do shows in the state of its scheduler then: a timer that is due stays there
/// until its handler is done, and a task that was woken waits. So whoever looks
/// at all of them finds one or the other.
pub(crate) fn halts(cpu: &PerCpu) {
    let own = 1 << cpu.id;
    let halted = HALTED.fetch_or(own, Ordering::AcqRel) | own;
    let is_asked = ASKED.load(Ordering::Acquire) != 0;
    if !is_asked || halted != percpu::online().0 || port::is_sending() || !watchdog::rests() {
        return;
    }
    let Some(next) = sched::next_of_all().filter(|&next| next > time::now() + LEAST) else {
        return;
    };
    // Each of the others comes out of its halt for the interrupt that tells it,
    // and counts again once it is back.
    let is_last = HALTED.compare_exchange(halted, own, Ordering::AcqRel, Ordering::Relaxed);
    if is_last.is_ok() {
        go_to(next);
    }
}

/// `cpu`, the calling one, does not halt any more.
pub(crate) fn runs(cpu: &PerCpu) {
    HALTED.fetch_and(!(1 << cpu.id), Ordering::AcqRel);
}
