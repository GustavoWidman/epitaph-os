//! The deadlines after which the machine resets, on clocks of their own.

use core::time::Duration;

use super::{check, Test, TestResult};
use crate::{
    time::Instant,
    trial::{self, Limit},
};

pub(super) const TESTS: &[Test] = &[
    ("over_once", over_once),
    ("grace", grace),
    ("renewed", renewed),
    ("watched_anew", watched_anew),
    ("called_off", called_off),
];

const GRACE: fn() -> Duration = || Duration::from_secs(30);

fn at(seconds: u64) -> Instant {
    Instant::from_nanos(seconds * 1_000_000_000)
}

/// One look alone finds a limit without a grace over.
fn over_once() -> TestResult {
    let limit = Limit::new(None, "");
    check(!limit.is_over(at(1000)), "over before it was set")?;
    limit.set(10, at(100));
    check(!limit.is_over(at(109)), "over too early")?;
    check(limit.is_over(at(110)), "not over in time")?;
    check(!limit.is_over(at(111)), "over twice")
}

/// The first look past the deadline grants the grace from then on, and only
/// one after that resets.
fn grace() -> TestResult {
    let limit = Limit::new(Some(GRACE), "");
    limit.set(300, at(100));
    check(
        !limit.is_over(at(5000)),
        "no grace after a jump of the clock",
    )?;
    check(!limit.is_over(at(5029)), "the grace is too short")?;
    check(limit.is_over(at(5031)), "the grace never ends")?;
    check(!limit.is_over(at(9000)), "over twice")
}

/// A limit that is set again has its whole grace, and none after a 0.
fn renewed() -> TestResult {
    let limit = Limit::new(Some(GRACE), "");
    limit.set(300, at(100));
    check(!limit.is_over(at(500)), "no grace")?;
    limit.set(300, at(510));
    check(!limit.is_over(at(809)), "over before the new deadline")?;
    check(!limit.is_over(at(900)), "no grace after it was set again")?;
    limit.set(0, at(910));
    check(limit.next().is_none(), "a deadline after a 0")?;
    check(!limit.is_over(at(9000)), "over after a 0")
}

/// The CPUs have to hear of a deadline alone that comes before the one they
/// wait for.
fn watched_anew() -> TestResult {
    let limit = Limit::new(Some(GRACE), "");
    check(limit.set(300, at(0)), "nobody watches the first deadline")?;
    check(!limit.set(300, at(60)), "all watch anew for a later one")?;
    check(limit.set(10, at(70)), "nobody watches an earlier one")?;
    check(!limit.set(0, at(71)), "all watch for nothing")?;
    check(limit.set(300, at(72)), "nobody watches after a 0")
}

/// A machine that is told to stay down has no deadline left.
fn called_off() -> TestResult {
    trial::set(300);
    trial::set_watchdog(300);
    check(trial::left() != "0\n", "no trial was set")?;
    check(trial::watchdog_left() != "0\n", "no watchdog was set")?;
    trial::call_off();
    check(trial::left() == "0\n", "the trial goes on")?;
    check(trial::watchdog_left() == "0\n", "the watchdog goes on")
}
