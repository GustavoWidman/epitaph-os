//! The coarse clocks go in steps. The vDSO and the system call read the
//! same steps, never ahead of the exact clocks, and setting the clock moves
//! the coarse one by as much as the others. A file written after a reading
//! of the coarse clock is never older than that reading, also when the
//! clock is set in between.

use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::MetadataExt;

use cases::raw::{call, Sys};
use cases::{fail, identity::must};

const REALTIME: i32 = 0;
const MONOTONIC: i32 = 1;
const REALTIME_COARSE: i32 = 5;
const MONOTONIC_COARSE: i32 = 6;
const SECOND: i64 = 1_000_000_000;

#[repr(C)]
#[derive(Default)]
struct Timespec {
    sec: i64,
    nsec: i64,
}

extern "C" {
    fn clock_gettime(clock: i32, now: *mut Timespec) -> i32;
}

/// The clock as the C library reads it, which is through the vDSO.
fn by_vdso(clock: i32) -> i64 {
    let mut now = Timespec::default();
    // SAFETY: `now` is a valid timespec.
    if unsafe { clock_gettime(clock, &raw mut now) } != 0 {
        fail(format!("clock_gettime({clock}) failed"));
    }
    now.sec * SECOND + now.nsec
}

/// The clock as the kernel reads it.
fn by_call(clock: i32) -> i64 {
    let mut now = [0i64; 2];
    let args = [clock as u64, now.as_mut_ptr() as u64];
    must(call(Sys::clock_gettime, args), "clock_gettime");
    now[0] * SECOND + now[1]
}

/// `struct timex`.
#[repr(C)]
#[derive(Default)]
struct Timex {
    modes: u32,
    unused: [i64; 8],
    time: [i64; 2],
    rest: [i64; 15],
}

const _: () = assert!(size_of::<Timex>() == 208);

/// Sets the wall clock ahead, or back, by exactly `nanos`.
fn step(nanos: i64) {
    const ADJ_SETOFFSET: u32 = 0x100;
    const ADJ_NANO: u32 = 0x2000;
    let mut timex = Timex {
        modes: ADJ_SETOFFSET | ADJ_NANO,
        time: [nanos.div_euclid(SECOND), nanos.rem_euclid(SECOND)],
        ..Timex::default()
    };
    must(call(Sys::adjtimex, [&raw mut timex as u64]), "adjtimex");
}

/// Reads a coarse clock both ways in turn: it never goes back, is never
/// ahead of the exact one, and stands still between most readings. An exact
/// clock may do so between a few, where the counter is slow.
fn steps(coarse: i32, exact: i32) {
    const ROUNDS: u32 = 2000;
    let mut last = by_call(coarse);
    let mut still = 0;
    for _ in 0..ROUNDS {
        for read in [by_vdso, by_call] {
            let now = read(coarse);
            if now < last {
                fail(format!("clock {coarse} went back from {last} to {now}"));
            }
            still += u32::from(now == last);
            last = now;
        }
        let ahead = by_vdso(exact);
        if last > ahead {
            fail(format!(
                "clock {coarse} read {last}, then {exact} read {ahead}"
            ));
        }
    }
    if still < ROUNDS {
        fail(format!(
            "clock {coarse} stood still between {still} of {} readings",
            2 * ROUNDS
        ));
    }
}

/// Reads the coarse clock, sets the clock ahead by `nanos` and writes.
fn write_after(file: &mut File, nanos: i64) {
    for read in [by_vdso, by_call] {
        let before = read(REALTIME_COARSE);
        if nanos != 0 {
            step(nanos);
        }
        must(file.write_all(b"x").map_err(|_| 0), "write");
        let meta = file.metadata().unwrap_or_else(|error| fail(error));
        let written = meta.mtime() * SECOND + meta.mtime_nsec();
        if written < before + nanos {
            fail(format!(
                "a file written after {before} and a step of {nanos} is from {written}"
            ));
        }
        let after = by_call(REALTIME);
        if written > after {
            fail(format!("a file written before {after} is from {written}"));
        }
    }
}

fn main() {
    steps(MONOTONIC_COARSE, MONOTONIC);
    steps(REALTIME_COARSE, REALTIME);

    let path = format!("coarse_clocks.{}", std::process::id());
    let mut file = File::create(&path).unwrap_or_else(|error| fail(error));
    for _ in 0..200 {
        write_after(&mut file, 0);
    }
    // Parts of a step, so that the clock is set to every place within one.
    for nanos in [3600 * SECOND, 1, 333_333, 1_234_567, 9_999_999] {
        for _ in 0..20 {
            write_after(&mut file, nanos);
            steps_agree();
            write_after(&mut file, -nanos);
            steps_agree();
        }
    }
    let _ = fs::remove_file(&path);
}

/// After the clock was set, both ways still read the same steps.
fn steps_agree() {
    let first = by_vdso(REALTIME_COARSE);
    let second = by_call(REALTIME_COARSE);
    let third = by_vdso(REALTIME_COARSE);
    if !(first <= second && second <= third && third <= by_vdso(REALTIME)) {
        fail(format!(
            "the coarse clock read {first}, {second} and {third} in turn"
        ));
    }
}
