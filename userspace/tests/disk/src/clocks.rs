//! Programs in time namespaces of their own: whether the clocks there go on as
//! far ahead as they were set, by the system call and by the vDSO.

use std::ffi::{c_ulong, CStr};
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::time::Duration;

use cases::identity::{expect, isolated, must};
use cases::namespaces::{enter, get, put, unshare, CLONE_NEWTIME};
use cases::raw::{call, Sys, EACCES};
use cases::vgetrandom::symbol;

const MONOTONIC: u64 = 1;
const BOOTTIME: u64 = 7;
const CLOCKS: [u64; 2] = [MONOTONIC, BOOTTIME];
const DAY: Duration = Duration::from_secs(86_400);
/// How far [`ahead`] is on each of [`CLOCKS`].
const AHEAD: [Duration; 2] = [Duration::new(86_400, 5), Duration::new(200_000, 0)];
#[cfg(target_arch = "aarch64")]
const CLOCK_GETTIME: &CStr = c"__kernel_clock_gettime";
#[cfg(target_arch = "x86_64")]
const CLOCK_GETTIME: &CStr = c"__vdso_clock_gettime";
const AT_SYSINFO_EHDR: c_ulong = 33;

type Function = unsafe extern "C" fn(i32, *mut [u64; 2]) -> i32;

extern "C" {
    fn clock_gettime(clock: i32, time: *mut [u64; 2]) -> i32;
    fn getauxval(kind: c_ulong) -> c_ulong;
}

/// What `clock` says to the kernel.
fn asked(clock: u64) -> Duration {
    let mut time = [0; 2];
    let args = [clock, &raw mut time as u64];
    must(call(Sys::clock_gettime, args), "a clock");
    let [seconds, nanos] = std::hint::black_box(time);
    Duration::new(seconds, nanos as u32)
}

/// What `clock` says by `function`, which has to go by the same clocks.
fn read(function: Function, clock: u64) -> Duration {
    let before = asked(clock);
    let mut time = [0; 2];
    // SAFETY: `time` has room for a `struct timespec`.
    let result = unsafe { function(clock as i32, &mut time) };
    expect(result, 0, "a clock of the vDSO");
    let time = Duration::new(time[0], time[1] as u32);
    let after = asked(clock);
    if !(before..=after).contains(&time) {
        cases::fail(format!(
            "the vDSO says {time:?} between {before:?} and {after:?} on clock {clock}"
        ));
    }
    time
}

fn now() -> [Duration; 2] {
    CLOCKS.map(|clock| read(clock_gettime, clock))
}

fn set(offsets: [Duration; 2]) -> String {
    let [monotonic, boottime] =
        offsets.map(|own| format!("{} {}", own.as_secs(), own.subsec_nanos()));
    let text = format!("monotonic {monotonic}\nboottime {boottime}\n");
    must(put("self", "timens_offsets", &text), "the offsets");
    expect(get("self", "timens_offsets"), text.clone(), "the offsets");
    text
}

/// Looks at the clocks here, at those of the machine and at these again, which
/// are `ahead`, and never go back.
fn cross(own: &File, ahead: [Duration; 2]) {
    let machine = must(File::open("/proc/1/ns/time"), "that of the machine");
    let go = |to: &File| {
        let args = [to.as_raw_fd() as u64, CLONE_NEWTIME];
        must(call(Sys::setns, args), "setns");
    };
    let before = now();
    go(&machine);
    let outside = now();
    go(own);
    let after = now();
    for (at, ahead) in ahead.into_iter().enumerate() {
        let seen = [before[at], outside[at] + ahead, after[at]];
        expect(seen.is_sorted(), true, "clocks that are as far ahead");
    }
}

/// Is in one, and leaves and enters it. A timer of its goes on.
pub fn ahead() -> impl FnMut() {
    const LATER: u64 = 1_000_000;
    must(unshare(CLONE_NEWTIME), "a time namespace");
    let text = set(AHEAD);
    must(
        enter("/proc/self/ns/time_for_children", CLONE_NEWTIME),
        "setns",
    );
    let own = must(File::open("/proc/self/ns/time"), "its file");
    let timer = must(call(Sys::timerfd_create, [BOOTTIME, 0]), "a timer");
    let due = asked(BOOTTIME) + Duration::from_secs(LATER);
    let setting = [0, 0, due.as_secs(), due.subsec_nanos().into()];
    let absolute = [timer, 1, setting.as_ptr() as u64, 0];
    must(call(Sys::timerfd_settime, absolute), "a time");
    let mut last = [Duration::ZERO; 2];
    move || {
        let start = now();
        let goes_on = start.iter().zip(&last).all(|(now, last)| now > last);
        expect(goes_on, true, "clocks that go on");
        expect(get("self", "timens_offsets"), text.clone(), "the offsets");
        let late = put("self", "timens_offsets", "monotonic 1 0");
        expect(late, Err(EACCES), "other offsets");
        cross(&own, AHEAD);
        let mut left = [0u64; 4];
        let before = asked(BOOTTIME);
        let args = [timer, left.as_mut_ptr() as u64];
        must(call(Sys::timerfd_gettime, args), "what is left");
        let [_, _, seconds, nanos] = std::hint::black_box(left);
        let left = Duration::new(seconds, nanos as u32);
        let runs_out = before + left..=asked(BOOTTIME) + left;
        expect(runs_out.contains(&due), true, "when its timer runs out");
        // Whoever starts here is in it as well.
        isolated(|| expect(now()[0] > start[0], true, "the clock of a child"));
        last = now();
    }
}

/// Is outside of the one that its children go into, whose clocks it sets anew
/// until the first of them is there under the third kernel.
pub fn for_children() -> impl FnMut() {
    must(unshare(CLONE_NEWTIME), "a time namespace");
    let mut round = 0;
    let mut text = get("self", "timens_offsets");
    move || {
        expect(get("self", "timens_offsets"), text.clone(), "the offsets");
        if round < 3 {
            text = set([DAY * (round + 1), DAY * 7]);
        } else {
            let start = now();
            isolated(|| {
                let inside = now();
                let least = [start[0] + DAY * 3, start[1] + DAY * 7];
                let is_ahead = inside[0] >= least[0] && inside[1] >= least[1];
                expect(is_ahead, true, "the clocks of a child");
                let own = must(File::open("/proc/self/ns/time"), "its file");
                cross(&own, [DAY * 3, DAY * 7]);
            });
            let late = put("self", "timens_offsets", "monotonic 1 0");
            expect(late, Err(EACCES), "other offsets");
            expect(now()[0] < start[0] + DAY, true, "the clock outside");
        }
        round += 1;
    }
}

/// Has moved its vDSO, by which the C library does not find it any more.
pub fn with_a_moved_vdso() -> impl FnMut() {
    const PAGE: u64 = 4096;
    const ANYWHERE: u64 = 0;
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    const MAY_MOVE_TO: u64 = 3;
    must(unshare(CLONE_NEWTIME), "a time namespace");
    set(AHEAD);
    must(
        enter("/proc/self/ns/time_for_children", CLONE_NEWTIME),
        "setns",
    );
    let function = symbol(CLOCK_GETTIME).expect("a clock_gettime in the vDSO") as u64;
    // SAFETY: a plain call.
    let image = unsafe { getauxval(AT_SYSINFO_EHDR) };
    let maps = must(fs::read_to_string("/proc/self/maps"), "maps");
    let line = maps.lines().find(|line| line.ends_with("[vdso]"));
    let range = line.and_then(|line| line.split(' ').next()?.split_once('-'));
    let (_, end) = range.expect("a vDSO in the maps");
    let end = u64::from_str_radix(end, 16).expect("where it ends");
    // Its data page comes right before it.
    let start = image - PAGE;
    let args = [ANYWHERE, end - start, 0, PRIVATE_ANONYMOUS, u64::MAX, 0];
    let place = must(call(Sys::mmap, args), "a place");
    for (from, to) in [(start, image), (image, end)] {
        let len = to - from;
        let args = [from, len, len, MAY_MOVE_TO, place + (from - start)];
        must(call(Sys::mremap, args), "mremap");
    }
    // SAFETY: the function is there now, and finds its data by the distance.
    let function: Function =
        unsafe { std::mem::transmute((place + (function - start)) as *const ()) };
    let mut last = AHEAD;
    move || {
        let now = CLOCKS.map(|clock| read(function, clock));
        let goes_on = now.iter().zip(&last).all(|(now, last)| now > last);
        expect(goes_on, true, "clocks that go on");
        last = now;
    }
}
