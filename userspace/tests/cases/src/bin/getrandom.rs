//! `getrandom`: what it refuses, that no two calls, threads or processes get
//! the same bytes, and where a long call ends early.

use std::collections::HashSet;
use std::ffi::c_int;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;

use cases::identity::{expect, must};
use cases::raw::{call, Sys, EFAULT, EINVAL};
use cases::{fail, sys};

const NONBLOCK: u64 = 1;
const RANDOM: u64 = 2;
const INSECURE: u64 = 4;

const PAGE: usize = 4096;
const SIGALRM: c_int = 14;

/// `getrandom` into memory at `at`, which need not be there.
fn raw(at: u64, len: usize, flags: u64) -> Result<u64, i32> {
    call(Sys::getrandom, [at, len as u64, flags])
}

fn getrandom(bytes: &mut [u8], flags: u64) -> Result<u64, i32> {
    raw(bytes.as_mut_ptr() as u64, bytes.len(), flags)
}

fn main() {
    refusals();
    nothing_repeats();
    faults();
    long_calls();
}

fn refusals() {
    let mut bytes = [0; 16];
    for flags in [8, 1 << 31, RANDOM | INSECURE, NONBLOCK | RANDOM | INSECURE] {
        let what = format!("flags {flags:#x}");
        expect(getrandom(&mut bytes, flags), Err(EINVAL), &what);
        expect(raw(0, 0, flags), Err(EINVAL), &what);
    }
    for flags in [
        0,
        NONBLOCK,
        RANDOM,
        INSECURE,
        NONBLOCK | RANDOM,
        NONBLOCK | INSECURE,
    ] {
        bytes.fill(0);
        let what = format!("flags {flags:#x}");
        expect(getrandom(&mut bytes, flags), Ok(16), &what);
        expect(bytes == [0; 16], false, &what);
        expect(raw(0, 0, flags), Ok(0), "no bytes at all");
    }
}

/// Every aligned 16 bytes of calls of many lengths, in four threads and four
/// processes, are different.
fn nothing_repeats() {
    const SHARE: usize = 64 << 10;
    let gather = || {
        let mut all = Vec::new();
        for len in (1..).map(|call: usize| (16 * (call * call % 61)).max(16)) {
            let mut bytes = vec![0; len];
            expect(getrandom(&mut bytes, 0), Ok(len as u64), "a short call");
            all.extend(bytes);
            if all.len() >= SHARE {
                return all;
            }
        }
        unreachable!()
    };
    // The generator's state is warm when the children start.
    let mut all = gather();
    let children: Vec<_> = (0..4)
        .map(|_| {
            let (read_end, write_end) = sys::pipe_pair();
            let child = sys::spawn(|| i32::from(sys::write_all(write_end, &gather()).is_err()));
            // SAFETY: closes the parent's copy of the write end.
            unsafe { sys::close(write_end) };
            (child, read_end)
        })
        .collect();
    let threads: Vec<_> = (0..4).map(|_| thread::spawn(gather)).collect();
    all.extend(
        threads
            .into_iter()
            .flat_map(|thread| thread.join().unwrap()),
    );
    for (child, read_end) in children {
        all.extend(sys::read_to_end(read_end).unwrap_or_default());
        expect(sys::wait(child), 0, "a child");
    }
    if all.len() < 9 * SHARE {
        fail(format!("only {} bytes came", all.len()));
    }
    let mut seen = HashSet::new();
    for words in all.as_chunks::<16>().0 {
        if !seen.insert(words) {
            fail(format!("{words:x?} came twice"));
        }
    }
}

/// A call ends at the first byte it cannot write.
fn faults() {
    const READ_WRITE: u64 = 3;
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    let map = [
        0,
        4 * PAGE as u64,
        READ_WRITE,
        PRIVATE_ANONYMOUS,
        u64::MAX,
        0,
    ];
    let base = must(call(Sys::mmap, map), "mmap");
    let hole = base + 2 * PAGE as u64;
    must(call(Sys::munmap, [hole, PAGE as u64]), "munmap");
    for (before, len) in [(100, 300), (100, 200), (PAGE + 100, 3 * PAGE)] {
        let got = must(raw(hole - before as u64, len, 0), "up to a hole");
        // A kernel may stop a few bytes short of the hole.
        if got == 0 || got > before as u64 || got + 16 < before as u64 {
            fail(format!("{got} of {before} bytes before a hole"));
        }
    }
    for at in [hole, 0, 1 << 63] {
        for len in [1, 64, 3 * PAGE] {
            expect(raw(at, len, 0), Err(EFAULT), &format!("{len} at {at:#x}"));
        }
    }
}

static ALARMS: AtomicU32 = AtomicU32::new(0);

extern "C" fn on_alarm(_signal: c_int) {
    ALARMS.fetch_add(1, Ordering::Relaxed);
}

/// A call returns all it was asked for, however much that is, unless a
/// signal comes: then what it has, in whole pages.
fn long_calls() {
    let mut bytes = vec![0; 40 << 20];
    let len = bytes.len() as u64;
    expect(getrandom(&mut bytes, 0), Ok(len), "40 MiB");
    if bytes
        .chunks(PAGE)
        .any(|page| page.iter().all(|&byte| byte == 0))
    {
        fail("a page of zeros in 40 MiB");
    }

    sys::set_handler(SIGALRM, on_alarm as extern "C" fn(c_int) as usize, 0);
    let every = |micros: u64| [0, micros, 0, micros];
    let alarm = |timer: [u64; 4]| call(Sys::setitimer, [0, timer.as_ptr() as u64, 0]);
    must(alarm(every(2000)), "setitimer");
    let short = (0..20).find_map(|_| {
        let got = must(getrandom(&mut bytes, 0), "a call that a signal ends");
        (got < len).then_some(got)
    });
    must(alarm(every(0)), "setitimer");
    match short {
        Some(got) => expect(
            got % PAGE as u64,
            0,
            "what a call has when a signal ends it",
        ),
        None => fail("no signal ended a call for 40 MiB"),
    }
    expect(ALARMS.load(Ordering::Relaxed) > 0, true, "an alarm rang");
}
