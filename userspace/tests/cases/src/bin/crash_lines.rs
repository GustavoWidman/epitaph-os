//! Programs that crash one after the other do not push what the log had
//! before out of it.

use std::fs;
use std::time::Instant;

use cases::identity::{become_user, expect, must};
use cases::raw::{call, Sys};
use cases::sys;

const READ_ALL: u64 = 3;
const SIZE_BUFFER: u64 = 10;
const SIGSEGV: i32 = 11;
const CRASHES: usize = 300;

/// Linux and Epitaph allow this many lines in each of these periods.
const BURST: usize = 10;
const PERIOD_SECONDS: usize = 5;

fn log() -> String {
    let size = must(call(Sys::syslog, [SIZE_BUFFER, 0, 0]), "the log's size");
    let mut text = vec![0u8; size as usize];
    let args = [READ_ALL, text.as_mut_ptr() as u64, size];
    let len = must(call(Sys::syslog, args), "the log");
    text.truncate(len as usize);
    String::from_utf8_lossy(&text).into_owned()
}

fn main() {
    let mark = format!("crash_lines {} starts", std::process::id());
    // Without the end of its line Linux shows it only once another came.
    must(fs::write("/dev/kmsg", format!("{mark}\n")), "/dev/kmsg");
    let start = Instant::now();
    for _ in 0..CRASHES {
        let child = sys::spawn(|| {
            become_user(1000, 100, &[]);
            // SAFETY: nothing is mapped there, which ends the child.
            unsafe { std::ptr::without_provenance_mut::<u8>(8).write_volatile(0) };
            0
        });
        expect(sys::wait(child) & 0x7f, SIGSEGV, "how a child ended");
    }
    let periods = start.elapsed().as_secs() as usize / PERIOD_SECONDS + 2;
    let log = log();
    let after = log.split_once(&mark);
    let (_, after) = after.unwrap_or_else(|| cases::fail("the log lost the first line"));
    let lines = after
        .lines()
        .filter(|line| line.contains("process killed pid=") || line.contains(": segfault at "));
    let lines = lines.count();
    if lines > BURST * periods {
        cases::fail(format!("{CRASHES} crashes left {lines} lines"));
    }
}
