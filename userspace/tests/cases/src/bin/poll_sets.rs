//! Large poll and select sets with a pipe that becomes readable in another thread.

use std::fs::File;
use std::io::{pipe, Write};
use std::os::fd::AsRawFd;
use std::thread;
use std::time::Duration;

use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use cases::supervise::{close, ready, POLLHUP, POLLIN, POLLOUT};

const F_DUPFD: u64 = 0;
const HIGH: usize = 768;
const WORDS: usize = HIGH / u64::BITS as usize + 1;

fn main() {
    let mut zero = [0u64; 2];
    expect(
        call(Sys::ppoll, [0, 0, zero.as_mut_ptr() as u64, 0, 8]),
        Ok(0),
        "empty poll",
    );
    expect(
        call(Sys::pselect6, [0, 0, 0, 0, zero.as_mut_ptr() as u64, 0]),
        Ok(0),
        "empty select",
    );
    for path in ["/", "/proc/self/exe"] {
        let file = must(File::open(path), "open");
        expect(
            ready(file.as_raw_fd(), POLLIN | POLLOUT),
            POLLIN | POLLOUT,
            path,
        );
    }
    let (reader, mut writer) = must(pipe(), "pipe");
    let high = must(
        call(
            Sys::fcntl,
            [reader.as_raw_fd() as u64, F_DUPFD, HIGH as u64],
        ),
        "high descriptor",
    );
    expect(high, HIGH as u64, "first free number");
    let mut read = [0u64; WORDS];
    read[WORDS - 1] = 1;
    let mut timeout = [5u64, 0];
    let sender = thread::spawn(move || {
        thread::sleep(Duration::from_millis(10));
        must(writer.write_all(b"x"), "write");
    });
    let args = [
        high + 1,
        read.as_mut_ptr() as u64,
        0,
        0,
        timeout.as_mut_ptr() as u64,
        0,
    ];
    expect(call(Sys::pselect6, args), Ok(1), "select");
    expect(read[WORDS - 1], 1, "high bit");
    sender.join().expect("sender");
    let mut entries = [[u32::MAX, u32::MAX]; HIGH];
    for index in [0, HIGH - 1] {
        entries[index] = [high as u32, POLLIN];
    }
    let args = [
        entries.as_mut_ptr() as u64,
        HIGH as u64,
        zero.as_mut_ptr() as u64,
        0,
        8,
    ];
    expect(call(Sys::ppoll, args), Ok(2), "duplicates");
    for (index, entry) in entries.iter().enumerate() {
        let events = if index == 0 || index == HIGH - 1 {
            POLLIN | POLLHUP
        } else {
            0
        };
        expect(entry[1] >> 16, events, "poll result");
    }
    close(high as i32);
}
