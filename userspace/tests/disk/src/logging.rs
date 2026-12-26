//! Readers of the kernel's log that stay under one kernel after another. Each
//! goes on with the next message, whichever kernel said that.

use std::fs::File;
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;

use cases::fail;
use cases::identity::{expect, must};
use cases::pty::{self, POLLIN};
use cases::raw::{call, Sys};
use cases::sys::{self, Pid};

use crate::{open, sleeps, KERNELS};

const O_NONBLOCK: i32 = 0o4000;
const LOG: &str = "/dev/kmsg";
/// What each kernel says first.
const BEGINS: &str = "Epitaph kernel entered ";

/// Adds a message, from an opening of its own, as one may add so many.
fn say(text: &str) {
    must(std::fs::write(LOG, format!("<5>{text}")), LOG);
}

/// The next message, with its number, or nothing at the end.
fn next(log: &mut File) -> Option<(u64, String)> {
    let mut bytes = [0; 8192];
    let len = match log.read(&mut bytes) {
        Err(why) if why.kind() == ErrorKind::WouldBlock => return None,
        read => must(read, "reading the log"),
    };
    let line = String::from_utf8_lossy(&bytes[..len]);
    let number = line.split(',').nth(1).and_then(|at| at.parse().ok());
    match (number, line.split_once(';')) {
        (Some(number), Some((_, text))) => Some((number, text.trim_end().into())),
        _ => fail(format!("no message: {line:?}")),
    }
}

/// Reads up to the end under each kernel. The numbers have no gap, and the next
/// kernel begins after what programs said under the last one.
pub fn reads_on() -> impl FnMut() {
    let options = &mut File::options();
    let mut log = open(LOG, options.read(true).custom_flags(O_NONBLOCK));
    let mut last = None;
    let mut number = 0;
    move || {
        if last.is_some() {
            let events = pty::poll(log.as_raw_fd(), 0) & POLLIN;
            expect(events, POLLIN, "there is something to read");
        }
        let mut texts = Vec::new();
        while let Some((at, text)) = next(&mut log) {
            if let Some(last) = last {
                expect(at, last + 1, "the number of a message");
            }
            last = Some(at);
            texts.push(text);
        }
        let place = |wanted: &str| texts.iter().position(|text| text.starts_with(wanted));
        if number > 0 {
            let said = place(&format!("logging: under kernel {number}"));
            let begins = place(BEGINS);
            let is_whole = said.is_some() && said < begins;
            expect(is_whole, true, "one kernel after the other");
            let begun = texts.iter().filter(|text| text.starts_with(BEGINS));
            expect(begun.count(), 1, "kernels since the last one");
        }
        number += 1;
        say(&format!("logging: under kernel {number}"));
        if number > KERNELS {
            // One that opens it now reads what an earlier kernel said, too.
            must(log.seek(SeekFrom::Start(0)), "the start of the log");
            let all = std::iter::from_fn(|| next(&mut log));
            let begun = all.filter(|(_, text)| text.starts_with(BEGINS)).count();
            expect(begun > 1, true, "kernels in the log");
        }
    }
}

/// Has children wait in `read` for a message that comes under the next kernel.
pub fn waits() -> impl FnMut() {
    let mut waiting: Option<Pid> = None;
    let mut number = 0;
    move || {
        number += 1;
        if let Some(reader) = waiting.take() {
            let args = [reader as u64, 0, sys::WNOHANG as u64, 0];
            expect(call(Sys::wait4, args), Ok(0), "the reader still waits");
            say(&format!("logging: for reader {number}"));
            expect(sys::exit_code(sys::wait(reader)), Some(0), "a reader");
        }
        if number <= KERNELS {
            let reader = sys::spawn(|| waits_for(number + 1));
            sleeps(reader);
            waiting = Some(reader);
        }
    }
}

/// Reads on until the message for reader `number` is there, and misses none.
fn waits_for(number: u32) -> i32 {
    let mut log = open(LOG, File::options().read(true));
    must(log.seek(SeekFrom::End(0)), "the end of the log");
    let wanted = format!("logging: for reader {number}");
    let mut last: Option<u64> = None;
    let mut kernels = 0;
    while let Some((at, text)) = next(&mut log) {
        expect(last.is_none_or(|last| at == last + 1), true, "a number");
        last = Some(at);
        kernels += u32::from(text.starts_with(BEGINS));
        if text == wanted {
            break;
        }
    }
    expect(kernels, 1, "kernels that began meanwhile");
    0
}

/// Reads a part of a line of `/proc/kmsg`, which has one reader for the whole
/// machine, and the rest under the next kernel.
pub fn reads_lines() -> impl FnMut() {
    const LINES: &str = "/proc/kmsg";
    const PART: &str = "logging: one part";
    let options = &mut File::options();
    let mut lines = open(LINES, options.read(true).custom_flags(O_NONBLOCK));
    let mut number = 0;
    move || {
        if number > 0 {
            let wanted = format!(" and another {number}\n");
            let mut rest = vec![0; wanted.len()];
            must(lines.read_exact(&mut rest), LINES);
            let rest = String::from_utf8_lossy(&rest).into_owned();
            expect(rest, wanted, "the rest of a line");
        }
        number += 1;
        let mut bytes = [0; 4096];
        while lines.read(&mut bytes).is_ok() {}
        say(&format!("{PART} and another {number}"));
        let mut text = Vec::new();
        while !text.ends_with(PART.as_bytes()) {
            let mut byte = [0];
            must(lines.read_exact(&mut byte), LINES);
            text.push(byte[0]);
        }
    }
}

/// `syslog` does not show what somebody cleared under an earlier kernel.
pub fn clears() -> impl FnMut() {
    const READ_ALL: u64 = 3;
    const CLEAR: u64 = 5;
    let mut number = 0;
    move || {
        if number > 0 {
            let mut text = vec![0; 1 << 20];
            let args = [READ_ALL, text.as_mut_ptr() as u64, text.len() as u64];
            let len = must(call(Sys::syslog, args), "syslog");
            let text = String::from_utf8_lossy(&text[..len as usize]);
            let has = |when: &str| text.contains(&format!("logging: {when} clear {number}\n"));
            expect([has("before"), has("after")], [false, true], "what is left");
            expect(text.contains(BEGINS), true, "what the kernel says");
        }
        number += 1;
        say(&format!("logging: before clear {number}"));
        must(call(Sys::syslog, [CLEAR, 0, 0]), "clearing the log");
        say(&format!("logging: after clear {number}"));
    }
}
