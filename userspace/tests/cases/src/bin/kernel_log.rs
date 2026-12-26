//! `syslog`: the kernel's log by lines, what is left of it, and who may have
//! it.

use std::fs;

use cases::fail;
use cases::identity::{become_user, expect, isolated, must};
use cases::raw::{call, Sys, EINVAL, EPERM};

const READ_ALL: u64 = 3;
const READ_CLEAR: u64 = 4;
const CLEAR: u64 = 5;
const CONSOLE_OFF: u64 = 6;
const CONSOLE_ON: u64 = 7;
const CONSOLE_LEVEL: u64 = 8;
const SIZE_UNREAD: u64 = 9;
const SIZE_BUFFER: u64 = 10;

fn syslog(action: u64, buf: u64, len: i32) -> Result<u64, i32> {
    call(Sys::syslog, [action, buf, len as u64])
}

fn read(action: u64, room: usize) -> String {
    let mut text = vec![0u8; room];
    let len = must(
        syslog(action, text.as_mut_ptr() as u64, room as i32),
        "syslog",
    );
    text.truncate(len as usize);
    String::from_utf8_lossy(&text).into_owned()
}

/// Whether `line` is `<level>[seconds.micros] text`.
fn is_record(line: &str) -> bool {
    let parts = line
        .strip_prefix('<')
        .and_then(|rest| rest.split_once(">["));
    let Some((level, (time, _))) =
        parts.and_then(|(level, rest)| Some((level, rest.split_once("] ")?)))
    else {
        return false;
    };
    level.parse::<u32>().is_ok() && time.trim().parse::<f64>().is_ok()
}

fn main() {
    // Whoever ran before may have cleared the log.
    must(fs::write("/dev/kmsg", "a line for the log\n"), "/dev/kmsg");
    let size = must(syslog(SIZE_BUFFER, 0, 0), "the size of the log") as usize;
    let all = read(READ_ALL, size);
    let wrong = all.lines().find(|line| !is_record(line));
    if all.is_empty() || wrong.is_some() || !all.ends_with('\n') {
        fail(format!(
            "the log of {} bytes has the line {wrong:?}",
            all.len()
        ));
    }
    // As many whole lines from the end as fit.
    let some = read(READ_ALL, 200);
    if some.is_empty() || some.len() > 200 || !some.lines().all(is_record) {
        fail(format!("the end of the log is {some:?}"));
    }
    must(syslog(SIZE_UNREAD, 0, 0), "what nobody has read");

    let mut byte = 0u8;
    let at = &mut byte as *mut u8 as u64;
    expect(syslog(READ_ALL, at, 0), Ok(0), "a read of nothing");
    expect(syslog(READ_ALL, 0, 1), Err(EINVAL), "a read to nowhere");
    expect(syslog(READ_ALL, at, -1), Err(EINVAL), "a negative size");
    expect(syslog(11, 0, 0), Err(EINVAL), "no such action");
    expect(syslog(CONSOLE_LEVEL, 0, 9), Err(EINVAL), "no such level");
    expect(syslog(CONSOLE_OFF, 0, 0), Ok(0), "a silent console");
    expect(syslog(CONSOLE_ON, 0, 0), Ok(0), "and one that is not");
    isolated(|| {
        become_user(1234, 1234, &[]);
        for action in [READ_ALL, READ_CLEAR, CLEAR, SIZE_UNREAD, SIZE_BUFFER] {
            expect(syslog(action, at, 1), Err(EPERM), "a user's call");
        }
    });

    // Other messages may come meanwhile.
    read(READ_CLEAR, size);
    let left = read(READ_ALL, size);
    if left.len() >= all.len() {
        fail("the log has everything after it was cleared");
    }
}
