//! `/dev/kmsg`, `/proc/kmsg` and the settings of the kernel's log: what a
//! message looks like, where a reader is, who wakes it, and who may speak.
//! The kernel may say something of its own at any time.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use cases::fail;
use cases::identity::{become_user, become_user_with, cap, expect, isolated, must, GROUP, USER};
use cases::pty;
use cases::raw::{call, Sys, EINVAL, EPERM};
use cases::supervise::{poll, ready, until, POLLIN};

const EAGAIN: i32 = 11;
const EACCES: i32 = 13;
const ESPIPE: i32 = 29;
const EPIPE: i32 = 32;

const POLLPRI: u32 = 2;
const POLLERR: u32 = 8;
const O_NONBLOCK: i32 = 0o4000;
const CAP_SYSLOG: u32 = 34;

const SEEK_SET: u64 = 0;
const SEEK_CUR: u64 = 1;
const SEEK_END: u64 = 2;
const SEEK_DATA: u64 = 3;

/// Actions of `syslog`.
const READ: u64 = 2;
const CLEAR: u64 = 5;
const CONSOLE_OFF: u64 = 6;
const CONSOLE_ON: u64 = 7;
const CONSOLE_LEVEL: u64 = 8;
const SIZE_BUFFER: u64 = 10;

const PRINTK: &str = "/proc/sys/kernel/printk";
const WRITERS: &str = "/proc/sys/kernel/printk_devkmsg";
const RESTRICT: &str = "/proc/sys/kernel/dmesg_restrict";

/// What a message of a program's own that names no facility adds to its
/// level.
const USER_FACILITY: u32 = 8;

fn main() {
    drain_console();
    let settings = [PRINTK, WRITERS, RESTRICT].map(|path| (path, setting(path)));
    set(WRITERS, "on\n");
    messages();
    places();
    waiting();
    limited();
    lines();
    levels();
    permissions();
    overrun();
    for (path, text) in settings {
        set(path, &text);
    }
}

/// Waits until the console has sent what the runner wrote: a message that the
/// kernel prints would cut into it.
fn drain_console() {
    let console = must(
        errno(OpenOptions::new().write(true).open("/dev/console")),
        "/dev/console",
    );
    must(pty::drain(console.as_raw_fd()), "draining the console");
}

fn setting(path: &str) -> String {
    fs::read_to_string(path).unwrap_or_else(|err| fail(format!("{path}: {err}")))
}

fn set(path: &str, text: &str) {
    fs::write(path, text).unwrap_or_else(|err| fail(format!("{text:?} to {path}: {err}")));
}

fn syslog(action: u64, buf: u64, len: usize) -> Result<u64, i32> {
    call(Sys::syslog, [action, buf, len as u64])
}

fn errno<T>(result: std::io::Result<T>) -> Result<T, i32> {
    result.map_err(|err| err.raw_os_error().unwrap_or(0))
}

fn open(path: &str, flags: i32) -> Result<File, i32> {
    errno(OpenOptions::new().read(true).custom_flags(flags).open(path))
}

/// Adds messages to the log, one a write.
fn writer() -> File {
    let opened = OpenOptions::new().write(true).open("/dev/kmsg");
    must(errno(opened), "/dev/kmsg")
}

fn say(text: &str) {
    let wrote = errno(writer().write(text.as_bytes()));
    expect(wrote, Ok(text.len()), &format!("a write of {text:?}"));
}

#[derive(Debug)]
struct Message {
    priority: u32,
    number: u64,
    micros: u64,
    text: String,
}

impl Message {
    /// Reads `priority,number,micros,flags;text`. Other fields may follow the
    /// flags, and lines about a device the text.
    fn parse(bytes: &[u8]) -> Option<Message> {
        let message = std::str::from_utf8(bytes).ok()?.strip_suffix('\n')?;
        let (head, rest) = message.split_once(';')?;
        let mut fields = head.split(',');
        let mut number = || fields.next()?.parse::<u64>().ok();
        let (priority, at, micros) = (number()?, number()?, number()?);
        ["-", "c", "+"].contains(&fields.next()?).then_some(())?;
        Some(Message {
            priority: priority as u32,
            number: at,
            micros,
            text: rest.lines().next().unwrap_or("").to_string(),
        })
    }
}

/// An opening of `/dev/kmsg` that does not wait.
struct Reader(File);

impl Reader {
    /// Before the oldest message.
    fn open() -> Reader {
        Reader(must(open("/dev/kmsg", O_NONBLOCK), "/dev/kmsg"))
    }

    fn at_end() -> Reader {
        let reader = Reader::open();
        expect(reader.seek(0, SEEK_END), Ok(0), "a seek to the end");
        reader
    }

    fn seek(&self, offset: u64, whence: u64) -> Result<u64, i32> {
        call(Sys::lseek, [self.0.as_raw_fd() as u64, offset, whence])
    }

    fn next(&self) -> Result<Message, i32> {
        let mut bytes = [0; 8192];
        let count = errno((&self.0).read(&mut bytes))?;
        let message = Message::parse(&bytes[..count]);
        Ok(message.unwrap_or_else(|| {
            let text = String::from_utf8_lossy(&bytes[..count]);
            fail(format!("no message: {text:?}"))
        }))
    }

    /// The next message that `wanted` is in, if any is there. A full log loses
    /// its oldest messages to new ones, and says `EPIPE` once to who was to
    /// read them.
    fn find(&self, wanted: &str) -> Option<Message> {
        loop {
            match self.next() {
                Ok(message) if message.text.contains(wanted) => return Some(message),
                Ok(_) | Err(EPIPE) => {}
                Err(EAGAIN) => return None,
                Err(errno) => fail(format!("a read failed with error {errno}")),
            }
        }
    }

    fn want(&self, wanted: &str) -> Message {
        self.find(wanted)
            .unwrap_or_else(|| fail(format!("no message with {wanted:?}")))
    }
}

/// What a read gives for what was written.
fn messages() {
    let found = fs::metadata("/dev/kmsg").unwrap();
    expect(
        (found.rdev(), found.mode() & 0o777),
        (1 << 8 | 11, 0o644),
        "the number and mode of /dev/kmsg",
    );
    let first = must(Reader::open().next(), "the oldest message");
    let reader = Reader::at_end();
    let mut last = first.number;
    for (written, priority, text) in [
        ("<3>kmsg: an error\n", USER_FACILITY + 3, "kmsg: an error"),
        ("<30>kmsg: of a daemon\n", 30, "kmsg: of a daemon"),
        (
            "<x>kmsg: no number\n",
            USER_FACILITY + 4,
            "<x>kmsg: no number",
        ),
        ("kmsg: no level\n", USER_FACILITY + 4, "kmsg: no level"),
        (
            "<6>kmsg: t\tb\\ é\u{1}~\n",
            USER_FACILITY + 6,
            "kmsg: t\\x09b\\x5c \\xc3\\xa9\\x01~",
        ),
        (
            "<6>kmsg: two\nlines\n",
            USER_FACILITY + 6,
            "kmsg: two\\x0alines",
        ),
    ] {
        say(written);
        let message = reader.want("kmsg: ");
        expect(
            (message.priority, message.text.as_str()),
            (priority, text),
            &format!("the message of {written:?}"),
        );
        if message.number <= last || message.micros < first.micros {
            fail(format!("after message {last} came {message:?}"));
        }
        last = message.number;
    }

    let longest = [b'k'; 1024];
    let wrote = errno(writer().write(&longest));
    expect(wrote, Ok(longest.len()), "a write of the longest message");
    let wrote = errno(writer().write(&[b'k'; 1025]));
    expect(wrote, Err(EINVAL), "a write of a longer one");

    // A message that does not fit is passed over.
    let reader = Reader::at_end();
    say("<7>kmsg: too long\n");
    let mut passed = 0;
    let left = loop {
        match errno((&reader.0).read(&mut [0; 4])) {
            Err(EINVAL) => passed += 1,
            left => break left,
        }
    };
    expect(
        (passed > 0, left),
        (true, Err(EAGAIN)),
        "reads of four bytes",
    );
    say("<7>kmsg: after it\n");
    expect(
        reader.want("kmsg: ").text.as_str(),
        "kmsg: after it",
        "the message after it",
    );

    // What the kernel says itself has no facility.
    set("/proc/sysrq-trigger", "h");
    let help = loop {
        match reader.next() {
            Ok(message) if message.text.to_lowercase().contains("sysrq") => break message,
            Ok(_) => {}
            Err(errno) => fail(format!("no help from the kernel: error {errno}")),
        }
    };
    if help.priority >= 8 {
        fail(format!("the kernel said {help:?}"));
    }
}

/// Where each opening is, and where `lseek` puts it.
fn places() {
    let (early, late) = (Reader::at_end(), Reader::open());
    say("<7>kmsg: one\n");
    let one = early.want("kmsg: one").number;
    expect(late.want("kmsg: one").number, one, "another opening's");
    expect(early.find("kmsg").is_none(), true, "nothing more");

    expect(early.seek(0, SEEK_SET), Ok(0), "a seek to the start");
    expect(early.want("kmsg: one").number, one, "a message read again");
    expect(early.seek(1, SEEK_SET), Err(ESPIPE), "a seek to byte 1");
    expect(early.seek(0, SEEK_CUR), Err(EINVAL), "a seek to here");

    must(syslog(CLEAR, 0, 0), "a clear");
    say("<7>kmsg: two\n");
    expect(early.seek(0, SEEK_DATA), Ok(0), "a seek past the clear");
    expect(
        early.want("kmsg: ").text.as_str(),
        "kmsg: two",
        "the first message since the clear",
    );
    expect(early.seek(0, SEEK_SET), Ok(0), "a seek before the clear");
    early.want("kmsg: one");
}

/// A message wakes those who wait for one.
fn waiting() {
    let reader = Reader::at_end();
    let polled = reader.0.as_raw_fd();
    until("a log all read", || {
        while reader.next().is_ok() {}
        ready(polled, POLLIN) == 0
    });

    let (sender, heard) = mpsc::channel();
    let polls = sender.clone();
    thread::spawn(move || loop {
        let events = poll(polled, POLLIN, Duration::from_secs(10));
        if events == 0 || reader.find("kmsg: wake up").is_some() {
            return polls.send(("poll", events == POLLIN));
        }
    });
    let reads = sender.clone();
    let mut blocking = must(open("/dev/kmsg", 0), "/dev/kmsg");
    must(
        call(Sys::lseek, [blocking.as_raw_fd() as u64, 0, SEEK_END]),
        "a seek to the end",
    );
    thread::spawn(move || loop {
        let mut bytes = [0; 8192];
        let count = blocking.read(&mut bytes).unwrap();
        let message = Message::parse(&bytes[..count]).expect("a message");
        if message.text == "kmsg: wake up" {
            return reads.send(("read", true));
        }
    });
    thread::spawn(move || loop {
        let mut bytes = [0u8; 8192];
        let taken = syslog(READ, bytes.as_mut_ptr() as u64, bytes.len());
        let text = String::from_utf8_lossy(&bytes[..must(taken, "syslog") as usize]);
        if text.ends_with("] kmsg: wake up\n") {
            return sender.send(("syslog", true));
        }
    });

    // Time for them to go to sleep.
    thread::sleep(Duration::from_millis(50));
    say("<7>kmsg: wake up\n");
    for _ in 0..3 {
        match heard.recv_timeout(Duration::from_secs(10)) {
            Ok((_, true)) => {}
            got => fail(format!("a reader that waits: {got:?}")),
        }
    }
}

/// How much one opening may say.
fn limited() {
    let burst = |writers: &str| {
        set(WRITERS, writers);
        let reader = Reader::at_end();
        let mut log = writer();
        for number in 0..15 {
            let text = format!("<7>kmsg: burst {number}\n");
            expect(errno(log.write(text.as_bytes())), Ok(text.len()), "a burst");
        }
        drop(log);
        let mut count = 0;
        let mut missed = None;
        while let Some(message) = reader.find("kmsg") {
            match message.text.contains("kmsg: burst") {
                true => count += 1,
                false => missed = Some(message),
            }
        }
        (count, missed)
    };
    let (count, missed) = burst("ratelimit\n");
    let told = missed
        .as_ref()
        .is_some_and(|message| message.priority == 4 && message.text.contains(" 5 "));
    if count != 10 || !told {
        fail(format!("{count} of 15 messages came, and then {missed:?}"));
    }
    let (count, missed) = burst("on\n");
    if count != 15 || missed.is_some() {
        fail(format!(
            "{count} of 15 came without a limit, and {missed:?}"
        ));
    }
    set(WRITERS, "off\n");
    expect(setting(WRITERS).as_str(), "off\n", "the setting");
    expect(
        open("/dev/kmsg", 0).map(drop),
        Err(EPERM),
        "a log that is off",
    );
    expect(
        errno(fs::write(WRITERS, "some\n")),
        Err(EINVAL),
        "no such setting",
    );
    set(WRITERS, "on\n");
}

/// `/proc/kmsg`, which gives each message once as lines of text.
fn lines() {
    let mut log = must(open("/proc/kmsg", O_NONBLOCK), "/proc/kmsg");
    let mode = fs::metadata("/proc/kmsg").unwrap().mode() & 0o777;
    expect(mode, 0o400, "the mode of /proc/kmsg");
    let fd = log.as_raw_fd();
    until("a log all read", || {
        while errno(log.read(&mut [0; 8192])) != Err(EAGAIN) {}
        ready(fd, POLLIN) == 0
    });
    say("<5>kmsg: two\nlines\n");
    expect(ready(fd, POLLIN), POLLIN, "poll of a new message");
    // In pieces that end anywhere.
    let mut text = Vec::new();
    let mut piece = [0; 7];
    loop {
        match errno(log.read(&mut piece)) {
            Ok(count) => text.extend_from_slice(&piece[..count]),
            Err(EAGAIN) => break,
            Err(errno) => fail(format!("a read of /proc/kmsg failed with {errno}")),
        }
    }
    let text = String::from_utf8(text).unwrap();
    let mut ours = text.lines().filter_map(|line| {
        let (time, text) = line.strip_prefix("<13>[")?.split_once("] ")?;
        time.trim().parse::<f64>().ok().map(|time| (time, text))
    });
    match (ours.next(), ours.next(), ours.next()) {
        (Some((one, "kmsg: two")), Some((two, "lines")), None) if one == two => {}
        _ => fail(format!("/proc/kmsg has {text:?}")),
    }
}

/// `/proc/sys/kernel/printk`.
fn levels() {
    let numbers = || -> Vec<u32> {
        let text = setting(PRINTK);
        text.split('\t')
            .map(|number| number.trim_end().parse().unwrap())
            .collect()
    };
    let before = numbers();
    expect(before.len(), 4, "the count of levels");
    set(PRINTK, "6");
    expect(numbers(), [&[6], &before[1..]].concat(), "one level set");
    set(PRINTK, "5 3\n");
    expect(
        numbers(),
        [&[5, 3], &before[2..]].concat(),
        "two levels set",
    );
    let reader = Reader::at_end();
    say("kmsg: of the usual level\n");
    let usual = reader.want("kmsg: ").priority;
    expect(usual, USER_FACILITY + 3, "the usual level");

    let shown = |what: &str, want: u32| expect(numbers()[0], want, what);
    must(syslog(CONSOLE_LEVEL, 0, 4), "a level");
    shown("the console's level", 4);
    must(syslog(CONSOLE_OFF, 0, 0), "a silent console");
    must(syslog(CONSOLE_OFF, 0, 0), "a silent console again");
    shown("a silent console's level", before[2]);
    must(syslog(CONSOLE_ON, 0, 0), "a console that is not");
    shown("the level from before", 4);
}

/// Who may look at the log.
fn permissions() {
    let read = |path| open(path, O_NONBLOCK).map(drop);
    let write = || errno(OpenOptions::new().write(true).open("/dev/kmsg")).map(drop);
    set(RESTRICT, "1");
    isolated(|| {
        become_user(USER, GROUP, &[]);
        expect(read("/dev/kmsg"), Err(EPERM), "a user's read");
        expect(read("/proc/kmsg"), Err(EACCES), "a user's /proc/kmsg");
        expect(write(), Err(EACCES), "a user's write");
    });
    isolated(|| {
        become_user_with(USER, GROUP, &[], cap(CAP_SYSLOG));
        expect(read("/dev/kmsg"), Ok(()), "a read with CAP_SYSLOG");
    });
    set(RESTRICT, "0");
    isolated(|| {
        become_user(USER, GROUP, &[]);
        expect(read("/dev/kmsg"), Ok(()), "a user's read where all may");
        expect(read("/proc/kmsg"), Err(EACCES), "/proc/kmsg even so");
        let size = syslog(SIZE_BUFFER, 0, 0);
        expect(size.is_ok(), true, "a user's syslog where all may");
        expect(syslog(CLEAR, 0, 0), Err(EPERM), "a user's clear");
    });
}

/// A reader that the log has gone past hears of it once.
fn overrun() {
    let size = must(syslog(SIZE_BUFFER, 0, 0), "the size of the log") as usize;
    let reader = Reader::at_end();
    say("<7>kmsg: soon gone\n");
    let mut log = writer();
    let text = format!("<7>{:1000}\n", "kmsg: filling");
    for _ in 0..size / 1000 + 16 {
        must(errno(log.write(text.as_bytes())), "a write");
    }
    let events = ready(reader.0.as_raw_fd(), POLLIN | POLLPRI);
    expect(events, POLLIN | POLLPRI | POLLERR, "poll after the overrun");
    let next = |what: &str| reader.next().map_err(|errno| (what.to_string(), errno));
    expect(
        next("gone").map(|message| message.text),
        Err(("gone".to_string(), EPIPE)),
        "the first read",
    );
    let (one, two) = (next("one").unwrap(), next("two").unwrap());
    if two.number != one.number + 1 || !one.text.starts_with("kmsg: filling") {
        fail(format!("messages {} and {} follow", one.number, two.number));
    }
}
