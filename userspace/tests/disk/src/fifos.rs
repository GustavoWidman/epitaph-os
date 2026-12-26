//! FIFOs that stay open under one kernel after another. Whoever opens one by a
//! name meets those that have had it open since an earlier kernel.

use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;

use cases::identity::{expect, must};
use cases::pty::{self, POLLHUP, POLLIN};
use cases::raw::{at, call, text, Sys, CWD};
use cases::sys::{self, Pid};

use crate::{open, sleeps, KERNELS};

const O_NONBLOCK: i32 = 0o4000;

fn new(path: &str) {
    const FIFO: u64 = 0o010_640;
    must(call(Sys::mknodat, [CWD, at(&text(path)), FIFO, 0]), path);
}

fn reader(path: &str) -> File {
    open(path, File::options().read(true).custom_flags(O_NONBLOCK))
}

fn writer(path: &str) -> File {
    open(path, File::options().write(true))
}

/// What there is to read.
fn all_of(mut file: &File) -> String {
    let mut bytes = [0; 256];
    let len = match file.read(&mut bytes) {
        Err(why) if why.kind() == ErrorKind::WouldBlock => 0,
        read => must(read, "reading a FIFO"),
    };
    String::from_utf8_lossy(&bytes[..len]).into_owned()
}

fn events_of(file: &File) -> i16 {
    pty::poll(file.as_raw_fd(), 0) & (POLLIN | POLLHUP)
}

/// Has one with two names, one without a name, and ends whose other side is
/// gone or was never there.
pub fn meets(place: &str) -> impl FnMut() {
    let [named, other, removed, early, left] =
        ["fifo", "fifo-too", "fifo-gone", "fifo-early", "fifo-left"]
            .map(|name| format!("{place}/{name}"));
    [&named, &removed, &early, &left]
        .into_iter()
        .for_each(|path| new(path));
    must(fs::hard_link(&named, &other), &other);
    let both = |path: &str| open(path, File::options().read(true).write(true));
    let first = reader(&named);
    let gone = both(&removed);
    must(fs::remove_file(&removed), &removed);
    let through = format!("/proc/self/fd/{}", gone.as_raw_fd());
    // No writer has come, which is no end yet.
    let early_reader = reader(&early);
    let left_reader = reader(&left);
    must(writer(&left).write_all(b"the last"), &left);
    let mut number = 0;
    move || {
        if number > 0 {
            // What was written under the last kernel comes first.
            must(writer(&other).write_all(b" and new"), &other);
            let wanted = format!("old {number} and new");
            expect(all_of(&first), wanted, "the bytes of a FIFO");
            must(both(&through).write_all(b" and new"), &through);
            let wanted = format!("gone {number} and new");
            expect(all_of(&gone), wanted, "the bytes of one without a name");
        }
        expect(events_of(&early_reader), 0, "a reader before any writer");
        expect(
            events_of(&left_reader),
            POLLIN | POLLHUP,
            "one that is left",
        );
        number += 1;
        must(write!(writer(&named), "old {number}"), &named);
        must(write!(&gone, "gone {number}"), &removed);
        if number > KERNELS {
            drop(writer(&early));
            expect(events_of(&early_reader), POLLHUP, "a writer came and went");
            expect(all_of(&left_reader), "the last".into(), "what is left");
            expect(events_of(&left_reader), POLLHUP, "the end");
        }
    }
}

/// Has children wait in `open` for the other side, and in `read` for bytes.
/// Each gets that under the next kernel.
pub fn waits(place: &str) -> impl FnMut() {
    let paths = ["to-read", "to-write", "to-hear"].map(|name| format!("{place}/{name}"));
    paths.iter().for_each(|path| new(path));
    let mut kept = open(&paths[2], File::options().read(true).write(true));
    let mut waiting: Option<[Pid; 3]> = None;
    let mut number = 0;
    move || {
        let [to_read, to_write, to_hear] = &paths;
        number += 1;
        if let Some(children) = waiting.take() {
            for child in children {
                let args = [child as u64, 0, sys::WNOHANG as u64, 0];
                expect(call(Sys::wait4, args), Ok(0), "one still waits");
            }
            must(writer(to_read).write_all(b"bytes"), to_read);
            expect(hears(to_write), 0, "what a writer wrote");
            must(kept.write_all(b"bytes"), to_hear);
            for child in children {
                expect(sys::exit_code(sys::wait(child)), Some(0), "one that waited");
            }
        }
        if number <= KERNELS {
            let children = [
                sys::spawn(|| hears(to_read)),
                sys::spawn(|| {
                    must(writer(to_write).write_all(b"bytes"), to_write);
                    0
                }),
                sys::spawn(|| hears(to_hear)),
            ];
            children.into_iter().for_each(sleeps);
            waiting = Some(children);
        }
    }
}

/// Reads five bytes from the FIFO at `path`, and waits for whoever writes them.
fn hears(path: &str) -> i32 {
    let mut bytes = [0; 5];
    must(
        open(path, File::options().read(true)).read_exact(&mut bytes),
        path,
    );
    expect(&bytes, b"bytes", "what comes through a FIFO");
    0
}
