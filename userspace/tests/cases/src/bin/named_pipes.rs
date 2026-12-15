//! FIFOs in a filesystem, and files opened again through the links of
//! `/proc/self/fd`, which stand for the file and not for its name.

use std::fmt::Display;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::thread;
use std::time::Duration;

use cases::fail;
use cases::identity::{become_user, expect, isolated};
use cases::net::poll_one;
use cases::pty::{control, TCGETS};
use cases::raw::{at, call, text, Sys, CWD, EACCES, ENOTTY, ENXIO, EPERM};
use cases::sys;

const FIFO: &str = "/tmp/fifo";
const S_IFIFO: u64 = 0o010000;
const FIONREAD: u64 = 0x541b;
const O_NONBLOCK: i32 = 0o4000;
const POLLIN: i16 = 1;
const POLLHUP: i16 = 16;

fn must<T>(result: Result<T, impl Display>, what: &str) -> T {
    result.unwrap_or_else(|err| fail(format!("{what} failed: {err}")))
}

fn open(reads: bool, writes: bool, flags: i32) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(reads).write(writes).custom_flags(flags);
    options.open(FIFO)
}

/// Each side of an open waits for the other.
fn meeting() {
    let writer = thread::spawn(|| {
        let mut writer = must(open(false, true, 0), "an open to write");
        must(writer.write_all(b"through the fifo"), "a write");
    });
    thread::sleep(Duration::from_millis(50));
    expect(writer.is_finished(), false, "a writer without a reader");
    let mut reader = must(open(true, false, 0), "an open to read");
    let mut read = String::new();
    must(reader.read_to_string(&mut read), "a read");
    expect(read, "through the fifo".into(), "what came through");
    must(writer.join().map_err(|_| "panic"), "the writer");
}

/// Neither waits with `O_NONBLOCK`.
fn not_waiting() {
    let alone = open(false, true, O_NONBLOCK).map_err(|err| err.raw_os_error());
    expect(alone.err(), Some(Some(ENXIO)), "a writer alone");
    let mut reader = must(open(true, false, O_NONBLOCK), "a reader alone");
    let ask = |file: &File| must(poll_one(file, POLLIN, 0), "poll");
    expect(ask(&reader), 0, "a reader before any writer");
    let mut byte = [0];
    expect(must(reader.read(&mut byte), "a read"), 0, "a read alone");

    let mut writer = must(open(false, true, O_NONBLOCK), "a writer with a reader");
    let early = reader.read(&mut byte).map_err(|err| err.kind());
    expect(early, Err(ErrorKind::WouldBlock), "a read of nothing yet");
    must(writer.write_all(b"x"), "a write");
    expect(ask(&reader), POLLIN, "a reader with a byte");
    drop(writer);
    expect(ask(&reader), POLLIN | POLLHUP, "a reader left alone");
    expect(must(reader.read(&mut byte), "a read"), 1, "the byte left");
    expect(must(reader.read(&mut byte), "a read"), 0, "the end");

    // One that opens both ends waits for nobody and never sees the end.
    drop(reader);
    let mut both = must(open(true, true, 0), "an open of both ends");
    must(both.write_all(b"y"), "a write to itself");
    expect(must(both.read(&mut byte), "a read"), 1, "its own byte");
    expect(ask(&both), 0, "both ends with nothing");
    let file_type = must(both.metadata(), "fstat").file_type();
    expect(file_type.is_fifo(), true, "the type of an open fifo");
}

/// A pipe without a name, opened again by what `/proc` calls it.
fn nameless() {
    let (read, write) = sys::pipe_pair();
    // SAFETY: the descriptors are new and nobody else's.
    let (mut reader, writer) = unsafe { (File::from_raw_fd(read), File::from_raw_fd(write)) };
    let link = |file: &File| format!("/proc/self/fd/{}", file.as_raw_fd());
    let again = OpenOptions::new().write(true).open(link(&writer));
    let mut again = must(again, "a pipe opened again");
    let inode = must(writer.metadata(), "fstat").ino();
    expect(must(again.metadata(), "fstat").ino(), inode, "its inode");
    let stat = must(fs::metadata(link(&reader)), "stat of the link");
    expect(
        (stat.ino(), stat.file_type().is_fifo()),
        (inode, true),
        "it",
    );
    let name = must(fs::read_link(link(&again)), "its name");
    expect(name, format!("pipe:[{inode}]").into(), "its name");

    drop(writer);
    must(again.write_all(b"again"), "a write to it");
    drop(again);
    let mut read = String::new();
    must(reader.read_to_string(&mut read), "a read");
    expect(read, "again".into(), "what came through");
}

/// A pipe without a name belongs to who made it, who may give it away: then
/// only its new owner opens it again.
fn owned() {
    isolated(|| {
        become_user(1000, 1000, &[]);
        let (read, write) = sys::pipe_pair();
        // SAFETY: the descriptors are new and nobody else's.
        let files = unsafe { [File::from_raw_fd(read), File::from_raw_fd(write)] };
        for file in &files {
            let stat = must(file.metadata(), "fstat");
            expect((stat.uid(), stat.gid()), (1000, 1000), "its owner");
            expect(stat.mode(), S_IFIFO as u32 | 0o600, "its mode");
        }
        let given = call(Sys::fchown, [write as u64, 33, u64::MAX]);
        expect(given, Err(EPERM), "a chown by no root");
    });
    isolated(|| {
        let (read, write) = sys::pipe_pair();
        must(call(Sys::fchown, [write as u64, 1000, 33]), "fchown");
        must(call(Sys::fchmod, [read as u64, 0o400]), "fchmod");
        // SAFETY: the descriptor is new and nobody else's.
        let file = unsafe { File::from_raw_fd(read) };
        let stat = must(file.metadata(), "fstat");
        expect((stat.uid(), stat.gid()), (1000, 33), "its new owner");
        expect(stat.mode(), S_IFIFO as u32 | 0o400, "its new mode");
        become_user(1000, 1000, &[]);
        let again = |fd: i32, writes: bool| {
            let mut options = OpenOptions::new();
            options.read(!writes).write(writes);
            let opened = options.open(format!("/proc/self/fd/{fd}"));
            opened.map(|_| ()).map_err(|err| err.raw_os_error())
        };
        expect(again(read, false), Ok(()), "its owner reading it");
        expect(
            again(write, true),
            Err(Some(EACCES)),
            "its owner writing it",
        );
    });
}

/// Either end tells how many bytes wait in the pipe.
fn filled() {
    let mut both = must(open(true, true, 0), "an open to read and write");
    let (read, write) = sys::pipe_pair();
    for (reads, writes) in [(both.as_raw_fd(), both.as_raw_fd()), (read, write)] {
        let waiting = |fd| {
            let mut count = 0u32;
            let asked = control(fd, FIONREAD, &raw mut count as u64);
            asked.map(|_| count)
        };
        expect(waiting(reads), Ok(0), "an empty pipe");
        let sent = call(Sys::write, [writes as u64, b"three".as_ptr() as u64, 5]);
        expect(sent, Ok(5), "a write");
        expect(waiting(reads), Ok(5), "bytes to read");
        expect(waiting(writes), Ok(5), "bytes written");
        expect(control(reads, TCGETS, 0), Err(ENOTTY), "another request");
    }
    must(both.read_exact(&mut [0; 5]), "a read");
}

/// A file that was removed while it is open.
fn removed() {
    let path = "/tmp/removed";
    must(fs::write(path, "still here"), "a file");
    let file = must(File::open(path), "open");
    must(fs::remove_file(path), "unlink");
    let link = format!("/proc/self/fd/{}", file.as_raw_fd());
    let read = must(fs::read_to_string(&link), "a removed file opened again");
    expect(read, "still here".into(), "what it holds");
    // Its directory and what lies there are found through a link too.
    let here = must(File::open("/proc/self"), "/proc/self");
    let status = format!("/proc/self/fd/{}/status", here.as_raw_fd());
    expect(fs::read_to_string(status).is_ok(), true, "a name below one");
    let below = fs::read_to_string(format!("{link}/below")).map_err(|err| err.kind());
    expect(below, Err(ErrorKind::NotADirectory), "a name below a file");
}

fn main() {
    let _ = fs::remove_file(FIFO);
    let path = text(FIFO);
    let made = call(Sys::mknodat, [CWD, at(&path), S_IFIFO | 0o600, 0]);
    must(made, "mknod");
    meeting();
    not_waiting();
    nameless();
    owned();
    filled();
    removed();
    must(fs::remove_file(FIFO), "unlink");
}
