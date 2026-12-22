//! A file that is copied to itself: from one page to the same one, where what
//! is read and what is written overlap, and through an overlay, where the two
//! are different files that hold the same data.

use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom};
use std::os::fd::AsRawFd;
use std::os::unix::fs::chown;

use crate::identity::{become_user, isolated, GROUP, USER};
use crate::overlays::{expect, must, Layers};
use crate::raw::{call, Sys};

const PAGE: usize = 4096;
const LEN: usize = 3 * PAGE + 100;

fn bytes() -> Vec<u8> {
    (0..LEN).map(|at| (at % 251) as u8).collect()
}

fn open(path: &str) -> File {
    let mut options = OpenOptions::new();
    must(options.read(true).write(true).open(path), "an open")
}

/// Sends `len` bytes at `from` of `input` to `to` of `output`.
fn send(input: &File, from: usize, mut output: &File, to: usize, len: usize) {
    must(output.seek(SeekFrom::Start(to as u64)), "a seek");
    let mut offset = from as i64;
    let at = &raw mut offset as u64;
    let (into, out_of) = (output.as_raw_fd() as u64, input.as_raw_fd() as u64);
    let sent = call(Sys::sendfile, [into, out_of, at, len as u64]);
    expect(sent, Ok(len as u64), "what sendfile sent");
    expect(offset, (from + len) as i64, "the offset after it");
}

/// Copies ranges of the file and compares it. The bytes where the two ranges of
/// a copy overlap may have been read before or after they were written; every
/// other byte is known.
fn check_file(path: &str, input: &File, output: &File) {
    for (from, to, len) in [
        (300, 100, 100),
        (100, 300, 100),
        (PAGE, 0, PAGE),
        (2, 0, 127),
        (0, 10, 2 * PAGE),
        (PAGE + 5, PAGE - 5, 2 * PAGE),
    ] {
        let mut want = bytes();
        must(fs::write(path, &want), "the file");
        send(input, from, output, to, len);
        let mut got = must(fs::read(path), "the file");
        if from.abs_diff(to) < len {
            got.splice(to..to + len, []);
            want.splice(to..to + len, []);
        } else {
            want.copy_within(from..from + len, to);
        }
        let what = format!("{len} bytes of {path} from {from} to {to}");
        expect(got == want, true, &what);
    }
}

/// Checks the file at `path`.
fn check_plain(path: &str) {
    let (one, other) = (open(path), open(path));
    check_file(path, &one, &one);
    check_file(path, &one, &other);

    // One open file reads and writes at the same position.
    must(fs::write(path, bytes()), "the file");
    must((&one).seek(SeekFrom::Start(100)), "a seek");
    let fd = one.as_raw_fd() as u64;
    let sent = call(Sys::sendfile, [fd, fd, 0, 2 * LEN as u64]);
    expect(sent, Ok(LEN as u64 - 100), "what sendfile sent");
    let position = must((&one).stream_position(), "the position");
    expect(position, LEN as u64, "the position after it");
    expect(must(fs::read(path), "the file") == bytes(), true, "it");

    // A range in the page that it is copied to.
    must(fs::write(path, bytes()), "the file");
    let (mut from, mut to) = (500i64, 200i64);
    let offsets = [&raw mut from as u64, &raw mut to as u64];
    let copied = call(
        Sys::copy_file_range,
        [fd, offsets[0], fd, offsets[1], 300, 0],
    );
    expect(copied, Ok(300), "what copy_file_range copied");
    let mut want = bytes();
    want.copy_within(500..800, 200);
    expect(must(fs::read(path), "the file") == want, true, "the copy");
}

/// Checks a file in `dir` as an ordinary user, and an overlay there.
pub fn check(dir: &str) {
    let path = format!("{dir}/sent_to_itself");
    must(fs::write(&path, bytes()), "a file");
    must(chown(&path, Some(USER), Some(GROUP)), "its owner");
    isolated(|| {
        become_user(USER, GROUP, &[]);
        check_plain(&path);
    });
    must(fs::remove_file(&path), "the end");

    let base = format!("{dir}/sent_to_itself_overlay");
    let layers = Layers::new(&base);
    layers.mount("");
    let merged = layers.at("merged/file");
    must(fs::write(&merged, bytes()), "a file of an overlay");
    let (above, below) = (open(&merged), open(&layers.at("upper/file")));
    check_file(&merged, &above, &above);
    check_file(&merged, &below, &above);
    check_file(&merged, &above, &below);
    drop((above, below));
    layers.unmount();
    must(fs::remove_dir_all(&base), "the end of the overlay");
}
