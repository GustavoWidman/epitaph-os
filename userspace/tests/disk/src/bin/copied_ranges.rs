//! Copies between two files of a disk that the kernel makes, at offsets that
//! no page border shares: every byte arrives where it belongs, holes read as
//! zeros, two files are copied to each other at the same time, a file may turn
//! to direct writes during a copy, and one on a full filesystem takes what
//! there is room for before the copy fails.

use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::thread;

use cases::fail;
use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use disk::device::O_DIRECT;

const PAGE: usize = 4096;
/// Neither ends at a page border.
const LEN: usize = 200 * PAGE + 123;
const FROM: &str = "/copied-ranges-from";
const TO: &str = "/copied-ranges-to";
const IMAGE: &str = "/copied-ranges.img";
const ROOT: &str = "/copied-ranges";
const O_SYNC: i32 = 0o4010000;
const F_SETFL: u64 = 4;
const ENOSPC: i32 = 28;

/// Bytes that tell their place in the file, of a file that `seed` tells.
fn bytes(seed: usize, len: usize) -> Vec<u8> {
    (0..len).map(|at| ((at + seed) % 251) as u8).collect()
}

/// Copies `len` bytes at `from` of `input` to `to` of `output`, as many times
/// as the kernel wants to be asked. Returns the bytes copied, and the error
/// that ended the copy.
fn copy(input: &File, from: usize, output: &File, to: usize, len: usize) -> (usize, Option<i32>) {
    let (mut from, mut to, mut done) = (from as i64, to as i64, 0);
    let fds = [input, output].map(|file| file.as_raw_fd() as u64);
    while done < len {
        let offsets = [&raw mut from as u64, &raw mut to as u64];
        let left = (len - done) as u64;
        let args = [fds[0], offsets[0], fds[1], offsets[1], left, 0];
        match call(Sys::copy_file_range, args) {
            Ok(0) => break,
            Ok(copied) => done += copied as usize,
            Err(errno) => return (done, Some(errno)),
        }
    }
    (done, None)
}

fn open(path: &str, flags: i32) -> File {
    use std::os::unix::fs::OpenOptionsExt;
    let mut options = File::options();
    options
        .read(true)
        .write(true)
        .create(true)
        .custom_flags(flags);
    must(options.open(path), path)
}

/// Copies ranges to a file with other contents, and compares all of it.
fn check_ranges(flags: i32) {
    let (input, output) = (open(FROM, 0), open(TO, flags));
    let mut source = bytes(0, LEN);
    must(input.set_len(0), "empty the source");
    must(input.write_all_at(&source, 0), "write the source");
    // Pages 20 to 39 become a hole.
    let hole = 20 * PAGE..40 * PAGE;
    let punch = [
        input.as_raw_fd() as u64,
        3,
        hole.start as u64,
        hole.len() as u64,
    ];
    must(call(Sys::fallocate, punch), "punch a hole");
    source[hole].fill(0);
    for (from, to, len) in [
        (0, 0, LEN),
        (0, 0, 16 * PAGE),
        (1, 0, 17 * PAGE),
        (0, 1, 17 * PAGE),
        (PAGE - 1, 5, 2),
        (100, 3 * PAGE + 7, 40 * PAGE + 1),
        (15 * PAGE + 9, LEN - 77, 30 * PAGE),
        (LEN - 5000, 10, 9000),
    ] {
        let mut want = bytes(7, LEN);
        must(output.set_len(0), "empty the target");
        must(output.write_all_at(&want, 0), "write the target");
        let there = len.min(LEN - from);
        let what = format!("{len} bytes from {from} to {to}");
        expect(copy(&input, from, &output, to, len), (there, None), &what);
        want.resize(want.len().max(to + there), 0);
        want[to..to + there].copy_from_slice(&source[from..from + there]);
        expect(must(fs::read(TO), TO) == want, true, &what);
    }
}

/// Two files are copied to each other: each half of each file is a source or
/// a target, so that both copies need both files.
fn check_both_ways() {
    let half = 100 * PAGE;
    let files = [(FROM, 0), (TO, 7)].map(|(path, seed)| {
        let file = open(path, 0);
        must(file.set_len(0), "empty a file");
        must(file.write_all_at(&bytes(seed, 2 * half), 0), "write a file");
        file
    });
    let [one, other] = &files;
    thread::scope(|scope| {
        for (input, output, at) in [(one, other, 0), (other, one, half)] {
            scope.spawn(move || {
                for _ in 0..200 {
                    expect(copy(input, at, output, at, half), (half, None), "a copy");
                }
            });
        }
    });
    let mut want = bytes(0, 2 * half);
    want[half..].copy_from_slice(&bytes(7, 2 * half)[half..]);
    for path in [FROM, TO] {
        expect(must(fs::read(path), path) == want, true, path);
    }
}

fn run(tool: &str, args: &[&str]) {
    let status = Command::new(format!("/nix/profile/{tool}"))
        .args(args)
        .status();
    if !must(status, tool).success() {
        fail(format!("{tool} {args:?} failed"));
    }
}

/// A copy goes on to a file whose writes become direct ones and buffered ones
/// again meanwhile.
fn check_direct_meanwhile() {
    let len = 100 * PAGE;
    let (input, output) = (open(FROM, 0), open(TO, 0));
    let source = bytes(3, len);
    for file in [&input, &output] {
        must(file.set_len(0), "empty a file");
    }
    must(input.write_all_at(&source, 0), "write the source");
    let done = AtomicBool::new(false);
    thread::scope(|scope| {
        scope.spawn(|| {
            while !done.load(Relaxed) {
                for flags in [O_DIRECT, 0] {
                    let args = [output.as_raw_fd() as u64, F_SETFL, flags as u64];
                    must(call(Sys::fcntl, args), "F_SETFL");
                }
            }
        });
        for _ in 0..30 {
            expect(copy(&input, 0, &output, 0, len), (len, None), "a copy");
        }
        done.store(true, Relaxed);
    });
    expect(
        must(fs::read(TO), TO) == source,
        true,
        "a copy, at times direct",
    );
}

/// Copies to a filesystem that has little room: it takes 16 pages or none of
/// them, a file that is shorter as a whole if that fits, and what a commit
/// makes free counts as room.
fn check_full() {
    must(fs::create_dir(ROOT), "mkdir");
    run("bin/truncate", &["-s", "16M", IMAGE]);
    run(
        "disk/mkfs.ext4",
        &["-q", "-F", "-b", "4096", "-m", "0", "-J", "size=4", IMAGE],
    );
    run("disk/mount", &["-t", "ext4", "-o", "loop", IMAGE, ROOT]);
    let paths = ["from", "filler", "to"].map(|name| format!("{ROOT}/{name}"));
    let [from, filler, to] = [0, 1, 2].map(|at| open(&paths[at], 0));
    let source = bytes(0, 2 << 20);
    must(from.write_all_at(&source, 0), "write the source");
    // Leaves room for less than the source, and not for whole runs of pages.
    let mut end = 0;
    while filler.write_all_at(&source[..PAGE], end).is_ok() {
        end += PAGE as u64;
    }
    must(filler.set_len(end - 107 * PAGE as u64), "make room");
    must(filler.sync_all(), "fsync of the filler");
    let (copied, err) = copy(&from, 0, &to, 0, source.len());
    expect(err, Some(ENOSPC), "a copy to a full filesystem");
    expect(copied, 96 * PAGE, "what a copy finds room for");
    // The 11 pages that are left.
    let short = 10 * PAGE;
    let fits = copy(&from, 5 * PAGE, &to, copied, short);
    expect(fits, (short, None), "a short copy to the room that is left");
    let got = must(fs::read(&paths[2]), "the copy");
    expect(got[..copied] == source[..copied], true, "what was copied");
    let rest = &source[5 * PAGE..][..short];
    expect(got[copied..] == *rest, true, "what the short copy copied");
    // No commit has freed the blocks of these yet.
    drop([filler, to]);
    for path in &paths[1..] {
        must(fs::remove_file(path), path);
    }
    let again = open(&paths[2], 0);
    let whole = copy(&from, 0, &again, 0, source.len());
    expect(
        whole,
        (source.len(), None),
        "a copy to the room of removed files",
    );
    expect(must(fs::read(&paths[2]), "the copy") == source, true, "it");
    drop([from, again]);
    run("disk/umount", &[ROOT]);
    run("disk/e2fsck", &["-fn", IMAGE]);
    must(fs::remove_dir(ROOT), "rmdir");
    must(fs::remove_file(IMAGE), "remove the image");
}

fn main() {
    check_ranges(0);
    check_ranges(O_SYNC);
    check_both_ways();
    check_direct_meanwhile();
    check_full();
    must(fs::remove_file(FROM), FROM);
    must(fs::remove_file(TO), TO);
}
