//! Writes that cross the end of the largest file a filesystem takes: they
//! write what fits, whichever way they go to the file, and only one that
//! begins there fails with `EFBIG`. The filesystem is whole after that, and
//! another mount finds the last bytes.
//!
//! The last of 2^32 blocks is in no such file. Linux takes one that has it for
//! damaged. One may come from a kernel without that limit, so Epitaph reads
//! and removes it.

use std::fs::{self, File};
use std::io::{Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::process::Command;

use cases::fail;
use cases::identity::{expect, must};
use cases::raw::{call, Sys, EFAULT, EFBIG};
use cases::turns::is_epitaph;
use cases::uring::map;
use disk::device::{Aligned, O_DIRECT};

const IMAGE: &str = "/largest-file.img";
const ROOT: &str = "/largest-file";
const FILE: &str = "/largest-file/file";
const SOURCE: &str = "/largest-file/source";
const PAGE: u64 = 4096;

fn run(tool: &str, args: &[&str]) {
    let status = Command::new(format!("/nix/profile/disk/{tool}"))
        .args(args)
        .status();
    if !must(status, tool).success() {
        fail(format!("{tool} {args:?} failed"));
    }
}

fn mount() {
    run("mount", &["-t", "ext4", "-o", "loop", IMAGE, ROOT]);
}

/// What the write number `round` puts at `offset`.
fn byte(round: u8, offset: u64) -> u8 {
    (offset % 251) as u8 ^ round.wrapping_mul(37)
}

fn bytes(round: u8, offset: u64, len: u64) -> Vec<u8> {
    (offset..offset + len).map(|at| byte(round, at)).collect()
}

/// The number of bytes of a write, or its error.
fn outcome(result: std::io::Result<usize>) -> Result<u64, i32> {
    result
        .map(|written| written as u64)
        .map_err(|err| err.raw_os_error().unwrap_or(0))
}

/// Checks the bytes from `offset` on, which the write `round` made, and that
/// the file ends at `most`.
fn check(file: &File, round: u8, offset: u64, most: u64, what: &str) {
    expect(must(file.metadata(), "stat").len(), most, what);
    let mut held = vec![0; (most - offset) as usize];
    must(file.read_exact_at(&mut held, offset), what);
    expect(held == bytes(round, offset, most - offset), true, what);
}

/// Copies from offset 100 of another file to `offset` of `file`, as far as the
/// kernel takes `len` bytes, and returns how many those are and what ended it.
fn copy(file: &File, data: &[u8], offset: u64) -> (u64, Result<u64, i32>) {
    const FROM: u64 = 100;
    let mut options = File::options();
    let source = options.read(true).write(true).create(true).truncate(true);
    let source = must(source.open(SOURCE), "the source");
    must(source.write_all_at(data, FROM), "the source");
    let (mut from, mut to) = (FROM, offset);
    loop {
        let left = data.len() as u64 - (to - offset);
        let input = [source.as_raw_fd() as u64, &raw mut from as u64];
        let output = [file.as_raw_fd() as u64, &raw mut to as u64];
        let args = [input[0], input[1], output[0], output[1], left, 0];
        let copied = call(Sys::copy_file_range, args);
        if left == 0 || !matches!(copied, Ok(1..)) {
            return (to - offset, copied);
        }
    }
}

/// Writes across the end `most` in each way, and returns the last round and
/// where it began.
fn cross(most: u64) -> (u8, u64) {
    let mut options = File::options();
    options.read(true).write(true);
    let file = must(options.create_new(true).open(FILE), "create");
    let mut round = 0;
    // Within a page, over a few pages and over more than are looked at at once.
    for (before, behind) in [(100, 1), (PAGE + 10, 3 * PAGE), (40 * PAGE + 1, 90 * PAGE)] {
        for is_new in [true, false] {
            round += 1;
            if is_new {
                must(file.set_len(0), "ftruncate");
            }
            let what = format!("{before} bytes before {most}, new {is_new}");
            let data = bytes(round, most - before, before + behind);
            let wrote = file.write_at(&data, most - before);
            expect(outcome(wrote), Ok(before), &format!("pwrite {what}"));
            check(&file, round, most - before, most, &what);

            round += 1;
            let mut at_position = &file;
            must(at_position.seek(SeekFrom::Start(most - before)), "lseek");
            let data = bytes(round, most - before, before + behind);
            let wrote = at_position.write(&data);
            expect(outcome(wrote), Ok(before), &format!("write {what}"));
            expect(must(at_position.stream_position(), "lseek"), most, &what);
            check(&file, round, most - before, most, &what);
            expect(outcome(at_position.write(&data)), Err(EFBIG), "write at it");

            round += 1;
            if is_new {
                must(file.set_len(0), "ftruncate");
            }
            let data = bytes(round, most - before, before + behind);
            let copied = copy(&file, &data, most - before);
            expect(copied, (before, Err(EFBIG)), &format!("a copy {what}"));
            check(&file, round, most - before, most, &what);
        }
    }

    must(file.set_len(most - 10), "ftruncate");
    let end = must(File::options().append(true).open(FILE), "open");
    round += 1;
    let data = bytes(round, most - 10, 30);
    expect(outcome((&end).write(&data)), Ok(10), "an append");
    check(&file, round, most - 10, most, "an append");
    expect(outcome((&end).write(&data)), Err(EFBIG), "an append at it");

    // One at the end of a shorter file and one over what is there.
    let direct = options.create_new(false).custom_flags(O_DIRECT);
    let direct = must(direct.open(FILE), "open for direct writes");
    let start = most - 4 * PAGE;
    for len in [0, most] {
        must(file.set_len(len), "ftruncate");
        round += 1;
        let data = Aligned::from(&bytes(round, start, 9 * PAGE));
        let wrote = direct.write_at(&data, start);
        expect(outcome(wrote), Ok(4 * PAGE), "a direct write");
        check(&file, round, start, most, "a direct write");
    }

    for offset in [most, most + 1, most + PAGE] {
        let wrote = file.write_at(&[1], offset);
        expect(outcome(wrote), Err(EFBIG), "a write past it");
        expect(outcome(file.write_at(&[], offset)), Ok(0), "no bytes");
    }
    let longer = file.set_len(most + 1).map(|()| 0);
    expect(outcome(longer), Err(EFBIG), "ftruncate past it");
    let args = [file.as_raw_fd() as u64, 0, most - 10, 11];
    expect(call(Sys::fallocate, args), Err(EFBIG), "fallocate past it");
    check(&file, round, start, most, "what was refused");
    (round, start)
}

/// Has a file with the last block in `IMAGE`, and looks what the kernel does
/// with it.
fn with_the_last_block() {
    const LAST: u64 = ((1 << 32) - 1) * PAGE;
    const DAMAGED: i32 = 117;
    mount();
    must(fs::write(FILE, [7; PAGE as usize]), "write");
    run("umount", &[ROOT]);
    // The file has one extent, whose first block this changes.
    for change in ["block[3] 0xffffffff", "size 17592186044416"] {
        let request = format!("set_inode_field /file {change}");
        run("debugfs", &["-w", "-R", &request, IMAGE]);
    }
    mount();
    let mut held = vec![0; PAGE as usize];
    let read = File::open(FILE).and_then(|file| file.read_at(&mut held, LAST));
    if !is_epitaph() {
        expect(outcome(read), Err(DAMAGED), "a read of the last block");
        run("umount", &[ROOT]);
        return;
    }
    expect(outcome(read), Ok(PAGE), "a read of the last block");
    expect(held == [7; PAGE as usize], true, "the last block");
    let mut options = File::options();
    let file = must(options.read(true).write(true).open(FILE), "open");
    let wrote = file.write_at(&[1], LAST);
    expect(outcome(wrote), Err(EFBIG), "a write to the last block");
    let mapped = must(map(file.as_raw_fd(), LAST, PAGE as usize), "mmap");
    let zeros = must(File::open("/dev/zero"), "/dev/zero");
    let store = call(Sys::read, [zeros.as_raw_fd() as u64, mapped, 1]);
    expect(store, Err(EFAULT), "a store to the last block");
    must(file.write_all_at(&[1; 10], LAST - 10), "a write before it");
    must(file.sync_all(), "fsync");
    expect(call(Sys::munmap, [mapped, PAGE]), Ok(0), "munmap");
    drop(file);
    must(fs::remove_file(FILE), "remove the file");
    run("umount", &[ROOT]);
    run("e2fsck", &["-fn", IMAGE]);
}

fn main() {
    must(fs::create_dir(ROOT), "mkdir");
    for block in [1024, 4096] {
        let image = must(File::create(IMAGE), "the image");
        must(image.set_len(32 << 20), "the image's size");
        drop(image);
        run("mkfs.ext4", &["-q", "-F", "-b", &block.to_string(), IMAGE]);
        mount();
        // An extent with the last of 2^32 blocks would end past 32 bits.
        let most = ((1 << 32) - 1) * block;
        let (round, start) = cross(most);
        run("umount", &[ROOT]);
        run("e2fsck", &["-fn", IMAGE]);
        mount();
        let file = must(File::open(FILE), "open");
        check(&file, round, start, most, "another mount");
        drop(file);
        must(fs::remove_file(FILE), "remove the file");
        must(fs::remove_file(SOURCE), "remove the source");
        run("umount", &[ROOT]);
    }
    with_the_last_block();
    must(fs::remove_file(IMAGE), "remove the image");
    must(fs::remove_dir(ROOT), "rmdir");
}
