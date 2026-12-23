//! The largest file that ext4 takes: nothing gets past its end, the filesystem
//! is whole with a file of that size, and another mount finds the last bytes.
//!
//! The last of 2^32 blocks is in no such file. Linux takes one that has it for
//! damaged. One may come from a kernel without that limit, so Epitaph reads
//! and removes it.

use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::process::Command;

use cases::fail;
use cases::identity::{expect, must};
use cases::raw::{call, Sys, EFAULT, EFBIG};
use cases::turns::is_epitaph;
use cases::uring::map;

const IMAGE: &str = "/largest-file.img";
const ROOT: &str = "/largest-file";
const FILE: &str = "/largest-file/file";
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

/// Makes a file that ends at `most`, and returns the round and where its bytes
/// begin.
fn reach(most: u64) -> (u8, u64) {
    let mut options = File::options();
    options.read(true).write(true);
    let file = must(options.create_new(true).open(FILE), "create");
    let (round, start) = (1, most - 10 * PAGE - 1);
    let wrote = file.write_at(&bytes(round, start, most - start), start);
    expect(outcome(wrote), Ok(most - start), "a write up to it");
    for offset in [most, most + 1, most + PAGE] {
        let wrote = file.write_at(&[1], offset);
        expect(outcome(wrote), Err(EFBIG), "a write past it");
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
        let (round, start) = reach(most);
        run("umount", &[ROOT]);
        run("e2fsck", &["-fn", IMAGE]);
        mount();
        let file = must(File::open(FILE), "open");
        check(&file, round, start, most, "another mount");
        drop(file);
        must(fs::remove_file(FILE), "remove the file");
        run("umount", &[ROOT]);
    }
    with_the_last_block();
    must(fs::remove_file(IMAGE), "remove the image");
    must(fs::remove_dir(ROOT), "rmdir");
}
