//! A write that makes a file longer and whose end a punched hole or a direct
//! write takes over before it reached the disk: the file keeps its new length,
//! over another mount too, and blocks can be taken out of it and put in up to
//! that.

use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::process::Command;

use cases::fail;
use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use disk::device::{Aligned, O_DIRECT};

const IMAGE: &str = "/unwritten-ends.img";
const ROOT: &str = "/unwritten-ends";
const PAGE: usize = 4096;
const KEEP_SIZE: u64 = 1;
const PUNCH_HOLE: u64 = 2;
const COLLAPSE_RANGE: u64 = 8;
const ZERO_RANGE: u64 = 0x10;
const INSERT_RANGE: u64 = 0x20;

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

/// Makes a file with a new end, which a direct write replaces.
fn overwritten() -> String {
    let path = format!("{ROOT}/direct");
    let file = must(File::create_new(&path), "create");
    must(file.write_all_at(&[1; PAGE], 0), "write");
    must(file.sync_all(), "fsync");
    must(file.write_all_at(&[2; 100], 9 * PAGE as u64 - 100), "write");
    let mut options = File::options();
    let direct = options.write(true).custom_flags(O_DIRECT).open(&path);
    let direct = must(direct, "open for direct writes");
    let zeros = Aligned::new(PAGE);
    must(
        direct.write_all_at(&zeros, 8 * PAGE as u64),
        "write directly",
    );
    path
}

fn main() {
    must(fs::create_dir(ROOT), "mkdir");
    for block in ["1024", "4096"] {
        let image = must(File::create(IMAGE), "the image");
        must(image.set_len(32 << 20), "the image's size");
        drop(image);
        run("mkfs.ext4", &["-q", "-F", "-b", block, IMAGE]);
        mount();
        let mut files = Vec::new();
        for (what, hole) in [
            ("punched", PUNCH_HOLE | KEEP_SIZE),
            ("zeroed", ZERO_RANGE | KEEP_SIZE),
        ] {
            for (then, mode) in [("", 0), ("-cut", COLLAPSE_RANGE), ("-put", INSERT_RANGE)] {
                let path = format!("{ROOT}/{what}{then}");
                let file = must(File::create_new(&path), "create");
                must(file.write_all_at(&[1; PAGE], 0), "write");
                must(file.sync_all(), "fsync");
                must(file.write_all_at(&[2; 100], 9 * PAGE as u64 - 100), "write");
                let allocate = |mode: u64, at: usize, len: usize| {
                    let args = [file.as_raw_fd() as u64, mode, at as u64, len as u64];
                    expect(
                        call(Sys::fallocate, args),
                        Ok(0),
                        &format!("blocks of {block}, {path}, mode {mode:#x}"),
                    );
                };
                allocate(hole, 8 * PAGE, PAGE);
                let len = match mode {
                    COLLAPSE_RANGE => 8 * PAGE,
                    INSERT_RANGE => 10 * PAGE,
                    _ => 9 * PAGE,
                };
                if mode != 0 {
                    allocate(mode, 6 * PAGE, PAGE);
                }
                files.push((path, len));
            }
        }
        files.push((overwritten(), 9 * PAGE));
        run("umount", &[ROOT]);
        run("e2fsck", &["-fn", IMAGE]);
        mount();
        for (path, len) in files {
            let held = must(fs::read(&path), "read");
            let what = format!("blocks of {block}, the length of {path}");
            expect(held.len(), len, &what);
            let is_right = held[..PAGE] == [1; PAGE] && held[PAGE..].iter().all(|&byte| byte == 0);
            expect(is_right, true, &format!("the content of {path}"));
        }
        run("umount", &[ROOT]);
        must(fs::remove_file(IMAGE), "remove the image");
    }
    must(fs::remove_dir(ROOT), "rmdir");
}
