//! `FALLOC_FL_ZERO_RANGE` over more blocks than are free, while others take
//! what is free: whether the call finds room for the holes of the range or
//! not, no other file gets blocks that this one still reads or writes. Each
//! round fills a small filesystem on a loop image, writes one more file once
//! the call is over, compares both from the disk and runs e2fsck.

use std::fs::{self, File};
use std::io::ErrorKind;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Barrier;
use std::thread;
use std::time::{Duration, Instant};

use cases::identity::{expect, must};
use cases::raw::{at, call, text, Sys};
use cases::{emulated, fail};
use disk::written::Rng;

const IMAGE: &str = "/zeroed-range.img";
const ROOT: &str = "/zeroed-range";
const BLOCK: usize = 4096;
/// What the file has before the call, and the hole behind it.
const WRITTEN: usize = 1200 * BLOCK;
const HOLE: usize = 16 * BLOCK;
/// Blocks left free, beside those of the hole a few that ext4 keeps for its
/// own use.
const ROOM: u64 = 130;
const TAKERS: usize = 3;
/// Files that take a block each, for an attribute.
const NAMES: usize = 600;
const ENOSPC: i32 = 28;
const KEEP_SIZE: u64 = 1;
const ZERO_RANGE: u64 = 0x10;

fn run(tool: &str, args: &[&str]) {
    let status = Command::new(format!("/nix/profile/disk/{tool}"))
        .args(args)
        .status();
    if !must(status, tool).success() {
        fail(format!("{tool} {args:?} failed"));
    }
}

fn free_blocks() -> u64 {
    // `f_bfree` is the fourth of the fields, which are 8 bytes each.
    let mut fields = [0u64; 32];
    let path = text(ROOT);
    let got = call(Sys::statfs, [at(&path), fields.as_mut_ptr() as u64]);
    expect(got, Ok(0), "statfs");
    fields[3]
}

fn fallocate(file: &File, mode: u64, offset: usize, len: usize) -> Result<u64, i32> {
    let args = [file.as_raw_fd() as u64, mode, offset as u64, len as u64];
    call(Sys::fallocate, args)
}

/// Gives the files of `taker` an attribute that takes a block, one after the
/// other as there is room, until the call is `over`.
fn take(taker: usize, rng: &mut Rng, over: &AtomicBool) {
    let name = text("user.block");
    for file in (taker..NAMES).step_by(TAKERS) {
        let path = text(&format!("{ROOT}/{file}"));
        // No two alike, which Linux would keep in one block.
        let value = rng.bytes(3000);
        let args = [at(&path), at(&name), value.as_ptr() as u64, 3000, 0];
        loop {
            match call(Sys::setxattr, args) {
                Ok(_) => break,
                Err(ENOSPC) if over.load(Ordering::SeqCst) => return,
                Err(ENOSPC) => thread::yield_now(),
                Err(errno) => fail(format!("setxattr failed with {errno}")),
            }
        }
    }
}

/// Writes blocks of `rng` to `file` until there is no room, and returns them.
fn fill(file: &File, rng: &mut Rng) -> Vec<u8> {
    let mut all = Vec::new();
    loop {
        let block = rng.bytes(BLOCK);
        match file.write_at(&block, all.len() as u64) {
            Ok(BLOCK) => all.extend(block),
            Ok(written) => fail(format!("a write of a block wrote {written} bytes")),
            Err(err) if err.kind() == ErrorKind::StorageFull => return all,
            Err(err) => fail(format!("filling the disk failed with {err}")),
        }
    }
}

/// One call on a new filesystem. Returns whether it found room.
fn round(rng: &mut Rng) -> bool {
    run("mkfs.ext4", &["-q", "-F", "-b", "4096", "-m", "0", IMAGE]);
    run("mount", &["-t", "ext4", "-o", "loop", IMAGE, ROOT]);
    for name in 0..NAMES {
        must(File::create_new(format!("{ROOT}/{name}")), "create");
    }
    let mut options = File::options();
    let options = options.read(true).write(true).create_new(true);
    let file = must(options.open(format!("{ROOT}/zeroed")), "create");
    let mut old = rng.bytes(WRITTEN);
    must(file.write_all_at(&old, 0), "write");
    must(file.set_len((WRITTEN + HOLE) as u64), "grow");
    old.resize(WRITTEN + HOLE, 0);
    must(file.sync_all(), "fsync");
    let filler = must(File::create(format!("{ROOT}/filler")), "create");
    let len = free_blocks().saturating_sub(ROOM) as usize * BLOCK;
    expect(fallocate(&filler, KEEP_SIZE, 0, len), Ok(0), "fill");
    must(filler.sync_all(), "fsync");

    let start = &Barrier::new(TAKERS + 1);
    let over = &AtomicBool::new(false);
    let zeroed = thread::scope(|scope| {
        for taker in 0..TAKERS {
            let mut rng = Rng(rng.word());
            scope.spawn(move || {
                start.wait();
                for _ in 0..rng.below(20_000) {
                    std::hint::spin_loop();
                }
                take(taker, &mut rng, over);
            });
        }
        start.wait();
        let zeroed = fallocate(&file, ZERO_RANGE, BLOCK, WRITTEN + HOLE - BLOCK);
        over.store(true, Ordering::SeqCst);
        zeroed
    });
    if !matches!(zeroed, Ok(0) | Err(ENOSPC)) {
        fail(format!("zeroing the range: {zeroed:?}"));
    }

    // Whatever is free now goes to another file.
    let other = must(options.open(format!("{ROOT}/other")), "create");
    let others = fill(&other, rng);
    must(other.sync_all(), "fsync of the other file");
    must(fs::write("/proc/sys/vm/drop_caches", "3"), "drop caches");
    let mut held = vec![0; WRITTEN + HOLE];
    must(file.read_exact_at(&mut held, 0), "read");
    for (index, block) in held.chunks(BLOCK).enumerate() {
        let is_old = *block == old[index * BLOCK..][..BLOCK];
        let is_zero = index > 0 && block.iter().all(|&byte| byte == 0);
        // Without room a part of the range may be zeroed.
        if !is_zero && (zeroed.is_ok() && index > 0 || !is_old) {
            let of = others.chunks(BLOCK).position(|other| other == block);
            fail(format!(
                "after {zeroed:?} block {index} has neither what it had nor zeros, \
                 but block {of:?} of the other file"
            ));
        }
    }
    let written = rng.bytes(100 * BLOCK);
    must(
        file.write_all_at(&written, BLOCK as u64),
        "write to the range",
    );
    must(file.sync_all(), "fsync");
    must(fs::write("/proc/sys/vm/drop_caches", "3"), "drop caches");
    let mut held = vec![0; others.len()];
    must(other.read_exact_at(&mut held, 0), "read the other file");
    expect(held == others, true, "the other file is as it was written");
    drop((file, filler, other));
    run("umount", &[ROOT]);
    zeroed.is_ok()
}

fn main() {
    must(fs::create_dir(ROOT), "mkdir");
    let image = must(File::create(IMAGE), "the image");
    must(image.set_len(16 << 20), "the image's size");
    drop(image);
    let mut rng = Rng(0x7a65_726f);
    let limit = Instant::now() + Duration::from_secs(6);
    let rounds = if emulated() { 2 } else { 20 };
    let mut found = [0; 2];
    for _ in 0..rounds {
        found[usize::from(round(&mut rng))] += 1;
        run("e2fsck", &["-fn", IMAGE]);
        if Instant::now() > limit {
            break;
        }
    }
    let [without, with] = found;
    println!("{with} calls found room, {without} did not");
    must(fs::remove_dir(ROOT), "rmdir");
    must(fs::remove_file(IMAGE), "remove the image");
}
