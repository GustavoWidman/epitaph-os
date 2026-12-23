//! Writes to a disk itself rather than to a file on it: one that says it is
//! durable empties the disk's own cache, however it says so, as the flush
//! counters of a loop device and of the spare disk tell.

use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::Command;

use cases::fail;
use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use cases::uring::{Op, Ring, Sqe, Vector};
use disk::device::{counters, whole, Aligned, O_DIRECT};

const IMAGE: &str = "/raw-disk-writes.img";
const IMAGE_BYTES: u64 = 1 << 20;
const BLOCK: usize = 4096;
const RWF_DSYNC: u32 = 2;
const RWF_SYNC: u32 = 4;
const O_DSYNC: i32 = 0o10000;
const O_SYNC: i32 = 0o4010000;
const F_SETFL: u64 = 4;

fn run(tool: &str, args: &[&str]) -> String {
    let output = must(
        Command::new(format!("/nix/profile/disk/{tool}"))
            .args(args)
            .output(),
        tool,
    );
    if !output.status.success() {
        let errors = String::from_utf8_lossy(&output.stderr);
        fail(format!("{tool} {args:?} failed: {errors}"));
    }
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

fn open(disk: &str, flags: i32) -> File {
    let mut options = OpenOptions::new();
    let options = options.read(true).write(true).custom_flags(flags);
    must(options.open(disk), "open the disk")
}

/// Every way to ask that a write be durable, by `pwritev2` and in a ring,
/// through the page cache and past it, on the `disk` whose flushes count for
/// `counted`. Its block at `at` keeps what it holds.
fn durable_writes(disk: &str, counted: (u64, u64), at: u64) {
    let ring = Ring::new(1);
    let mut data = Aligned::new(BLOCK);
    must(open(disk, 0).read_exact_at(&mut data, at), "read a block");
    let flushes = |what: &str, want: i32, write: &dyn Fn() -> i32| {
        let before = counters(counted).flushes;
        expect(write(), want, what);
        counters(counted).flushes - before
    };
    let pwritev2 = |file: &File, len: usize, at: u64, flags: u32| {
        let vector = Vector::of(&data[..len]);
        let vector = &raw const vector as u64;
        let args = [file.as_raw_fd() as u64, vector, 1, at, 0, flags.into()];
        call(Sys::pwritev2, args).map_or_else(|err| -err, |done| done as i32)
    };
    let ways = [(O_DSYNC, 0), (O_SYNC, 0), (0, RWF_DSYNC), (0, RWF_SYNC)];
    let all = BLOCK as i32;
    let mut missing = Vec::new();
    for (flags, write_flags) in ways {
        for direct in [0, O_DIRECT] {
            let file = open(disk, flags | direct);
            let way = format!("{disk} open {:#o} with {write_flags}", flags | direct);
            let by_call = flushes(&way, all, &|| pwritev2(&file, BLOCK, at, write_flags));
            let by_ring = flushes(&way, all, &|| {
                let write = Sqe::new(Op::WRITE, 1).on(&file).from(&data).off(at);
                ring.run(write.op_flags(write_flags))
            });
            if by_call == 0 || by_ring == 0 {
                missing.push(format!("{way}: {by_call} by pwritev2, {by_ring} in a ring"));
            }
        }
    }
    expect(missing, Vec::new(), "durable writes that flushed nothing");

    let file = open(disk, O_DSYNC);
    let none = flushes("a write of nothing", 0, &|| pwritev2(&file, 0, at, 0));
    expect(none, 0, "flushes for a write of nothing");
    // `F_SETFL` takes no notice of the flag.
    let file = open(disk, 0);
    let set = call(
        Sys::fcntl,
        [file.as_raw_fd() as u64, F_SETFL, O_DSYNC as u64],
    );
    expect(set, Ok(0), "F_SETFL");
    let late = flushes("a write after F_SETFL", all, &|| {
        pwritev2(&file, BLOCK, at, 0)
    });
    expect(late, 0, "flushes for O_DSYNC set after the opening");
}

/// A write past the end of a loop disk is as long as there is room, and that
/// much is durable.
fn short_write(disk: &str, counted: (u64, u64)) {
    let file = open(disk, O_DSYNC);
    let before = counters(counted).flushes;
    let written = file.write_at(&[7; 2 * BLOCK], IMAGE_BYTES - BLOCK as u64);
    expect(must(written, "write past the end"), BLOCK, "a short write");
    let after = counters(counted).flushes;
    expect(after > before, true, "a short write flushes");
}

fn on_loop_disk() {
    must(
        File::create(IMAGE).and_then(|image| image.set_len(IMAGE_BYTES)),
        "make the image",
    );
    let disk = run("losetup", &["--find", "--show", IMAGE]);
    let counted = number(&disk);
    durable_writes(&disk, counted, 0);
    short_write(&disk, counted);
    run("losetup", &["-d", &disk]);
    must(fs::remove_file(IMAGE), "remove the image");
}

/// The device that the node at `path` stands for.
fn number(path: &str) -> (u64, u64) {
    let number = must(fs::metadata(path), "stat of the disk").rdev();
    ((number >> 8) & 0xfff, number & 0xff)
}

fn main() {
    // Where findfs looks for the disks.
    if !Path::new("/sys/block").exists() {
        run("mount", &["-t", "sysfs", "none", "/sys"]);
    }
    on_loop_disk();
    let disk = run("findfs", &["LABEL=spare"]);
    durable_writes(&disk, whole(number(&disk)), 0);
}
