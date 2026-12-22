//! Writes that fail on a full ext4: how long one takes when nothing changed
//! since the last, when the mode of a file did, which leaves the journal
//! something to commit, and when a program holds an unlinked file open
//! besides, whose blocks no commit gives back. Each prints its median as a
//! line `bench <name> <value> us` on /dev/console, where they land in the
//! boot's log on any kernel. The numbers are not judged; each write must fail
//! with `ENOSPC`.

use std::fs::{self, File, Permissions};
use std::io::ErrorKind;
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::process::Command;
use std::time::Instant;

use cases::identity::{expect, must};
use cases::{bench, fail};

const IMAGE: &str = "/full.img";
const ROOT: &str = "/full";
const TRIES: usize = 300;
const BLOCK: usize = 4096;

fn run(tool: &str, args: &[&str]) {
    let status = Command::new(format!("/nix/profile/{tool}"))
        .args(args)
        .status();
    if !must(status, tool).success() {
        fail(format!("{tool} {args:?} failed"));
    }
}

/// Writes to the end of `file` until there is no room, in ever smaller
/// pieces, and returns that end.
fn fill(file: &File) -> u64 {
    let bytes = vec![1; 1 << 20];
    let mut end = 0;
    let mut len = bytes.len();
    while len >= BLOCK {
        match file.write_at(&bytes[..len], end) {
            Ok(written) => end += written as u64,
            Err(err) if err.kind() == ErrorKind::StorageFull => len /= 2,
            Err(err) => fail(format!("filling the disk failed with {err}")),
        }
    }
    end
}

/// The median time in microseconds of a write at `end` of `file`, each after
/// `change`.
fn failing_write(file: &File, end: u64, change: impl Fn(usize)) -> f64 {
    let mut times: Vec<f64> = (0..TRIES)
        .map(|i| {
            change(i);
            let start = Instant::now();
            let result = file.write_at(&[1; BLOCK], end);
            let micros = start.elapsed().as_secs_f64() * 1e6;
            let kind = result.map_err(|err| err.kind());
            expect(kind, Err(ErrorKind::StorageFull), "a write to a full disk");
            micros
        })
        .collect();
    times.sort_by(f64::total_cmp);
    times[TRIES / 2]
}

fn main() {
    let mut report = bench::report();
    must(fs::create_dir(ROOT), "mkdir");
    run("bin/truncate", &["-s", "40M", IMAGE]);
    run("disk/mkfs.ext4", &["-q", "-F", "-b", "4096", IMAGE]);
    run("disk/mount", &["-t", "ext4", "-o", "loop", IMAGE, ROOT]);
    let other = format!("{ROOT}/other");
    must(File::create(&other), "create");
    let gone = format!("{ROOT}/gone");
    let unlinked = must(File::create(&gone), "create");
    must(unlinked.write_all_at(&[1; BLOCK], 0), "write");
    let file = must(File::create(format!("{ROOT}/file")), "create");
    let end = fill(&file);
    must(file.sync_all(), "fsync");

    let chmod = |i: usize| {
        let mode = Permissions::from_mode(0o600 + (i as u32 % 2) * 0o44);
        must(fs::set_permissions(&other, mode), "chmod");
    };
    report("full_write", failing_write(&file, end, |_| ()), "us");
    report("full_write_changed", failing_write(&file, end, chmod), "us");
    must(fs::remove_file(&gone), "remove");
    report(
        "full_write_unlinked",
        failing_write(&file, end, chmod),
        "us",
    );

    drop((file, unlinked));
    run("disk/umount", &[ROOT]);
    must(fs::remove_dir(ROOT), "rmdir");
    must(fs::remove_file(IMAGE), "remove the image");
}
