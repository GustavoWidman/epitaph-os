//! An ordinary user on an ext4 with nothing free but the blocks reserved for
//! root: what a removal gives back is there for the next directory, whether
//! the file was closed before it lost its name or after, and a directory
//! without a block to take fails with `ENOSPC`, but not one of root's.

use std::fs::{self, File, Permissions};
use std::io::ErrorKind;
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::process::Command;

use cases::fail;
use cases::identity::{become_user, expect, isolated, must};

const IMAGE: &str = "/kept-blocks.img";
const ROOT: &str = "/kept-blocks";
const LEN: usize = 1 << 20;

fn run(tool: &str, args: &[&str]) {
    let status = Command::new(format!("/nix/profile/disk/{tool}"))
        .args(args)
        .status();
    if !must(status, tool).success() {
        fail(format!("{tool} {args:?} failed"));
    }
}

/// Makes directories, which take a block each, until there is no room, and
/// returns how many.
fn make_directories(next: &mut u32) -> u32 {
    for made in 0.. {
        *next += 1;
        match fs::create_dir(format!("{ROOT}/{next}")) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::StorageFull => return made,
            Err(err) => fail(format!("mkdir failed with {err}")),
        }
    }
    unreachable!("the disk is not endless")
}

fn fill_up() {
    for name in ["closed", "open"] {
        let file = must(File::create_new(format!("{ROOT}/{name}")), "create");
        must(file.write_all_at(&vec![1; LEN], 0), "write");
        must(file.sync_all(), "fsync");
    }
    let filler = must(File::create_new(format!("{ROOT}/filler")), "create");
    let mut end = 0;
    let mut len = LEN;
    while len >= 4096 {
        match filler.write_at(&vec![2; len], end) {
            Ok(written) => end += written as u64,
            Err(err) if err.kind() == ErrorKind::StorageFull => len /= 2,
            Err(err) => fail(format!("filling the disk failed with {err}")),
        }
    }
    must(filler.sync_all(), "fsync");
}

fn as_user() {
    become_user(1000, 1000, &[]);
    fill_up();
    let mut next = 0;
    make_directories(&mut next);

    must(fs::remove_file(format!("{ROOT}/closed")), "remove");
    let made = make_directories(&mut next);
    expect(made > 0, true, "a directory after a removal");

    let path = format!("{ROOT}/open");
    let file = must(File::open(&path), "open");
    must(fs::remove_file(&path), "remove");
    let beside = make_directories(&mut next);
    expect(beside, 0, "directories beside the open file");
    drop(file);
    let made = make_directories(&mut next);
    expect(made > 0, true, "a directory once it is closed");
}

fn main() {
    must(fs::create_dir(ROOT), "mkdir");
    let image = must(File::create(IMAGE), "the image");
    must(image.set_len(32 << 20), "the image's size");
    drop(image);
    // Enough inodes for a directory in each block that comes free.
    let options = ["-q", "-F", "-b", "4096", "-i", "4096", "-m", "10", IMAGE];
    run("mkfs.ext4", &options);
    run("mount", &["-t", "ext4", "-o", "loop", IMAGE, ROOT]);
    must(
        fs::set_permissions(ROOT, Permissions::from_mode(0o777)),
        "chmod",
    );
    isolated(as_user);
    must(fs::create_dir(format!("{ROOT}/root")), "root's directory");
    run("umount", &[ROOT]);
    run("e2fsck", &["-fn", IMAGE]);
    must(fs::remove_dir(ROOT), "rmdir");
    must(fs::remove_file(IMAGE), "remove the image");
}
