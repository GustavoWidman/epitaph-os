//! Files made and removed one after the other, many more than the filesystem
//! has inodes: each gives its inode back once nothing uses it, without a flush
//! of the disk if nothing did when it was removed. Once files take
//! every inode, one more fails without a flush of the disk.

use std::fs::{self, File};
use std::io::ErrorKind;
use std::os::unix::fs::FileExt;
use std::process::Command;

use cases::fail;
use cases::identity::{expect, must};
use cases::turns::is_epitaph;
use disk::device;

const IMAGE: &str = "/few-inodes.img";
const ROOT: &str = "/few-inodes";
const FILES: usize = 2000;
const TRIES: u64 = 200;
/// Flushes that others may ask for meanwhile, as the commit of every 5 seconds.
const FLUSHES: u64 = 20;

fn run(tool: &str, args: &[&str]) {
    let status = Command::new(format!("/nix/profile/disk/{tool}"))
        .args(args)
        .status();
    if !must(status, tool).success() {
        fail(format!("{tool} {args:?} failed"));
    }
}

/// Takes every inode, then tries for one more.
fn full() {
    let data = must(File::create(format!("{ROOT}/data")), "create");
    must(
        data.write_all_at(&vec![1; TRIES as usize * 4096], 0),
        "write",
    );
    let made = (0..FILES).map(|i| File::create_new(format!("{ROOT}/{i}")));
    let err = made.filter_map(Result::err).next();
    let kind = err.map(|err| err.kind());
    expect(kind, Some(ErrorKind::StorageFull), "the end of the inodes");
    must(data.sync_all(), "fsync");
    let disk = device::of(ROOT);
    let fails = |what: &str, change: &dyn Fn(u64)| {
        let before = device::counters(disk).flushes;
        for i in 0..TRIES {
            change(i);
            let made = File::create_new(format!("{ROOT}/more")).map(drop);
            let kind = made.map_err(|err| err.kind());
            expect(kind, Err(ErrorKind::StorageFull), what);
        }
        let flushes = device::counters(disk).flushes - before;
        println!("{TRIES} files without an inode, {what}: {flushes} flushes");
        flushes
    };
    let flushes = fails("alone", &|_| ());
    // Linux commits for each of these, though blocks are no help.
    let freeing = fails("while blocks come free", &|i| {
        must(data.set_len((TRIES - 1 - i) * 4096), "truncate");
    });
    if flushes > FLUSHES || is_epitaph() && freeing > FLUSHES {
        fail(format!(
            "failed files flushed the disk {flushes} and {freeing} times"
        ));
    }
    must(fs::remove_file(format!("{ROOT}/0")), "remove");
    let made = File::create_new(format!("{ROOT}/more"));
    must(made, "create with the inode of a removed file");
}

fn main() {
    must(fs::create_dir(ROOT), "mkdir");
    let image = must(File::create(IMAGE), "the image");
    must(image.set_len(32 << 20), "the image's size");
    drop(image);
    run("mkfs.ext4", &["-q", "-F", "-b", "4096", "-N", "64", IMAGE]);
    run("mount", &["-t", "ext4", "-o", "loop", IMAGE, ROOT]);
    let (one, other) = (format!("{ROOT}/one"), format!("{ROOT}/other"));
    let mut wrong = Vec::new();
    let disk = device::of(ROOT);
    let mut check = |what: &str, at_once: bool, round: &dyn Fn() -> std::io::Result<()>| {
        let before = device::counters(disk).flushes;
        for i in 0..FILES {
            if let Err(err) = round() {
                wrong.push(format!("{what} {i}: {err}"));
                break;
            }
        }
        let flushes = device::counters(disk).flushes - before;
        println!("{what}: {flushes} flushes");
        if at_once && flushes > FLUSHES {
            wrong.push(format!("{what}: {flushes} flushes"));
        }
        let _ = fs::remove_file(&one);
        let _ = fs::remove_file(&other);
        // What waits for a commit does not count for the next kind.
        must(must(File::open(ROOT), "open").sync_all(), "fsync");
    };
    check("unlinked file", true, &|| {
        File::create_new(&one)?;
        fs::remove_file(&one)
    });
    check("file closed after its unlink", false, &|| {
        let open = File::create_new(&one)?;
        fs::remove_file(&one)?;
        drop(open);
        Ok(())
    });
    check("removed directory", true, &|| {
        fs::create_dir(&one)?;
        fs::remove_dir(&one)
    });
    check("replaced file", true, &|| {
        File::create_new(&one)?;
        fs::rename(&one, &other)
    });
    if !wrong.is_empty() {
        fail(wrong.join("; "));
    }
    full();
    run("umount", &[ROOT]);
    run("e2fsck", &["-fn", IMAGE]);
}
