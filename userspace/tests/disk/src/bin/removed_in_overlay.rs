//! Files removed through an overlay, many more than the filesystem of its
//! upper layer has inodes: each gives its inode back in the call that removes
//! it, unless somebody still has the file or it has another name.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirEntryExt, FileExt, MetadataExt, OpenOptionsExt};
use std::process::Command;

use cases::fail;
use cases::identity::{expect, must};
use disk::device;

const IMAGE: &str = "/removed-in-overlay.img";
/// The filesystem of the upper layer.
const DISK: &str = "/removed-in-overlay";
const LOWER: &str = "/removed-in-overlay-lower";
const SEEN: &str = "/removed-in-overlay-seen";
const FILES: usize = 2000;
/// Flushes that others may ask for meanwhile, as the commit of every 5 seconds.
const FLUSHES: u64 = 20;
const DATA: [u8; 9000] = [7; 9000];
const O_PATH: i32 = 0o10000000;

fn run(tool: &str, args: &[&str]) {
    let status = Command::new(format!("/nix/profile/disk/{tool}"))
        .args(args)
        .status();
    if !must(status, tool).success() {
        fail(format!("{tool} {args:?} failed"));
    }
}

fn seen(name: &str) -> String {
    format!("{SEEN}/{name}")
}

/// Makes and removes files with `round`, which must not wait for commits.
fn at_once(what: &str, round: &dyn Fn() -> io::Result<()>) {
    let disk = device::of(DISK);
    let before = device::counters(disk).flushes;
    for i in 0..FILES {
        must(round(), &format!("{what} {i}"));
    }
    let flushes = device::counters(disk).flushes - before;
    println!("{what}: {flushes} flushes");
    if flushes > FLUSHES {
        fail(format!("{what}: {flushes} flushes"));
    }
}

/// Makes files until no inode is left: none gets `inode`.
fn is_not_reused(what: &str, inode: u64) {
    let mut made = Vec::new();
    for i in 0..FILES {
        let path = format!("{DISK}/{i}");
        let Ok(new) = File::create_new(&path) else {
            break;
        };
        made.push(path);
        if must(new.metadata(), "stat").ino() == inode {
            fail(format!("{what}: inode {inode} has two files"));
        }
        // An inode without room for data is enough.
        let _ = new.write_all_at(&[1; 4096], 0);
    }
    must(must(File::open(DISK), "open").sync_all(), "fsync");
    for path in made {
        must(fs::remove_file(path), "remove");
    }
}

/// `file` keeps its inode and its data when the other inodes are used up.
fn is_kept(what: &str, file: &File, inode: u64) {
    is_not_reused(what, inode);
    let mut data = vec![0; DATA.len()];
    must(file.read_exact_at(&mut data, 0), what);
    expect(data == DATA, true, what);
}

/// A handle that has a file without having it open.
fn handle(path: &str) -> File {
    let options = OpenOptions::new()
        .read(true)
        .custom_flags(O_PATH)
        .open(path);
    must(options, "open with O_PATH")
}

/// The inode of `name` in the upper layer, as its directory tells it: a look
/// at the file itself has the kernel remember it, which keeps the inode.
fn upper_inode(name: &str) -> u64 {
    let entries = must(fs::read_dir(format!("{DISK}/upper")), "the upper layer");
    let entry = entries
        .map(|entry| must(entry, "an entry"))
        .find(|entry| entry.file_name() == name);
    entry.unwrap_or_else(|| fail(format!("no {name}"))).ino()
}

fn new_file(name: &str) -> File {
    let options = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(seen(name));
    let file = must(options, "create");
    must(file.write_all_at(&DATA, 0), "write");
    file
}

fn main() {
    for dir in [DISK, LOWER, SEEN] {
        must(fs::create_dir(dir), "mkdir");
    }
    must(fs::write(format!("{LOWER}/below"), DATA), "write");
    let image = must(File::create(IMAGE), "the image");
    must(image.set_len(32 << 20), "the image's size");
    drop(image);
    run("mkfs.ext4", &["-q", "-F", "-b", "4096", "-N", "64", IMAGE]);
    run("mount", &["-t", "ext4", "-o", "loop", IMAGE, DISK]);
    let (upper, work) = (format!("{DISK}/upper"), format!("{DISK}/work"));
    must(fs::create_dir(&upper), "mkdir");
    must(fs::create_dir(&work), "mkdir");
    let options = format!("lowerdir={LOWER},upperdir={upper},workdir={work}");
    run("mount", &["-t", "overlay", "-o", &options, "overlay", SEEN]);

    let (one, other) = (seen("one"), seen("other"));
    at_once("unlinked file", &|| {
        File::create_new(&one)?;
        fs::remove_file(&one)
    });
    at_once("removed directory", &|| {
        fs::create_dir(&one)?;
        fs::remove_dir(&one)
    });
    at_once("replaced file", &|| {
        File::create_new(&one)?;
        fs::rename(&one, &other)
    });
    must(fs::remove_file(&other), "remove");

    let open = new_file("open");
    let inode = upper_inode("open");
    must(fs::remove_file(seen("open")), "remove");
    is_kept("an open file", &open, inode);
    drop(open);

    drop(new_file("path"));
    let inode = upper_inode("path");
    let path = handle(&seen("path"));
    must(fs::remove_file(seen("path")), "remove");
    is_not_reused("a file with a handle", inode);
    let again = File::open(format!("/proc/self/fd/{}", path.as_raw_fd()));
    is_kept("a file with a handle", &must(again, "open again"), inode);
    drop(path);

    must(fs::create_dir(seen("dir")), "mkdir");
    let inode = upper_inode("dir");
    let dir = handle(&seen("dir"));
    must(fs::remove_dir(seen("dir")), "rmdir");
    is_not_reused("a directory with a handle", inode);
    drop(dir);

    let direct = new_file("direct");
    let inode = upper_inode("direct");
    drop(direct);
    let direct = must(File::open(format!("{upper}/direct")), "open");
    must(fs::remove_file(seen("direct")), "remove");
    is_kept("a file open in the upper layer", &direct, inode);
    drop(direct);

    drop(new_file("name"));
    let inode = upper_inode("name");
    must(fs::hard_link(seen("name"), seen("link")), "link");
    must(fs::remove_file(seen("name")), "remove");
    let link = must(File::open(seen("link")), "open");
    is_kept("a file with another name", &link, inode);
    must(fs::remove_file(seen("link")), "remove");
    is_kept("a file whose other name went too", &link, inode);
    drop(link);

    let below = OpenOptions::new()
        .read(true)
        .write(true)
        .open(seen("below"));
    let below = must(below, "open");
    must(below.write_all_at(&DATA[..1], 0), "write");
    let inode = upper_inode("below");
    must(fs::remove_file(seen("below")), "remove");
    is_kept("a file that was copied up", &below, inode);
    drop(below);
    let lower = must(fs::read(format!("{LOWER}/below")), "read");
    expect(lower == DATA, true, "the file of the lower layer");

    run("umount", &[SEEN]);
    run("umount", &[DISK]);
    run("e2fsck", &["-fn", IMAGE]);
}
