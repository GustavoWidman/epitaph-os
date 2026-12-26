//! What `getdents64` finds in the root of a FAT volume and in directories below
//! it: `.` and `..` first, with the numbers of the directory and of the one
//! above it, and each name once, also for who goes back to where a listing was.

use std::fs::{self, File};
use std::io::{self, Seek, SeekFrom};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Command;

use cases::fail;
use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use disk::stay::{make, mount, unmount};

const IMAGE: &str = "/fat-listings.img";
const ROOT: &str = "/fat-listings";
/// Of a size that takes several calls for one of these directories.
const NAMES: usize = 90;

/// What a tool prints.
fn run(tool: &str, args: &[&str]) -> String {
    let output = Command::new(format!("/nix/profile/disk/{tool}"))
        .args(args)
        .output();
    let output = must(output, tool);
    if !output.status.success() {
        fail(format!("{tool} {args:?} failed: {output:?}"));
    }
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

#[derive(Debug, Clone, PartialEq)]
struct Entry {
    name: String,
    ino: u64,
    /// The position after it.
    next: u64,
}

/// What is left of `dir`, with a buffer of `len` bytes for each call.
fn read_all(dir: &File, len: usize) -> Vec<Entry> {
    let mut all = Vec::new();
    loop {
        let mut buf = vec![0u8; len];
        let args = [dir.as_raw_fd() as u64, buf.as_mut_ptr() as u64, len as u64];
        let filled = must(call(Sys::getdents64, args), "getdents64") as usize;
        if filled == 0 {
            return all;
        }
        let mut rest = &buf[..filled];
        while !rest.is_empty() {
            let word = |at: usize| u64::from_ne_bytes(rest[at..at + 8].try_into().unwrap());
            let (ino, next) = (word(0), word(8));
            let (entry, after) = rest.split_at(u16::from_ne_bytes([rest[16], rest[17]]) as usize);
            let name = entry[19..].split(|&byte| byte == 0).next().unwrap();
            let name = String::from_utf8_lossy(name).into_owned();
            all.push(Entry { name, ino, next });
            rest = after;
        }
    }
}

/// Looks at `path`, which has `names` and is below `above`.
fn look(path: &str, above: &str, names: &[String]) {
    let mut dir = must(File::open(path), path);
    let all = read_all(&dir, 4096);
    let number = |path: &str| must(fs::metadata(path), path).ino();
    let dots = all.iter().take(2).map(|entry| (&*entry.name, entry.ino));
    expect(
        dots.collect::<Vec<_>>(),
        vec![(".", number(path)), ("..", number(above))],
        &format!("the first two of {path}"),
    );
    let mut found: Vec<_> = all.iter().skip(2).map(|entry| entry.name.clone()).collect();
    found.sort();
    expect(&*found, names, &format!("the others of {path}"));

    must(dir.rewind(), "rewinding");
    expect(read_all(&dir, 64), all.clone(), "a few names at a time");
    for (at, entry) in all.iter().enumerate() {
        must(dir.seek(SeekFrom::Start(entry.next)), "lseek");
        let after = format!("what follows {} in {path}", entry.name);
        expect(&*read_all(&dir, 4096), &all[at + 1..], &after);
    }
}

fn main() {
    if !Path::new("/sys/block").exists() {
        // Where findfs looks for the disks.
        make("/sys");
        mount("none", "/sys", "sysfs", 0, "");
    }
    let volume = run("findfs", &["LABEL=TESTESP"]);
    let mut volume = must(File::open(volume), "the volume");
    let mut image = must(File::create(IMAGE), "the image");
    must(io::copy(&mut volume, &mut image), "a copy of the volume");
    drop(image);
    let device = run("losetup", &["--find", "--show", IMAGE]);
    make(ROOT);
    mount(&device, ROOT, "vfat", 0, "");

    let empty = format!("{ROOT}/many/empty");
    make(&empty);
    let many = format!("{ROOT}/many");
    let mut names = vec!["empty".to_string()];
    for number in 0..NAMES {
        // Short ones have one slot on the disk, long ones several.
        let name = format!("{number:02}{}", "-long".repeat(number % 7));
        must(File::create(format!("{many}/{name}")), &name);
        names.push(name);
    }
    names.sort();
    let of_root = must(fs::read_dir(ROOT), ROOT).map(|entry| {
        let name = must(entry, "an entry").file_name();
        name.to_string_lossy().into_owned()
    });
    let mut of_root: Vec<_> = of_root.collect();
    of_root.sort();

    look(ROOT, ROOT, &of_root);
    look(&many, ROOT, &names);
    look(&empty, &many, &[]);

    must(unmount(ROOT, 0), "umount");
    run("losetup", &["-d", &device]);
    must(fs::remove_file(IMAGE), "removing the image");
}
