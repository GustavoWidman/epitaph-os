//! The limits of a tmpfs: the pages and inodes its mount options give it,
//! what fails past them, and what `statfs` and `/proc/mounts` tell of them.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt};

use cases::identity::{expect, must};
use cases::memory::{fault, Region, MAP_SHARED, PAGE, PROT_RW, SIGBUS};
use cases::raw::{at, call, text, Sys, EINVAL, ENOSPC};

const MS_REMOUNT: u64 = 32;
const P: u64 = PAGE as u64;
const HERE: &str = "/tmp/tmpfs_limits";

fn mount(flags: u64, options: &str) -> Result<u64, i32> {
    let (kind, target, options) = (text("tmpfs"), text(HERE), text(options));
    let args = [at(&kind), at(&target), at(&kind), flags, at(&options)];
    call(Sys::mount, args)
}

fn unmount() {
    must(call(Sys::umount2, [at(&text(HERE)), 0]), "umount");
}

fn path(name: &str) -> String {
    format!("{HERE}/{name}")
}

fn errno<T>(result: std::io::Result<T>) -> Result<T, i32> {
    result.map_err(|err| err.raw_os_error().unwrap_or(0))
}

/// Blocks, free blocks, files and free files, as `statfs` has them.
fn counts(place: &str) -> [u64; 4] {
    let mut counts = [0u64; 15];
    must(
        call(Sys::statfs, [at(&text(place)), counts.as_mut_ptr() as u64]),
        "statfs",
    );
    let [_, size, blocks, free, available, files, free_files, ..] = counts;
    expect(size, P, "the block size");
    expect(available, free, "what is there for everybody");
    [blocks, free, files, free_files]
}

/// The options `/proc/mounts` shows of a size and a number of inodes.
fn shown() -> Vec<String> {
    let mounts = must(errno(fs::read_to_string("/proc/mounts")), "/proc/mounts");
    let line = mounts
        .lines()
        .find(|line| line.split(' ').nth(1) == Some(HERE));
    let options = line.and_then(|line| line.split(' ').nth(3)).unwrap_or("");
    let limit = |option: &&str| option.starts_with("size=") || option.starts_with("nr_inodes=");
    options.split(',').filter(limit).map(String::from).collect()
}

fn open(name: &str) -> File {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    must(errno(options.open(path(name))), name)
}

/// The pages of memory of the machine.
fn memory() -> u64 {
    let text = must(errno(fs::read_to_string("/proc/meminfo")), "/proc/meminfo");
    let total = text.lines().find_map(|line| line.strip_prefix("MemTotal:"));
    let kib = total.and_then(|total| total.trim().strip_suffix(" kB"));
    let kib = kib.and_then(|kib| kib.parse::<u64>().ok());
    must(kib.ok_or(0), "MemTotal") / 4
}

/// Half the memory, and as many inodes as that has pages.
fn by_default() {
    must(mount(0, ""), "a tmpfs");
    let half = memory() / 2;
    let [blocks, free, files, free_files] = counts(HERE);
    expect((blocks, files), (half, half), "the limits");
    expect((free, free_files), (half, half - 1), "what is left of them");
    expect(shown(), vec![], "what is shown of them");
    unmount();
    must(mount(0, "size=10%"), "a tenth");
    let tenth = (2 * half).div_ceil(10);
    let close = counts(HERE)[0].abs_diff(tenth) <= 1;
    expect(close, true, "a tenth of the memory");
    unmount();
    must(mount(0, "size=0,nr_inodes=0"), "no limits");
    expect(counts(HERE), [0; 4], "the counts of none");
    unmount();
}

fn full_of_pages() {
    must(mount(0, "size=64k"), "a small tmpfs");
    expect(shown(), vec!["size=64k".into()], "its options");
    let mut file = open("file");
    let data = vec![7; 20 * PAGE];
    expect(errno(file.write(&data)), Ok(16 * PAGE), "a long write");
    expect(errno(file.write(b"x")), Err(ENOSPC), "one more byte");
    expect(
        must(errno(file.metadata()), "stat").size(),
        16 * P,
        "its size",
    );
    expect(counts(HERE)[1], 0, "the free blocks");
    expect(errno(file.write_at(b"x", 0)), Ok(1), "a byte it has");
    let other = open("other");
    expect(errno(other.set_len(4 * P)), Ok(()), "a hole");
    let mapped = must(
        Region::map(4, PROT_RW, MAP_SHARED, other.as_raw_fd()),
        "mmap",
    );
    // A shared mapping puts a page in a hole that it only reads, too.
    let read = fault(|| _ = mapped.get(1)).map(|(signal, _)| signal);
    expect(read, Some(SIGBUS), "a read of the hole");
    let store = fault(|| mapped.set(1, 1)).map(|(signal, _)| signal);
    expect(store, Some(SIGBUS), "a store to the hole");
    expect(errno(file.set_len(15 * P)), Ok(()), "a truncate");
    expect(fault(|| mapped.set(1, 1)), None, "a store with room for it");
    expect(counts(HERE)[1], 0, "the free blocks after it");
    let room = |len: u64| call(Sys::fallocate, [other.as_raw_fd() as u64, 0, 0, len]);
    expect(room(2 * P), Err(ENOSPC), "room for more");
    must(errno(fs::remove_file(path("file"))), "unlink");
    expect(counts(HERE)[1], 0, "an open file keeps its blocks");
    drop(file);
    expect(counts(HERE)[1], 15, "the blocks of a file that went");
    expect(room(16 * P), Ok(0), "room for all there is");
    mapped.unmap(0..4);
    drop(other);
    unmount();
}

fn full_of_inodes() {
    must(mount(0, "nr_inodes=4"), "a tmpfs of few inodes");
    open("one");
    must(errno(fs::create_dir(path("two"))), "mkdir");
    must(errno(fs::hard_link(path("one"), path("link"))), "link");
    expect(counts(HERE)[3], 0, "the free inodes");
    let kind = File::create(path("four"))
        .map(drop)
        .map_err(|err| err.kind());
    expect(kind, Err(ErrorKind::StorageFull), "a fourth");
    let link = fs::hard_link(path("one"), path("again"));
    expect(errno(link), Err(ENOSPC), "one more link");
    must(errno(fs::remove_file(path("link"))), "unlink");
    must(errno(fs::rename(path("one"), path("moved"))), "rename");
    expect(counts(HERE)[3], 1, "the inode of the link");
    open("four");
    unmount();
}

fn set(name: &str, value: &[u8]) -> Result<u64, i32> {
    let (file, name) = (text(&path("one")), text(name));
    let (from, len) = (value.as_ptr() as u64, value.len() as u64);
    call(Sys::setxattr, [at(&file), at(&name), from, len, 0])
}

/// An inode counts for 1024 bytes, and an attribute for its name, its value
/// and 40 bytes.
fn full_of_attributes() {
    must(mount(0, "nr_inodes=4"), "a tmpfs of few inodes");
    open("one");
    let value = [7; 1024 - 40 - 6];
    must(set("user.a", &value), "the first attribute");
    expect(counts(HERE)[3], 1, "the free inodes beside one");
    must(set("user.b", &value), "the second attribute");
    expect(counts(HERE)[3], 0, "the free inodes beside two");
    expect(set("user.c", b""), Err(ENOSPC), "a third");
    let file = File::create(path("two")).map(drop);
    expect(errno(file), Err(ENOSPC), "another file");
    let (file, name) = (text(&path("one")), text("user.a"));
    must(
        call(Sys::removexattr, [at(&file), at(&name)]),
        "removexattr",
    );
    expect(counts(HERE)[3], 1, "the room of what was removed");
    must(set("user.c", b""), "a third in its room");
    must(errno(fs::remove_file(path("one"))), "unlink");
    expect(counts(HERE)[3], 3, "the room of the file");
    unmount();
}

fn moved_limits() {
    must(mount(0, "size=64k,nr_inodes=10"), "a tmpfs");
    must(errno(open("file").write_all(&vec![1; 8 * PAGE])), "write");
    let remount = |options: &str| mount(MS_REMOUNT, options);
    expect(remount("size=16k"), Err(EINVAL), "less than it holds");
    expect(remount("nr_inodes=1"), Err(EINVAL), "fewer than it holds");
    expect(remount("size=1x"), Err(EINVAL), "a size that is none");
    expect(counts(HERE), [16, 8, 10, 8], "the counts after all that");
    expect(remount("size=32k"), Ok(0), "what it holds");
    expect(counts(HERE), [8, 0, 10, 8], "the counts of that");
    expect(remount("size=1m,nr_inodes=1k"), Ok(0), "more");
    let options = vec!["size=1024k".into(), "nr_inodes=1024".into()];
    expect(shown(), options, "the options of that");
    expect(remount("size=0"), Ok(0), "no limit");
    expect(remount("size=1m"), Err(EINVAL), "a limit after none");
    unmount();
}

fn main() {
    must(errno(fs::create_dir_all(HERE)), "mkdir");
    by_default();
    full_of_pages();
    full_of_inodes();
    full_of_attributes();
    moved_limits();
    // A filesystem the kernel makes up has no blocks.
    expect(counts("/proc"), [0; 4], "the counts of procfs");
}
