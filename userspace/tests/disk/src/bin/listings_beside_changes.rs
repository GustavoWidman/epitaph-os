//! Listings of directories with room for a few names at a time, on the disk's
//! filesystem, on a tmpfs and on an overlay, while names are made, removed and
//! renamed between the calls. Each has every name that stays, and has it once.
//! A listing can begin at any number, and two threads that share one get each
//! name once between them. Names of ext4 with one hash, and so with one
//! position, are each listed once with room for one name.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Seek, SeekFrom};
use std::ops::Range;
use std::os::fd::AsRawFd;
use std::process::Command;
use std::thread;

use cases::fail;
use cases::identity::{expect, must};
use cases::namespaces::umount;
use cases::overlays::Layers;
use cases::raw::{at, call, text, Sys};
use disk::written::Rng;

const ROOT: &str = "/listings-beside-changes";
/// Names that fit in an inode, in a block, and in neither, and how often each
/// number of them is listed beside other changes.
const SIZES: [(usize, u64); 4] = [(3, 3), (12, 3), (60, 3), (300, 2)];
/// Room for a name of 100 bytes.
const LEAST: usize = 128;
/// Room for one name of up to 12 bytes.
const ONE: usize = 32;

/// The names that one call finds with a buffer of `len` bytes, `None` at the
/// end.
fn read(dir: &File, len: usize) -> Option<Vec<String>> {
    let mut buf = vec![0u8; len];
    let args = [dir.as_raw_fd() as u64, buf.as_mut_ptr() as u64, len as u64];
    let filled = must(call(Sys::getdents64, args), "getdents64") as usize;
    let mut rest = &buf[..filled];
    let mut names = Vec::new();
    while !rest.is_empty() {
        let len = usize::from(u16::from_ne_bytes([rest[16], rest[17]]));
        let name = rest[19..len].split(|&byte| byte == 0).next().unwrap();
        names.push(String::from_utf8_lossy(name).into_owned());
        rest = &rest[len..];
    }
    names.retain(|name| name != "." && name != "..");
    (filled != 0).then_some(names)
}

fn name(kind: &str, i: usize) -> String {
    format!("{kind}-{i}-{}", "x".repeat(i * 7 % 80))
}

fn make(dir: &str, name: &str) {
    must(File::create_new(format!("{dir}/{name}")), "create");
}

/// One listing of `dir`, whose names are `there`.
fn beside_changes(dir: &str, mut there: BTreeSet<String>, rng: &mut Rng) {
    let mut stays = there.clone();
    let open = must(File::open(dir), "open");
    let mut listed = Vec::new();
    // Not without an end, as what is new may be listed.
    let mut left = 2 * there.len() + 40;
    let mut new = 0;
    while let Some(names) = read(&open, LEAST + 8 * rng.below(60)) {
        listed.extend(names);
        for _ in 0..rng.below(6).min(left) {
            left -= 1;
            new += 1;
            let made = name("new", new);
            let nth = rng.below(there.len().max(1));
            match (rng.below(4), there.iter().nth(nth).cloned()) {
                (0, Some(old)) => {
                    must(fs::remove_file(format!("{dir}/{old}")), "unlink");
                    there.remove(&old);
                    stays.remove(&old);
                }
                (1, Some(old)) => {
                    let (from, to) = (format!("{dir}/{old}"), format!("{dir}/{made}"));
                    must(fs::rename(from, to), "rename");
                    there.remove(&old);
                    stays.remove(&old);
                    there.insert(made);
                }
                _ => {
                    make(dir, &made);
                    there.insert(made);
                }
            }
        }
    }
    let names: BTreeSet<_> = listed.iter().cloned().collect();
    // No name is made twice, so none can be there twice.
    expect(listed.len(), names.len(), "names, each once");
    let missing: Vec<_> = stays.difference(&names).take(3).collect();
    if !missing.is_empty() {
        fail(format!("{dir}: {missing:?} stayed and are missing"));
    }
    let mut now = BTreeSet::new();
    let again = must(File::open(dir), "open");
    while let Some(names) = read(&again, 4096) {
        now.extend(names);
    }
    expect(now == there, true, "the names in the end");
}

/// Any number is a place to begin at, and the listing has an end from there.
fn from_anywhere(dir: &str, files: usize, rng: &mut Rng) {
    let mut open = must(File::open(dir), "open");
    let ends = [
        0,
        1,
        2,
        3,
        1 << 32,
        1 << 62,
        i64::MAX as u64 - 1,
        i64::MAX as u64,
    ];
    let others: Vec<_> = (0..20).map(|_| rng.word() >> (1 + rng.below(63))).collect();
    for place in ends.into_iter().chain(others) {
        // Not every filesystem has positions that large.
        if open.seek(SeekFrom::Start(place)).is_err() {
            continue;
        }
        let mut names = Vec::new();
        while let Some(next) = read(&open, 1024) {
            names.extend(next);
            if names.len() > files {
                fail(format!("{dir}: more names than there are from {place:#x}"));
            }
        }
        let different: BTreeSet<_> = names.iter().collect();
        expect(
            names.len(),
            different.len(),
            "names from anywhere, each once",
        );
    }
}

/// Two threads that read one open directory share its names.
fn by_two(dir: &str, files: usize) {
    let open = must(File::open(dir), "open");
    let list = || {
        let mut all = Vec::new();
        while let Some(names) = read(&open, 256) {
            all.extend(names);
        }
        all
    };
    let mut names = thread::scope(|scope| {
        let other = scope.spawn(list);
        let mut names = list();
        names.extend(
            other
                .join()
                .unwrap_or_else(|_| fail("a thread ended early")),
        );
        names
    });
    let listed = names.len();
    names.sort();
    names.dedup();
    expect(
        (listed, names.len()),
        (files, files),
        "names for two threads",
    );
}

/// Lists `dir`, which `make` fills with as many names as it is told and
/// `remove` takes away.
fn listings(dir: &str, make: impl Fn(usize) -> BTreeSet<String>, remove: impl Fn()) {
    for (files, rounds) in SIZES {
        for seed in 1..=rounds {
            let rng = &mut Rng(seed);
            let there = make(files);
            from_anywhere(dir, files, rng);
            by_two(dir, files);
            beside_changes(dir, there, rng);
            remove();
        }
    }
}

/// Makes `dir` with a file for each of `numbers`.
fn fill(dir: &str, numbers: Range<usize>) -> BTreeSet<String> {
    must(fs::create_dir_all(dir), "mkdir");
    let names = numbers.map(|i| name("stays", i));
    names.inspect(|name| make(dir, name)).collect()
}

fn of_one_filesystem(dir: &str) {
    let remove = || must(fs::remove_dir_all(dir), "remove");
    listings(dir, |files| fill(dir, 0..files), remove);
}

fn on_a_tmpfs() {
    let on = format!("{ROOT}/tmpfs");
    must(fs::create_dir(&on), "mkdir");
    let (place, kind) = (text(&on), text("tmpfs"));
    let args = [at(&kind), at(&place), at(&kind), 0, 0];
    must(call(Sys::mount, args), "mount a tmpfs");
    of_one_filesystem(&format!("{on}/dir"));
    must(umount(&on, 0), "umount");
}

/// A directory of an overlay with one name in `every` in the upper layer and
/// the others in the lower one: all, none, or a third.
fn on_an_overlay(every: Option<usize>) {
    let layers = Layers::new(&format!("{ROOT}/layers"));
    let make = |files: usize| {
        // The layers do not change while an overlay is on them.
        let layers = Layers::new(&layers.0);
        let split = every.map_or(0, |every| files / every);
        let mut there = BTreeSet::new();
        if every.is_some() {
            there.extend(fill(&layers.at("upper/dir"), 0..split));
        }
        if every != Some(1) {
            there.extend(fill(&layers.at("low1/dir"), split..files));
        }
        layers.mount("");
        there
    };
    let remove = || {
        layers.unmount();
        must(fs::remove_dir_all(&layers.0), "remove the layers");
    };
    listings(&layers.at("merged/dir"), make, remove);
}

/// The hash of `name` in an ext4 directory with the oldest kind of hash.
fn legacy_hash(name: &[u8]) -> u32 {
    let (mut hash, mut before) = (0x12A3_FE2D_u32, 0x37AB_E8F9_u32);
    for &byte in name {
        let mixed = hash ^ u32::from(byte).wrapping_mul(7_152_373);
        let mut next = before.wrapping_add(mixed);
        if next & 0x8000_0000 != 0 {
            next = next.wrapping_sub(0x7FFF_FFFF);
        }
        (before, hash) = (hash, next);
    }
    hash << 1
}

/// Names that share their hash with another one.
fn of_one_hash() -> Vec<String> {
    let name = |i: u32| format!("{:x}", i.wrapping_mul(0x9E37_79B1));
    let hashed = |i| (legacy_hash(name(i).as_bytes()), i);
    let mut all: Vec<_> = (0..400_000).map(hashed).collect();
    all.sort_unstable();
    let shared = all
        .chunk_by(|a, b| a.0 == b.0)
        .filter(|same| same.len() > 1);
    let names: Vec<_> = shared.take(60).flatten().map(|&(_, i)| name(i)).collect();
    expect(names.len() >= 60, true, "enough names");
    names
}

fn run(tool: &str, args: &[&str]) {
    let status = Command::new(format!("/nix/profile/disk/{tool}"))
        .args(args)
        .status();
    if !must(status, tool).success() {
        fail(format!("{tool} {args:?} failed"));
    }
}

fn names_of_one_hash() {
    let (image, on) = (format!("{ROOT}/image"), format!("{ROOT}/ext4"));
    must(fs::create_dir(&on), "mkdir");
    let file = must(File::create(&image), "create");
    must(file.set_len(8 << 20), "grow");
    run("mkfs.ext4", &["-q", "-F", "-b", "1024", &image]);
    run("tune2fs", &["-E", "hash_alg=legacy", &image]);
    run("mount", &["-t", "ext4", "-o", "loop", &image, &on]);
    let dir = format!("{on}/dir");
    let names = of_one_hash();
    // In one block and in an index.
    for count in [6, names.len()] {
        must(fs::create_dir(&dir), "mkdir");
        let names: BTreeSet<_> = names[..count].iter().cloned().collect();
        names.iter().for_each(|name| make(&dir, name));
        let open = must(File::open(&dir), "open");
        let mut listed = Vec::new();
        while let Some(names) = read(&open, ONE) {
            listed.extend(names);
            if listed.len() > count {
                fail("a listing of names with one hash goes on for ever");
            }
        }
        expect(listed.len(), count, "names of one hash");
        expect(listed.into_iter().collect(), names, "names of one hash");
        must(fs::remove_dir_all(&dir), "remove");
    }
    must(umount(&on, 0), "umount");
    must(fs::remove_file(&image), "unlink");
}

fn main() {
    let _ = fs::remove_dir_all(ROOT);
    must(fs::create_dir(ROOT), "mkdir");
    of_one_filesystem(&format!("{ROOT}/dir"));
    on_a_tmpfs();
    for every in [Some(1), None, Some(3)] {
        on_an_overlay(every);
    }
    names_of_one_hash();
    must(fs::remove_dir_all(ROOT), "remove");
}
