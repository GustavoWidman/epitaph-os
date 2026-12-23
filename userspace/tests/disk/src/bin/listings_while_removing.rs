//! Two listings of a directory, read a few names at a time, while names that
//! they passed and names that they have yet to come to are removed: neither
//! has a name twice or misses one that stays. A listing that goes back to
//! where it was after a name has what is left of those that followed.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Seek, SeekFrom};
use std::os::fd::AsRawFd;

use cases::fail;
use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use cases::turns::is_epitaph;
use disk::written::Rng;

const DIR: &str = "/listings";
/// Names that fit in an inode, in a block, and in neither.
const SIZES: [usize; 4] = [2, 6, 60, 3000];
const ROUNDS: u64 = 4;

/// A name and the position after it.
type Entry = (String, i64);

/// The entries that one call finds with a buffer of `len` bytes.
fn read(dir: &File, len: usize) -> Vec<Entry> {
    let mut buf = vec![0u64; len / 8];
    let args = [dir.as_raw_fd() as u64, buf.as_mut_ptr() as u64, len as u64];
    let filled = must(call(Sys::getdents64, args), "getdents64") as usize;
    let bytes: Vec<u8> = buf.iter().flat_map(|word| word.to_ne_bytes()).collect();
    let mut rest = &bytes[..filled];
    let mut entries = Vec::new();
    while !rest.is_empty() {
        let next = i64::from_ne_bytes(rest[8..16].try_into().unwrap());
        let (entry, after) = rest.split_at(u16::from_ne_bytes([rest[16], rest[17]]) as usize);
        let name = entry[19..].split(|&byte| byte == 0).next().unwrap();
        let name = String::from_utf8_lossy(name).into_owned();
        if name != "." && name != ".." {
            entries.push((name, next));
        }
        rest = after;
        if rest.is_empty() && entries.is_empty() {
            // Only the two that do not count: go on behind them.
            entries = read(dir, len);
        }
    }
    entries
}

fn read_all(dir: &File) -> Vec<Entry> {
    let mut all = Vec::new();
    loop {
        match read(dir, 4096) {
            entries if entries.is_empty() => return all,
            entries => all.extend(entries),
        }
    }
}

fn round(files: usize, rng: &mut Rng, strict: bool) {
    must(fs::create_dir_all(DIR), "mkdir");
    let mut there = BTreeSet::new();
    for i in 0..files {
        let name = format!("{i}{}", "-".repeat(i % 23));
        must(File::create(format!("{DIR}/{name}")), "create");
        there.insert(name);
    }
    let open = || must(File::open(DIR), "open");
    let order = read_all(&open());
    expect(order.len(), files, "the names at first");
    let dirs = [open(), open()];
    let mut listed = [const { Vec::<String>::new() }; 2];
    loop {
        let mut over = true;
        for (dir, listed) in dirs.iter().zip(&mut listed) {
            let entries = read(dir, 64 + 8 * rng.below(24));
            over &= entries.is_empty();
            for (name, _) in entries {
                // Linux lists the one that did not fit the last buffer.
                if strict && !there.contains(&name) {
                    fail(format!("{files} files: {name} is listed and gone"));
                }
                listed.push(name);
            }
        }
        if over {
            break;
        }
        let read = listed[rng.below(2)].last();
        let at = order.iter().position(|(name, _)| Some(name) == read);
        let first = at.unwrap_or(0).saturating_sub(rng.below(8));
        for (name, _) in order.iter().skip(first).take(rng.below(12)) {
            if there.remove(name) {
                must(fs::remove_file(format!("{DIR}/{name}")), "unlink");
            }
        }
    }
    for listed in &listed {
        let names: BTreeSet<_> = listed.iter().cloned().collect();
        expect(names.len(), listed.len(), "names, each once");
        let missing = there.difference(&names).next();
        expect(missing, None, "a name that stayed and is missing");
    }

    let [mut dir, _] = dirs;
    for _ in 0..files.min(50) {
        let at = rng.below(files);
        must(dir.seek(SeekFrom::Start(order[at].1 as u64)), "lseek");
        let names: Vec<_> = read_all(&dir).into_iter().map(|(name, _)| name).collect();
        let left = order[at + 1..].iter().map(|(name, _)| name);
        let left: Vec<_> = left.filter(|name| there.contains(*name)).cloned().collect();
        expect(names, left, "what follows a name that may be gone");
    }
    must(fs::remove_dir_all(DIR), "remove");
}

fn main() {
    let strict = is_epitaph();
    let _ = fs::remove_dir_all(DIR);
    for files in SIZES {
        for seed in 1..=ROUNDS {
            round(files, &mut Rng(seed), strict);
        }
    }
}
