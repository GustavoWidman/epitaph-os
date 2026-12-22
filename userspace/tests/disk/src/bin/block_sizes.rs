//! A file on filesystems with blocks of 1, 2 and 4 KiB takes a long random
//! mix of writes, stores through a mapping, truncates, preallocation, punched
//! holes, ranges taken out and put in, and direct transfers, and holds what a
//! model of it in memory does: after each change, read back from the disk, and
//! after the filesystem was unmounted and checked.

use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::process::Command;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::{expect, must};
use cases::memory::Region;
use cases::raw::{call, Sys};
use cases::turns::is_epitaph;
use disk::device::{Aligned, O_DIRECT};
use disk::written::{Rng, PAGE};

const IMAGE: &str = "/block-sizes.img";
const ROOT: &str = "/block-sizes";
const PATH: &str = "/block-sizes/file";
const PAGES: usize = 12;
const LIMIT: usize = PAGES * PAGE;
const SECTOR: usize = 512;

const EINVAL: i32 = 22;
const PROT_READ_WRITE: i32 = 3;
const MAP_SHARED: i32 = 1;
const POSIX_FADV_DONTNEED: u64 = 4;
const KEEP_SIZE: u64 = 1;
const PUNCH_HOLE: u64 = 2;
const COLLAPSE_RANGE: u64 = 8;
const ZERO_RANGE: u64 = 0x10;
const INSERT_RANGE: u64 = 0x20;

fn main() {
    let steps = if cases::emulated() { 300 } else { 1500 };
    must(fs::create_dir(ROOT), "mkdir");
    let mut limit = Duration::ZERO;
    let start = Instant::now();
    for block in ["1024", "2048", "4096"] {
        limit += Duration::from_secs(5);
        run("bin/truncate", &["-s", "32M", IMAGE]);
        run("disk/mkfs.ext4", &["-q", "-F", "-b", block, IMAGE]);
        for seed in 0..4 {
            // A slow host has the time for some of the mixes only.
            if seed > 0 && start.elapsed() > limit {
                break;
            }
            let mut mix = Mix::new(block, seed);
            for _ in 0..steps {
                mix.step();
            }
            mix.finish();
        }
        must(fs::remove_file(IMAGE), "remove the image");
    }
    must(fs::remove_dir(ROOT), "rmdir");
}

fn run(tool: &str, args: &[&str]) {
    let status = Command::new(format!("/nix/profile/{tool}"))
        .args(args)
        .status();
    if !must(status, tool).success() {
        fail(format!("{tool} {args:?} failed"));
    }
}

fn mount() {
    run("disk/mount", &["-t", "ext4", "-o", "loop", IMAGE, ROOT]);
}

/// What the file must hold, and how it came to.
struct Model {
    bytes: Vec<u8>,
    block: &'static str,
    seed: u64,
    steps: usize,
    last: String,
}

impl Model {
    /// Makes it hold `data` at `at`.
    fn put(&mut self, at: usize, data: &[u8]) {
        let end = at + data.len();
        self.bytes.resize(self.bytes.len().max(end), 0);
        self.bytes[at..end].copy_from_slice(data);
    }

    fn history(&self) -> String {
        let Model {
            block,
            seed,
            steps,
            last,
            ..
        } = self;
        format!("blocks of {block}, seed {seed}, step {steps}, {last}")
    }

    /// Fails unless the last step worked.
    fn did<T>(&self, result: std::io::Result<T>) -> T {
        result.unwrap_or_else(|error| fail(format!("{}: {error}", self.history())))
    }

    fn check(&self, place: &str) {
        let held = must(fs::read(PATH), "reading the file");
        self.compare(&held, &self.bytes, place);
    }

    fn compare(&self, held: &[u8], wanted: &[u8], place: &str) {
        if held == wanted {
            return;
        }
        let differs = held
            .iter()
            .zip(wanted)
            .position(|(held, wanted)| held != wanted);
        fail(format!(
            "{}: {place} {} bytes, want {}, and the first difference at {differs:?}",
            self.history(),
            held.len(),
            wanted.len(),
        ));
    }
}

struct Mix {
    model: Model,
    rng: Rng,
    file: File,
    direct: File,
    /// All pages the file may have.
    map: Option<Region>,
}

impl Mix {
    fn new(block: &'static str, seed: u64) -> Mix {
        mount();
        let mut options = File::options();
        options.read(true).write(true);
        let file = must(options.clone().create_new(true).open(PATH), "create");
        let direct = options.custom_flags(O_DIRECT).open(PATH);
        Mix {
            model: Model {
                bytes: Vec::new(),
                block,
                seed,
                steps: 0,
                last: String::new(),
            },
            rng: Rng(seed),
            map: Some(map(&file)),
            file,
            direct: must(direct, "open for direct transfers"),
        }
    }

    /// A range of the file or past its end, of at most `most` bytes, on
    /// multiples of `unit`.
    fn range(&mut self, most: usize, unit: usize) -> (usize, usize) {
        let at = self.rng.below(LIMIT / unit - 1) * unit;
        let len = (self.rng.below(most / unit) + 1) * unit;
        (at, len.min(LIMIT - at))
    }

    fn step(&mut self) {
        self.model.steps += 1;
        match self.rng.below(16) {
            0..3 => {
                let (at, len) = self.range(6000, 1);
                self.model.last = format!("write {len} at {at}");
                let data = self.rng.bytes(len);
                self.model.did(self.file.write_all_at(&data, at as u64));
                self.model.put(at, &data);
            }
            3..7 if !self.model.bytes.is_empty() => {
                let at = self.rng.below(self.model.bytes.len());
                let len = (self.rng.below(3000) + 1).min(self.model.bytes.len() - at);
                self.model.last = format!("store {len} at {at}");
                let data = self.rng.bytes(len);
                let start = self.map.as_ref().expect("a mapping").page(0);
                // SAFETY: the mapping covers the file, which has these bytes.
                unsafe { start.add(at).copy_from(data.as_ptr(), len) };
                self.model.put(at, &data);
            }
            7 | 8 => {
                let len = self.rng.below(LIMIT + 1);
                self.model.last = format!("truncate to {len}");
                self.model.did(self.file.set_len(len as u64));
                self.model.bytes.resize(len, 0);
            }
            9 | 10 => self.allocate(),
            11 => {
                let (at, len) = self.range(3 * PAGE, SECTOR);
                self.model.last = format!("write {len} at {at} directly");
                let data = Aligned::from(&self.rng.bytes(len));
                self.model.did(self.direct.write_all_at(&data, at as u64));
                if at + len > self.model.bytes.len() && !is_epitaph() {
                    // The page that the file ended in stays mapped for
                    // stores, and Linux loses one to its new blocks.
                    self.map = None;
                    self.map = Some(map(&self.file));
                }
                self.model.put(at, &data);
            }
            12 => {
                let (at, len) = self.range(3 * PAGE, SECTOR);
                let mut data = Aligned::new(len);
                self.model.last = format!("read {len} at {at} directly");
                let read = self.direct.read_at(&mut data, at as u64);
                let read = self.model.did(read);
                let held = self.model.bytes.get(at..).unwrap_or_default();
                self.model
                    .compare(&data[..read], &held[..held.len().min(len)], "read directly");
            }
            13 | 14 => self.shift(),
            _ => {
                self.model.last = "dropping the cache".into();
                self.map = None;
                self.model.did(self.file.sync_all());
                let fd = self.file.as_raw_fd() as u64;
                let dropped = call(Sys::fadvise64, [fd, 0, 0, POSIX_FADV_DONTNEED]);
                expect(dropped, Ok(0), "fadvise");
                self.map = Some(map(&self.file));
            }
        }
        self.model.check("in the cache");
    }

    /// Preallocates, zeroes or punches a range.
    fn allocate(&mut self) {
        let (at, len) = self.range(3 * PAGE, 1);
        let mode = [
            0,
            KEEP_SIZE,
            ZERO_RANGE,
            ZERO_RANGE | KEEP_SIZE,
            PUNCH_HOLE | KEEP_SIZE,
            PUNCH_HOLE | KEEP_SIZE,
        ][self.rng.below(6)];
        self.model.last = format!("fallocate {len} at {at} with mode {mode:#x}");
        let fd = self.file.as_raw_fd() as u64;
        let args = [fd, mode, at as u64, len as u64];
        expect(call(Sys::fallocate, args), Ok(0), &self.model.history());
        if mode & KEEP_SIZE == 0 {
            self.model
                .bytes
                .resize(self.model.bytes.len().max(at + len), 0);
        }
        if mode & (ZERO_RANGE | PUNCH_HOLE) != 0 {
            let end = self.model.bytes.len().min(at + len);
            if at < end {
                self.model.bytes[at..end].fill(0);
            }
        }
    }

    /// Takes blocks out of the file or puts some in.
    fn shift(&mut self) {
        let block: usize = self.model.block.parse().expect("a number");
        let (at, len) = self.range(3 * PAGE, block);
        let size = self.model.bytes.len();
        let insert = self.rng.below(2) == 0;
        let (mode, fits) = match insert {
            true => (INSERT_RANGE, at < size),
            false => (COLLAPSE_RANGE, at + len < size),
        };
        if insert && fits && size + len > LIMIT {
            return;
        }
        self.model.last = format!("fallocate {len} at {at} of {size} with mode {mode:#x}");
        let fd = self.file.as_raw_fd() as u64;
        let args = [fd, mode, at as u64, len as u64];
        let wanted = if fits { Ok(0) } else { Err(EINVAL) };
        expect(call(Sys::fallocate, args), wanted, &self.model.history());
        match insert {
            _ if !fits => {}
            true => drop(self.model.bytes.splice(at..at, vec![0; len])),
            false => drop(self.model.bytes.drain(at..at + len)),
        }
    }

    /// Checks what reached the disk, and removes the file.
    fn finish(self) {
        let Mix {
            model,
            file,
            direct,
            map,
            ..
        } = self;
        drop((file, direct, map));
        run("disk/umount", &[ROOT]);
        run("disk/e2fsck", &["-fn", IMAGE]);
        mount();
        model.check("after a mount");
        must(fs::remove_file(PATH), "remove the file");
        run("disk/umount", &[ROOT]);
    }
}

fn map(file: &File) -> Region {
    let map = Region::map(PAGES, PROT_READ_WRITE, MAP_SHARED, file.as_raw_fd());
    must(map, "mmap")
}
