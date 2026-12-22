//! Reads, writes, mappings, cuts and holes in random order on a file that a
//! program serves, against a model of the bytes, for each way in which the
//! kernel keeps them. Prints its seed, and takes it from `FUSE_SEED` at build
//! time.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::time::{SystemTime, UNIX_EPOCH};

use cases::fail;
use cases::memory::{Region, MAP_SHARED, PAGE, PROT_RW};
use cases::namespaces::{inside, must};
use cases::raw::{call, Sys};
use cases::served::{honest, Server, Setup, S_IFREG};
use fuse::proto::{flags, fopen};

const HERE: &str = "/tmp/fuse_model";
/// Sizes stay below this.
const MOST: usize = 40 * PAGE;
const STEPS: usize = 1500;
const O_DIRECT: i32 = if cfg!(target_arch = "x86_64") {
    0o40000
} else {
    0o200000
};
const PUNCH: u64 = 3;

struct Random(u64);

impl Random {
    fn below(&mut self, end: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % end.max(1) as u64) as usize
    }

    /// A place in the file, and a length from there that is short more often
    /// than not.
    fn span(&mut self) -> (usize, usize) {
        let start = self.below(MOST);
        let len = match self.below(3) {
            0 => self.below(100),
            1 => self.below(2 * PAGE),
            _ => self.below(12 * PAGE),
        };
        (start, len.min(MOST - start))
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        let first = self.below(251);
        (0..len).map(|i| ((first + i) % 251) as u8 + 1).collect()
    }
}

fn check(what: &str, step: usize, at: usize, got: &[u8], want: &[u8]) {
    if got.len() != want.len() {
        fail(format!(
            "step {step}: {what} at {at} gave {} bytes, not {}",
            got.len(),
            want.len()
        ));
    }
    if let Some(i) = (0..got.len()).find(|&i| got[i] != want[i]) {
        let (got, want) = (got[i], want[i]);
        fail(format!(
            "step {step}: {what} at {at}: byte {} is {got}, not {want}",
            at + i
        ));
    }
}

/// A file opened for the pages, and one that goes by them.
struct Files {
    cached: File,
    direct: File,
    map: Option<Region>,
}

impl Drop for Files {
    /// Linux waits for the server where a mapping with changes goes, and lets
    /// no thread of the process change its memory meanwhile.
    fn drop(&mut self) {
        if self.map.is_some() {
            must(self.cached.sync_all(), "fsync");
        }
    }
}

impl Files {
    fn open(path: &str, is_mapped: bool) -> Files {
        let open = |flags| {
            let mut options = OpenOptions::new();
            must(
                options
                    .read(true)
                    .write(true)
                    .custom_flags(flags)
                    .open(path),
                "open",
            )
        };
        let cached = open(0);
        let map = is_mapped.then(|| {
            let map = Region::map(MOST / PAGE, PROT_RW, MAP_SHARED, cached.as_raw_fd());
            must(map, "mmap")
        });
        Files {
            direct: open(O_DIRECT),
            cached,
            map,
        }
    }
}

fn exercise(random: &mut Random, what: &str, flags: u64, open_flags: u32, is_mapped: bool) {
    let setup = Setup {
        flags: Setup::default().flags | flags,
        open_flags,
        entry_valid: 1000,
        attr_valid: random.below(2) as u64 * 1000,
        max_write: [4096, 16384, 128 << 10][random.below(3)],
        ..Setup::default()
    };
    let server = Server::start(HERE, setup, honest());
    server.tree().put("file", S_IFREG | 0o600, b"");
    let path = server.at("file");
    let mut files = Files::open(&path, is_mapped);
    let mut model: Vec<u8> = Vec::new();
    for step in 0..STEPS {
        let (at, len) = random.span();
        let end = at + len;
        match random.below(12) {
            0..=2 => {
                let bytes = random.bytes(len);
                must(files.cached.write_all_at(&bytes, at as u64), what);
                if len > 0 {
                    model.resize(model.len().max(end), 0);
                    model[at..end].copy_from_slice(&bytes);
                }
            }
            3..=5 => {
                let mut room = vec![0; len];
                let got = must(files.cached.read_at(&mut room, at as u64), what);
                let want = &model[at.min(model.len())..end.min(model.len())];
                check("a read", step, at, &room[..got], want);
            }
            6 => {
                must(files.cached.set_len(at as u64), what);
                model.resize(at, 0);
            }
            7 => {
                let args = [
                    files.cached.as_raw_fd() as u64,
                    PUNCH,
                    at as u64,
                    len as u64,
                ];
                if len > 0 {
                    must(call(Sys::fallocate, args), what);
                }
                let end = end.min(model.len());
                model[at.min(end)..end].fill(0);
            }
            8 => {
                let Some(map) = &files.map else { continue };
                let end = end.min(model.len());
                let bytes = random.bytes(end.saturating_sub(at));
                for (i, &byte) in bytes.iter().enumerate() {
                    // SAFETY: the file reaches that far.
                    unsafe { map.at.add(at + i).write_volatile(byte) };
                    model[at + i] = byte;
                }
            }
            9 => {
                let Some(map) = &files.map else { continue };
                // Up to the end of the last page, which is zeros after the
                // end of the file.
                let end = end.min(model.len().next_multiple_of(PAGE));
                // SAFETY: as above.
                let got = (at..end).map(|i| unsafe { map.at.add(i).read_volatile() });
                let want = (at..end).map(|i| model.get(i).copied().unwrap_or(0));
                check(
                    "a load",
                    step,
                    at,
                    &got.collect::<Vec<_>>(),
                    &want.collect::<Vec<_>>(),
                );
            }
            10 => {
                let pages = 1 + random.below(8);
                let start = random.below(MOST / PAGE - pages) * PAGE;
                let room = Region::anonymous(pages, cases::memory::MAP_PRIVATE);
                // SAFETY: the region is this long, and nobody else's.
                let room = unsafe { std::slice::from_raw_parts_mut(room.at, pages * PAGE) };
                if random.below(2) == 0 {
                    let got = must(files.direct.read_at(room, start as u64), what);
                    let end = (start + room.len()).min(model.len());
                    check(
                        "a direct read",
                        step,
                        start,
                        &room[..got],
                        &model[start.min(end)..end],
                    );
                } else {
                    room.copy_from_slice(&random.bytes(pages * PAGE));
                    must(files.direct.write_all_at(room, start as u64), what);
                    model.resize(model.len().max(start + room.len()), 0);
                    model[start..start + room.len()].copy_from_slice(room);
                }
            }
            _ => match random.below(4) {
                0 => must(files.cached.sync_data(), what),
                1 => must(fs::write("/proc/sys/vm/drop_caches", "3"), what),
                2 => files = Files::open(&path, is_mapped),
                _ => {
                    let len = must(fs::metadata(&path), what).len();
                    if len != model.len() as u64 {
                        fail(format!(
                            "step {step}: the size is {len}, not {}",
                            model.len()
                        ));
                    }
                }
            },
        }
    }
    must(files.cached.sync_all(), "fsync");
    check(
        "the server's file",
        STEPS,
        0,
        &server.tree().at("file").data,
        &model,
    );
    drop(files);
    server.end();
}

fn main() {
    let now = must(SystemTime::now().duration_since(UNIX_EPOCH), "the time");
    let seed = option_env!("FUSE_SEED").and_then(|seed| seed.parse().ok());
    let seed = seed.unwrap_or(now.as_nanos() as u64 | 1);
    if let Ok(mut console) = OpenOptions::new().write(true).open("/dev/console") {
        let _ = writeln!(console, "fuse_model: seed {seed}");
    }
    let mut random = Random(seed);
    inside(0, || {
        exercise(&mut random, "written through", 0, 0, true);
        exercise(&mut random, "written back", flags::WRITEBACK_CACHE, 0, true);
        exercise(
            &mut random,
            "kept",
            flags::WRITEBACK_CACHE,
            fopen::KEEP_CACHE,
            true,
        );
        exercise(&mut random, "direct", 0, fopen::DIRECT_IO, false);
    });
}
