//! Direct writes that nobody has asked the end of, next to a program that
//! uses the same file through the page cache: what it writes after them
//! stays, and what it reads is what the disk has.

use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::thread;
use std::time::{Duration, Instant};

use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use cases::uring::{setup, Op, Ring, Sqe};
use disk::device::{Aligned, O_DIRECT};

const BLOCK: usize = 4096;
const BLOCKS: usize = 4;
const LEN: usize = BLOCKS * BLOCK;
/// `POSIX_FADV_DONTNEED`
const DONTNEED: u64 = 4;

/// A file of blocks of `A`, or of a hole, none of it in the cache.
struct Case {
    path: String,
    direct: File,
    cached: File,
    ring: Ring,
    buf: Aligned,
}

impl Case {
    fn new(name: &str, hole: bool) -> Case {
        let path = format!("/direct-cached-{name}");
        match hole {
            true => {
                let file = must(File::create(&path), "create");
                must(file.set_len(LEN as u64), "make a hole");
            }
            false => must(fs::write(&path, [b'A'; LEN]), "write"),
        }
        let open = |flags| {
            let mut options = OpenOptions::new();
            let options = options.read(true).write(true).custom_flags(flags);
            must(options.open(&path), "open")
        };
        let (direct, cached) = (open(O_DIRECT), open(0));
        must(cached.sync_all(), "fsync");
        drop_caches();
        let mut buf = Aligned::new(LEN);
        buf.fill(b'D');
        Case {
            path,
            direct,
            cached,
            ring: Ring::with(4, setup::SINGLE_ISSUER | setup::DEFER_TASKRUN),
            buf,
        }
    }

    /// Starts a direct write of `D` to all of the file.
    fn start(&self) {
        let write = Sqe::new(Op::WRITE, 1).on(&self.direct).from(&self.buf);
        self.ring.start(&[write]);
    }

    fn end(&self) {
        expect(self.ring.wait().res, LEN as i32, "the direct write");
    }

    fn blocks(&self) -> String {
        blocks(&self.cached)
    }

    /// Checks what the cache has, then what the disk has.
    fn expect(self, want: &str) {
        expect(self.blocks().as_str(), want, &self.path);
        must(self.cached.sync_all(), "fsync");
        drop_caches();
        expect(self.blocks().as_str(), want, "on the disk");
        must(fs::remove_file(&self.path), "remove");
    }
}

/// The first byte of each block of `file`, the rest of which is the same.
fn blocks(file: &File) -> String {
    let mut bytes = vec![0; LEN];
    must(file.read_exact_at(&mut bytes, 0), "read");
    let blocks = bytes.chunks(BLOCK);
    blocks
        .map(|block| match block.iter().all(|byte| byte == &block[0]) {
            true if block[0] == 0 => '0',
            true => block[0] as char,
            false => '?',
        })
        .collect()
}

fn drop_caches() {
    must(fs::write("/proc/sys/vm/drop_caches", "3"), "drop_caches");
}

/// Lets the disk get done with a write.
fn rest() {
    thread::sleep(Duration::from_millis(20));
}

/// Writes through the cache come after the direct write.
fn writes() {
    let new = [b'N'; BLOCK];
    for synced in [false, true] {
        let case = Case::new("write", false);
        case.start();
        rest();
        must(case.cached.write_all_at(&new, 0), "write");
        if synced {
            must(case.cached.sync_all(), "fsync");
        }
        case.end();
        case.expect("NDDD");
    }
}

/// So does a truncate that cuts what the direct write put there.
fn truncates() {
    let case = Case::new("truncate", false);
    case.start();
    rest();
    must(case.cached.set_len(BLOCK as u64), "truncate");
    must(case.cached.set_len(LEN as u64), "grow");
    expect(case.blocks().as_str(), "D000", "after the truncate");
    case.end();
    case.expect("D000");
}

/// Whoever reads sees the write once the disk has it, whether or not they
/// looked at the file while it was on its way.
fn reads() {
    for hole in [false, true] {
        let case = Case::new("read", hole);
        case.start();
        let start = Instant::now();
        while case.blocks() != "DDDD" {
            if start.elapsed() > Duration::from_secs(5) {
                cases::fail(format!("a reader still sees {:?}", case.blocks()));
            }
            thread::yield_now();
        }
        case.end();
        case.expect("DDDD");
    }
}

/// Readers and direct writes of the same blocks, all at once: the last write
/// is what stays.
fn races() {
    let case = Case::new("race", false);
    let until = Instant::now() + Duration::from_millis(300);
    let mut letters = (b'a'..=b'z').cycle();
    let mut buf = Aligned::new(LEN);
    while Instant::now() < until {
        let letter = letters.next().unwrap_or_default();
        buf.fill(letter);
        thread::scope(|scope| {
            let file = &case.cached;
            scope.spawn(|| blocks(file));
            must(case.direct.write_all_at(&buf, 0), "a direct write");
        });
        let want = String::from(letter as char).repeat(BLOCKS);
        expect(case.blocks(), want, "the last write");
        let fd = case.cached.as_raw_fd() as u64;
        let dropped = call(Sys::fadvise64, [fd, 0, 0, DONTNEED]);
        expect(dropped, Ok(0), "POSIX_FADV_DONTNEED");
    }
    must(fs::remove_file(&case.path), "remove");
}

fn main() {
    writes();
    truncates();
    reads();
    races();
}
