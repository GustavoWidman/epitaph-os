//! `O_DIRECT` writes to the parts of a file that were never written, on the
//! root: holes and, on ext4, preallocated blocks. They go to the disk
//! together, through AIO and through io_uring, next to readers, truncates and
//! punched holes. Whatever happens, a block holds zeros or what was written to it,
//! never what the disk had there before.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};

use cases::aio::{Context, Iocb, PWRITE};
use cases::identity::{expect, must};
use cases::uring::{Op, Ring, Sqe};
use disk::device::{Aligned, O_DIRECT};
use disk::is_on_cairn;

const BLOCK: usize = 4096;
const WRITES: usize = 48;
/// The file's blocks: two for each write, which takes the second.
const BLOCKS: usize = 2 * WRITES;
const PATH: &str = "/direct-holes";
/// What the disk's free blocks hold.
const STALE: u8 = 0xEE;
/// `FALLOC_FL_KEEP_SIZE`
const KEEP_SIZE: i32 = 1;
/// `FALLOC_FL_PUNCH_HOLE`
const PUNCH_HOLE: i32 = 2;

unsafe extern "C" {
    fn fallocate(fd: i32, mode: i32, offset: i64, len: i64) -> i32;
}

/// `fallocate` of `blocks` blocks from block `from` on.
fn allocate(file: &File, mode: i32, from: usize, blocks: usize) {
    let (from, len) = ((from * BLOCK) as i64, (blocks * BLOCK) as i64);
    // SAFETY: it touches no memory.
    let result = unsafe { fallocate(file.as_raw_fd(), mode, from, len) };
    expect(result, 0, "fallocate");
}

/// Leaves old data in the disk's free blocks.
fn soil() {
    let mut file = must(File::create(PATH), "create");
    must(file.write_all(&vec![STALE; 8 << 20]), "write");
    must(file.sync_all(), "sync");
    must(fs::remove_file(PATH), "remove");
    // Its blocks are free once that is on the disk.
    let root = must(File::open("/"), "open the root");
    must(root.sync_all(), "sync the root");
}

/// What starts the writes and waits for them.
#[derive(Clone, Copy, Debug)]
enum Through {
    Aio,
    Uring,
}

struct Writes {
    file: File,
    bufs: Vec<Aligned>,
    context: Context,
    ring: Ring,
    through: Through,
}

impl Writes {
    fn new(through: Through) -> Writes {
        let mut options = OpenOptions::new();
        let options = options.read(true).write(true).create(true).truncate(true);
        let file = must(options.custom_flags(O_DIRECT).open(PATH), "open");
        must(file.set_len((BLOCKS * BLOCK) as u64), "set_len");
        let bufs = (1..=WRITES as u8).map(|fill| {
            let mut buf = Aligned::new(BLOCK);
            buf.fill(fill);
            buf
        });
        Writes {
            file,
            bufs: bufs.collect(),
            context: Context::new(WRITES as u32),
            ring: Ring::new(WRITES as u32),
            through,
        }
    }

    fn start(&self) {
        let offset = |at: usize| ((2 * at + 1) * BLOCK) as u64;
        let fd = self.file.as_raw_fd();
        match self.through {
            Through::Aio => {
                let write = |(at, buf): (usize, &Aligned)| {
                    Iocb::new(PWRITE, fd, at as u64).with(buf.as_ptr(), BLOCK, offset(at) as i64)
                };
                let mut iocbs: Vec<Iocb> = self.bufs.iter().enumerate().map(write).collect();
                let submitted = self.context.submit(&mut iocbs);
                expect(submitted, Ok(WRITES as u64), "io_submit");
            }
            Through::Uring => {
                let write = |(at, buf): (usize, &Aligned)| {
                    let sqe = Sqe::new(Op::WRITE, at as u64).on(&self.file);
                    sqe.from(buf).off(offset(at))
                };
                let sqes: Vec<Sqe> = self.bufs.iter().enumerate().map(write).collect();
                self.ring.start(&sqes);
            }
        }
    }

    /// Waits for the writes, all of which are whole.
    fn wait(&self) {
        let results: Vec<i64> = match self.through {
            Through::Aio => {
                let results = self.context.results(WRITES);
                results.into_iter().map(|(_, res)| res).collect()
            }
            Through::Uring => {
                let cqes = self.ring.collect(WRITES);
                cqes.iter().map(|cqe| cqe.res.into()).collect()
            }
        };
        expect(results, vec![BLOCK as i64; WRITES], "every write is whole");
    }

    /// What the file holds once every write is done.
    fn whole(&self) -> Vec<u8> {
        let blocks = self.bufs.iter().map(|buf| [&[0; BLOCK], &buf[..]].concat());
        blocks.collect::<Vec<_>>().concat()
    }

    /// Checks that each block is empty or as written, in the page cache and
    /// on the disk, and that the two agree. The file may be shorter.
    fn check_torn(&self, when: &str) {
        let cached = must(fs::read(PATH), "read");
        for (at, block) in cached.chunks(BLOCK).enumerate() {
            let fill = block[0];
            let same = block.iter().all(|&byte| byte == fill);
            let written = at % 2 == 1 && usize::from(fill) == at / 2 + 1;
            let what = format!("{when}: block {at} is empty or as written");
            expect(same && (fill == 0 || written), true, &what);
        }
        expect(from_disk() == cached, true, when);
    }
}

impl Drop for Writes {
    fn drop(&mut self) {
        expect(self.context.destroy(), Ok(0), "io_destroy");
        must(fs::remove_file(PATH), "remove");
    }
}

/// The file as the disk has it.
fn from_disk() -> Vec<u8> {
    must(must(File::open(PATH), "open").sync_all(), "sync");
    must(fs::write("/proc/sys/vm/drop_caches", "3"), "drop caches");
    must(fs::read(PATH), "read")
}

fn fills(through: Through) {
    for preallocated in [false, true] {
        if preallocated && is_on_cairn() {
            continue;
        }
        let writes = Writes::new(through);
        if preallocated {
            allocate(&writes.file, KEEP_SIZE, 0, BLOCKS);
        }
        writes.start();
        writes.wait();
        let what = format!("{through:?}, preallocated: {preallocated}");
        let whole = writes.whole();
        expect(must(fs::read(PATH), "read") == whole, true, &what);
        // Over what is there.
        writes.start();
        writes.wait();
        must(writes.file.sync_data(), "fdatasync");
        expect(from_disk() == whole, true, &what);
    }
}

/// A reader brings the empty blocks to the page cache while the writes are
/// on their way; once they are over it sees what they wrote.
fn beside_readers(through: Through) {
    for _ in 0..8 {
        let writes = Writes::new(through);
        writes.start();
        must(fs::read(PATH), "read");
        writes.wait();
        let seen = must(fs::read(PATH), "read");
        expect(seen == writes.whole(), true, "a reader sees the writes");
    }
}

fn beside_changes(through: Through) {
    for round in 0..8 {
        let writes = Writes::new(through);
        writes.start();
        let (half, all) = ((WRITES * BLOCK) as u64, (BLOCKS * BLOCK) as u64);
        must(writes.file.set_len(half), "cut");
        must(writes.file.set_len(all), "grow");
        writes.wait();
        writes.check_torn("truncated");
        drop(writes);

        let writes = Writes::new(through);
        writes.start();
        allocate(&writes.file, PUNCH_HOLE | KEEP_SIZE, round, WRITES);
        writes.wait();
        writes.check_torn("punched");
    }
}

/// Writes of a sector, which is less than a block, and of several blocks of
/// which some were written.
fn pieces() {
    let writes = Writes::new(Through::Aio);
    let mut want = vec![0; BLOCKS * BLOCK];
    let mut buf = Aligned::new(4 * BLOCK);
    buf.fill(7);
    for (from, len) in [(512, 512), (8 * BLOCK, BLOCK), (6 * BLOCK, 4 * BLOCK)] {
        let written = writes.file.write_at(&buf[..len], from as u64);
        expect(must(written, "pwrite"), len, "pwrite");
        want[from..from + len].fill(7);
        expect(must(fs::read(PATH), "read") == want, true, "pieces");
    }
    expect(from_disk() == want, true, "pieces on the disk");
}

fn main() {
    for through in [Through::Aio, Through::Uring] {
        soil();
        fills(through);
        beside_readers(through);
        soil();
        beside_changes(through);
    }
    pieces();
}
