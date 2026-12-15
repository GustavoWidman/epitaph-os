//! AIO on the ext4 root with `O_DIRECT`: transfers that go to the disk
//! together and end in any order, writes that make a file longer, with
//! `O_DSYNC` or off the sector, and threads and programs that end with
//! transfers under way.

use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::thread;

use cases::aio::{Context, Iocb, FDSYNC, FSYNC, PREAD, PREADV, PWRITE};
use cases::identity::{expect, must};
use cases::raw::EINVAL;
use cases::sys;
use disk::device::{Aligned, O_DIRECT};
use disk::{random_byte, RANDOM_BYTES, RANDOM_PATH};

const BLOCK: usize = 4096;
const DEPTH: usize = 32;
const O_DSYNC: i32 = 0o10000;
const WRITTEN: &str = "/written-aio";

/// The offset of read `at`, all over the random file.
fn place(at: u64) -> u64 {
    at.wrapping_mul(0x9e37_79b9_7f4a_7c15) % (RANDOM_BYTES / BLOCK as u64) * BLOCK as u64
}

fn is_right(buf: &[u8], offset: u64) -> bool {
    let mut bytes = buf.iter().zip(offset..);
    bytes.all(|(&byte, at)| byte == random_byte(at))
}

/// Keeps a queue of random reads full until all are done.
fn queue() {
    const READS: u64 = 1024;
    let mut options = OpenOptions::new();
    let file = must(
        options.read(true).custom_flags(O_DIRECT).open(RANDOM_PATH),
        "open",
    );
    let context = Context::new(DEPTH as u32);
    let mut bufs: Vec<Aligned> = (0..DEPTH).map(|_| Aligned::new(BLOCK)).collect();
    let mut places = [0; DEPTH];
    let mut iocbs = [Iocb::default(); DEPTH];
    let mut begun = 0;
    let mut begin = |slot: usize, bufs: &mut Vec<Aligned>, places: &mut [u64; DEPTH]| {
        if begun == READS {
            return 0;
        }
        places[slot] = place(begun);
        begun += 1;
        bufs[slot].fill(0);
        iocbs[slot] = Iocb::new(PREAD, file.as_raw_fd(), slot as u64).with(
            bufs[slot].as_ptr(),
            BLOCK,
            places[slot] as i64,
        );
        must(context.submit(&mut iocbs[slot..=slot]), "io_submit")
    };
    let mut under_way = 0;
    for slot in 0..DEPTH {
        under_way += begin(slot, &mut bufs, &mut places);
    }
    while under_way > 0 {
        for event in must(context.events(1, DEPTH, None), "io_getevents") {
            let slot = event.data as usize;
            expect(event.res, BLOCK as i64, "a read");
            expect(is_right(&bufs[slot], places[slot]), true, "its bytes");
            under_way -= 1;
            under_way += begin(slot, &mut bufs, &mut places);
        }
    }

    let buf = Aligned::new(3 * BLOCK);
    let parts = [0, 2].map(|at| (buf[at * BLOCK..].as_ptr() as u64, BLOCK as u64));
    let end = RANDOM_BYTES as i64;
    let fd = file.as_raw_fd();
    let mut iocbs = [
        Iocb::new(PREADV, fd, 1).with(parts.as_ptr().cast(), 2, BLOCK as i64),
        Iocb::new(PREAD, fd, 2).with(buf.as_ptr(), BLOCK, 1),
        Iocb::new(PREAD, fd, 3).with(buf[1..].as_ptr(), BLOCK, 0),
        Iocb::new(PREAD, fd, 4).with(buf[BLOCK..].as_ptr(), BLOCK, end),
    ];
    expect(context.submit(&mut iocbs), Ok(4), "io_submit");
    let wrong = -i64::from(EINVAL);
    expect(
        context.results(4),
        vec![(1, 2 * BLOCK as i64), (2, wrong), (3, wrong), (4, 0)],
        "vectors, off the sector twice, and at the end",
    );
    let right =
        is_right(&buf[..BLOCK], BLOCK as u64) && is_right(&buf[2 * BLOCK..], 2 * BLOCK as u64);
    expect(right, true, "the bytes of the vectors");
    expect(context.destroy(), Ok(0), "io_destroy");
}

fn filled(round: u8) -> Vec<Aligned> {
    let blocks = 0..DEPTH;
    blocks
        .map(|block| {
            let mut buf = Aligned::new(BLOCK);
            buf.fill(block as u8 ^ round);
            buf
        })
        .collect()
}

fn writes(flags: i32, round: u8) {
    let mut options = OpenOptions::new();
    let options = options.read(true).write(true).create(true);
    let file = must(options.custom_flags(O_DIRECT | flags).open(WRITTEN), "open");
    let context = Context::new(DEPTH as u32 + 2);
    // Twice: the first makes the file longer, the second does not.
    for round in [round, round + 1] {
        let bufs = filled(round);
        let fd = file.as_raw_fd();
        let mut iocbs: Vec<Iocb> = (bufs.iter().enumerate())
            .map(|(at, buf)| {
                let offset = (at * BLOCK) as i64;
                Iocb::new(PWRITE, fd, at as u64).with(buf.as_ptr(), BLOCK, offset)
            })
            .collect();
        expect(context.submit(&mut iocbs), Ok(DEPTH as u64), "io_submit");
        let results = context.results(DEPTH);
        let whole = |&(_, res): &(u64, i64)| res == BLOCK as i64;
        expect(results.iter().all(whole), true, "every write is whole");
        let mut syncs = [FSYNC, FDSYNC].map(|sync| Iocb::new(sync, fd, 0));
        expect(context.submit(&mut syncs), Ok(2), "syncs");
        expect(context.results(2), vec![(0, 0); 2], "both");
        let written = must(fs::read(WRITTEN), "read");
        expect(
            written,
            bufs.iter().flat_map(|buf| buf.to_vec()).collect(),
            "the file",
        );
    }
    expect(context.destroy(), Ok(0), "io_destroy");
}

/// Submits a queue of reads and returns at once.
fn leave_reads(file: &File, context: u64, bufs: &[u64]) {
    let mut iocbs: Vec<Iocb> = (bufs.iter().enumerate())
        .map(|(at, &buf)| {
            let offset = place(at as u64) as i64;
            Iocb::new(PREAD, file.as_raw_fd(), at as u64).with(buf as *const u8, BLOCK, offset)
        })
        .collect();
    let submitted = Context(context).submit(&mut iocbs);
    expect(submitted, Ok(bufs.len() as u64), "io_submit");
}

fn ends() {
    let mut options = OpenOptions::new();
    let file = must(
        options.read(true).custom_flags(O_DIRECT).open(RANDOM_PATH),
        "open",
    );
    let context = Context::new(DEPTH as u32);
    let bufs = filled(0);
    let places: Vec<u64> = bufs.iter().map(|buf| buf.as_ptr() as u64).collect();
    thread::scope(|scope| {
        scope.spawn(|| leave_reads(&file, context.0, &places));
    });
    let results = context.results(DEPTH);
    let whole = |&(_, res): &(u64, i64)| res == BLOCK as i64;
    expect(
        results.iter().all(whole),
        true,
        "reads of a thread that ended",
    );
    let right = (0..).zip(&bufs).all(|(at, buf)| is_right(buf, place(at)));
    expect(right, true, "what they read");

    leave_reads(&file, context.0, &places);
    expect(context.destroy(), Ok(0), "io_destroy waits for them");
    let right = (0..).zip(&bufs).all(|(at, buf)| is_right(buf, place(at)));
    expect(right, true, "they were over when it returned");

    for replaced in [false, true] {
        let child = sys::spawn(|| {
            leave_reads(&file, Context::new(DEPTH as u32).0, &places);
            if replaced {
                let error = Command::new("/proc/self/exe").arg("replaced").exec();
                cases::fail(format!("exec: {error}"));
            }
            0
        });
        expect(sys::exit_code(sys::wait(child)), Some(0), "a child's end");
    }
}

fn main() {
    if std::env::args().nth(1).is_some() {
        return;
    }
    queue();
    let _ = fs::remove_file(WRITTEN);
    writes(0, 1);
    must(fs::remove_file(WRITTEN), "remove");
    writes(O_DSYNC, 3);
    must(fs::remove_file(WRITTEN), "remove");
    ends();
}
