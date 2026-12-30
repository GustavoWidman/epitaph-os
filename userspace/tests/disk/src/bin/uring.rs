//! io_uring on the ext4 root: reads and writes with `O_DIRECT`, which go to
//! the disk together and end in any order, on rings that wait for completions
//! and on ones that look for them, reads that miss the page cache, writes that
//! sync, and rings and programs that end with transfers under way.

use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::time::{Duration, Instant};

use cases::identity::{expect, must};
use cases::raw::{call, Sys, EAGAIN, EINVAL};
use cases::sys;
use cases::uring::{brief, enter, register, setup, sqe, Arg, Op, Params, Ring, Sqe, Time, Vector};
use disk::device::{while_busy, Aligned, O_DIRECT};
use disk::{random_byte, RANDOM_BYTES, RANDOM_PATH};

const BLOCK: usize = 4096;
const DEPTH: usize = 32;
/// Blocks read one by one that are not in memory.
const COLD: u64 = 32;
const EOPNOTSUPP: i32 = 95;
/// `RWF_NOWAIT`
const NOWAIT: u32 = 8;
const RWF_DSYNC: u32 = 2;
const RWF_SYNC: u32 = 4;
const O_DSYNC: i32 = 0o10000;
const O_SYNC: i32 = 0o4010000;
/// `IORING_FSYNC_DATASYNC`
const DATASYNC: u32 = 1;
const SIGKILL: i32 = 9;
const WRITTEN: &str = "/written-uring";

/// The offset of read `at`, all over the random file.
fn place(at: u64) -> u64 {
    at.wrapping_mul(0x9e37_79b9_7f4a_7c15) % (RANDOM_BYTES / BLOCK as u64) * BLOCK as u64
}

fn is_right(buf: &[u8], offset: u64) -> bool {
    let mut bytes = buf.iter().zip(offset..);
    bytes.all(|(&byte, at)| byte == random_byte(at))
}

fn blocks() -> Vec<Aligned> {
    (0..DEPTH).map(|_| Aligned::new(BLOCK)).collect()
}

fn random(flags: i32) -> File {
    let mut options = OpenOptions::new();
    must(
        options.read(true).custom_flags(flags).open(RANDOM_PATH),
        "open the fixture",
    )
}

fn drop_caches() {
    must(fs::write("/proc/sys/vm/drop_caches", "3"), "drop caches");
}

/// The flags of the rings to test: one that waits for completions and, where
/// the disk's driver has it, one that looks for them, which Linux refuses a
/// disk without queues of their own.
fn kinds() -> Vec<u32> {
    let file = random(O_DIRECT);
    let mut buf = Aligned::new(BLOCK);
    let read = Sqe::new(Op::READ, 1).on(&file).into(&mut buf);
    match Ring::with(1, setup::IOPOLL).run(read) {
        res if res == -EOPNOTSUPP => vec![0],
        _ => vec![0, setup::IOPOLL],
    }
}

/// Keeps a queue of random reads full until all are done, each made by
/// `read` out of its slot, its buffer and its offset.
fn queue(ring: &Ring, what: &str, bufs: &mut [Aligned], read: impl Fn(u64, &mut [u8]) -> Sqe) {
    const READS: u64 = 512;
    let mut places = [0; DEPTH];
    let (mut begun, mut ended) = (0, 0);
    let mut free: Vec<usize> = (0..DEPTH).collect();
    while ended < READS {
        while let Some(slot) = free.pop_if(|_| begun < READS) {
            places[slot] = place(begun);
            begun += 1;
            bufs[slot].fill(0);
            let sqe = read(slot as u64, &mut bufs[slot]);
            ring.push(sqe.off(places[slot]));
        }
        must(ring.enter(ring.unsubmitted(), 1, enter::GETEVENTS), what);
        while let Some(cqe) = ring.peek() {
            let slot = cqe.user_data as usize;
            expect(cqe.res, BLOCK as i32, what);
            expect(is_right(&bufs[slot], places[slot]), true, what);
            free.push(slot);
            ended += 1;
        }
    }
}

fn reads() {
    let file = random(O_DIRECT);
    let mut bufs = blocks();
    let vectors: Vec<Vector> = bufs.iter().map(|buf| Vector::of(buf)).collect();
    let vectors = vectors.as_slice();
    for flags in kinds() {
        let ring = Ring::with(DEPTH as u32, flags);
        queue(&ring, "a direct read", &mut bufs, |data, buf| {
            Sqe::new(Op::READ, data).on(&file).into(buf)
        });
        queue(&ring, "a direct readv", &mut bufs, |data, _| {
            let vector = &raw const vectors[data as usize];
            Sqe::new(Op::READV, data).on(&file).at(vector as u64, 1)
        });
        let files = [std::os::fd::AsRawFd::as_raw_fd(&file)];
        must(ring.register_all(register::FILES, &files), "files");
        must(ring.register_all(register::BUFFERS, vectors), "buffers");
        queue(&ring, "a direct fixed read", &mut bufs, |data, buf| Sqe {
            buf_index: data as u16,
            ..Sqe::new(Op::READ_FIXED, data).slot(0).into(buf)
        });

        let off_sector = Sqe::new(Op::READ, 1).on(&file).into(&mut bufs[0]).off(1);
        expect(ring.run(off_sector), -EINVAL, "off the sector");
        let end = Sqe::new(Op::READ, 1).on(&file).into(&mut bufs[0]);
        expect(ring.run(end.off(RANDOM_BYTES)), 0, "at the end");
    }
    // A ring that looks for completions has nothing to look at here.
    let ring = Ring::with(4, setup::IOPOLL);
    let file = random(0);
    let cached = Sqe::new(Op::READ, 1).on(&file).into(&mut bufs[0]);
    expect(
        ring.run(cached),
        -EOPNOTSUPP,
        "a cached read of such a ring",
    );
}

/// Reads through the page cache that have to fetch what they read.
fn misses() {
    let file = random(0);
    let mut bufs = blocks();
    drop_caches();
    let ring = Ring::new(DEPTH as u32);
    let buf = &mut bufs[0];
    // A read that must not wait starts the disk and then looks whether the
    // disk is done, which it may be, but not every time.
    let mut cold = 0;
    while_busy(|| {
        for at in 1..=COLD {
            let read = Sqe::new(Op::READ, 1).on(&file).into(buf).off(place(at));
            if ring.run(read.op_flags(NOWAIT)) == -EAGAIN {
                cold += 1;
                expect(ring.run(read), BLOCK as i32, "fetched");
            }
            expect(is_right(buf, place(at)), true, "what was fetched");
            expect(ring.run(read.op_flags(NOWAIT)), BLOCK as i32, "in memory");
        }
    });
    expect(cold > 0, true, "some were not in memory");
    drop_caches();
    queue(&ring, "a cold read", &mut bufs, |data, buf| {
        Sqe::new(Op::READ, data).on(&file).into(buf)
    });
    drop_caches();
    queue(&ring, "a cold read of a worker", &mut bufs, |data, buf| {
        let sqe = Sqe::new(Op::READ, data).on(&file).into(buf);
        sqe.with(sqe::ASYNC)
    });
}

/// Writes that make a file longer, then ones that do not, each time with a
/// sync that comes after them.
fn writes(flags: u32) {
    let mut options = OpenOptions::new();
    let options = options.read(true).write(true).create(true).truncate(true);
    let file = must(options.custom_flags(O_DIRECT).open(WRITTEN), "open");
    let ring = Ring::with(2 * DEPTH as u32, flags);
    for round in 1..=3u8 {
        let mut bufs = blocks();
        for (at, buf) in (0..).zip(&mut bufs) {
            buf.fill(round ^ at);
        }
        let mut sqes: Vec<Sqe> = (0..)
            .zip(&bufs)
            .map(|(at, buf)| {
                let write = Sqe::new(Op::WRITE, at).on(&file).from(buf);
                write.off(at * BLOCK as u64)
            })
            .collect();
        let syncs = flags & setup::IOPOLL == 0;
        if syncs {
            let sync = Sqe::new(Op::FSYNC, 99).on(&file).op_flags(DATASYNC);
            sqes.push(sync.with(sqe::IO_DRAIN));
        }
        ring.start(&sqes);
        let results = ring.collect(sqes.len());
        let (sync, writes) = results.split_at(if syncs { DEPTH } else { results.len() });
        let whole = sync.iter().all(|cqe| cqe.res == BLOCK as i32);
        expect(whole, true, "every write is whole");
        for cqe in writes {
            expect((cqe.user_data, cqe.res), (99, 0), "the sync comes last");
        }
        let want: Vec<u8> = bufs.iter().flat_map(|buf| buf.to_vec()).collect();
        let written = must(fs::read(WRITTEN), "read it back");
        expect(written == want, true, "the file holds what was written");
    }
    must(fs::remove_file(WRITTEN), "remove");
}

/// What a write through the page cache comes to that is told not to wait, by
/// `pwritev2` and in a ring, and one in a ring that is not told: the last is
/// made, by a worker if it has to wait.
fn hasty_writes() {
    let ring = Ring::new(1);
    let data = [7u8; BLOCK];
    let mut found = Vec::new();
    for sync in [0, RWF_DSYNC, RWF_SYNC] {
        let mut options = OpenOptions::new();
        let options = options.write(true).create(true).truncate(true);
        let file = must(options.open(WRITTEN), "open");
        let size = || must(file.metadata(), "fstat").len();
        let vector = Vector::of(&data);
        let fd = std::os::fd::AsRawFd::as_raw_fd(&file) as u64;
        let flags = u64::from(sync | NOWAIT);
        let args = [fd, &raw const vector as u64, 1, 0, 0, flags];
        let plain = call(Sys::pwritev2, args).map_or_else(|err| -err, |done| done as i32);
        found.push((sync, "pwritev2, told", plain, size()));
        must(file.set_len(0), "ftruncate");
        let write = Sqe::new(Op::WRITE, 1).on(&file).from(&data);
        let told = ring.run(write.op_flags(sync | NOWAIT));
        found.push((sync, "ring, told", told, size()));
        must(file.set_len(0), "ftruncate");
        let untold = ring.run(write.op_flags(sync));
        found.push((sync, "ring, not told", untold, size()));
    }
    must(fs::remove_file(WRITTEN), "remove");
    let all = BLOCK as i32;
    let want: Vec<_> = [0, RWF_DSYNC, RWF_SYNC]
        .into_iter()
        .flat_map(|sync| {
            [
                (sync, "pwritev2, told", -EOPNOTSUPP, 0),
                (sync, "ring, told", -EAGAIN, 0),
                (sync, "ring, not told", all, all as u64),
            ]
        })
        .collect();
    expect(found, want, "writes that must not wait and one that may");
}

/// Writes through the page cache that are on the disk when they end, each
/// made once.
fn synced() {
    let ring = Ring::new(DEPTH as u32);
    let open = |flags: i32| {
        let mut options = OpenOptions::new();
        let options = options.append(true).create(true).custom_flags(flags);
        must(options.open(WRITTEN), "open")
    };
    let bufs: Vec<Vec<u8>> = (0..DEPTH).map(|at| vec![at as u8 + 1; BLOCK]).collect();
    let kinds = [(O_DSYNC, 0), (O_SYNC, 0), (0, RWF_DSYNC), (0, RWF_SYNC)];
    for (flags, op_flags) in kinds {
        let file = open(flags);
        let write = |at: usize| {
            let write = Sqe::new(Op::WRITE, at as u64).on(&file).from(&bufs[at]);
            write.op_flags(op_flags)
        };
        let sqes: Vec<Sqe> = (0..DEPTH).map(write).collect();
        ring.start(&sqes);
        let results = ring.collect(DEPTH);
        let whole = results.iter().all(|cqe| cqe.res == BLOCK as i32);
        expect(whole, true, "every synced write is whole");
        let written = must(fs::read(WRITTEN), "read it back");
        let mut firsts: Vec<u8> = written.chunks(BLOCK).map(|block| block[0]).collect();
        firsts.sort();
        expect(
            firsts,
            (1..=DEPTH as u8).collect(),
            "each synced write is there once",
        );
        must(fs::remove_file(WRITTEN), "remove");
    }
}

/// The call that submits a write which syncs does not wait for the disk: it is
/// back before the write has ended, at least once.
fn unwaited_syncs() {
    const WRITES: usize = 200;
    let ring = Ring::new(1);
    let mut options = OpenOptions::new();
    let options = options.write(true).create(true).custom_flags(O_DSYNC);
    let file = must(options.open(WRITTEN), "open");
    let data = [3u8; BLOCK];
    let mut early = 0;
    for _ in 0..WRITES {
        ring.push(Sqe::new(Op::WRITE, 1).on(&file).from(&data));
        expect(ring.submit(), Ok(1), "io_uring_enter");
        early += usize::from(ring.ready() == 0);
        expect(ring.wait().res, BLOCK as i32, "a synced write");
    }
    println!("{early} of {WRITES} writes that sync ended after the call");
    expect(early > 0, true, "a call that does not wait for the disk");
    must(fs::remove_file(WRITTEN), "remove");
}

/// Starts a queue of reads that nobody waits for.
fn leave_reads(ring: &Ring, file: &File, vectors: &[Vector]) {
    let reads: Vec<Sqe> = (0..)
        .zip(vectors)
        .map(|(at, vector)| {
            let read = Sqe::new(Op::READ, at).on(file).off(place(at));
            read.at(vector.base, vector.len as u32)
        })
        .collect();
    ring.start(&reads);
}

fn ends() {
    let file = random(O_DIRECT);
    let bufs = blocks();
    let vectors: Vec<Vector> = bufs.iter().map(|buf| Vector::of(buf)).collect();
    for flags in kinds() {
        let ring = Ring::with(DEPTH as u32, flags);
        std::thread::scope(|scope| {
            scope.spawn(|| leave_reads(&ring, &file, &vectors));
        });
        for cqe in ring.collect(DEPTH) {
            let buf = &bufs[cqe.user_data as usize];
            expect(cqe.res, BLOCK as i32, "a read of a thread that ended");
            expect(is_right(buf, place(cqe.user_data)), true, "what it read");
        }
        leave_reads(&ring, &file, &vectors);
        drop(ring);
        let child = sys::spawn(|| {
            leave_reads(&Ring::with(DEPTH as u32, flags), &file, &vectors);
            0
        });
        expect(sys::exit_code(sys::wait(child)), Some(0), "a child's end");
    }
}

/// Nor can a thread stay for good that ends, or is killed, with transfers
/// whose results it never asked a ring for that keeps them until it does.
fn ends_unasked() {
    let file = random(O_DIRECT);
    let bufs = blocks();
    let vectors: Vec<Vector> = bufs.iter().map(|buf| Vector::of(buf)).collect();
    let flags = setup::SINGLE_ISSUER | setup::DEFER_TASKRUN;
    for (is_killed, waits) in [(false, 0), (false, 50), (true, 0), (true, 50)] {
        let child = sys::spawn(|| {
            let ring = Ring::with(DEPTH as u32, flags);
            leave_reads(&ring, &file, &vectors);
            // After a while the disk is done with all of them.
            std::thread::sleep(Duration::from_millis(waits));
            if is_killed {
                // SAFETY: a plain call, which does not return.
                unsafe { sys::kill(sys::getpid(), SIGKILL) };
            }
            std::mem::forget(ring);
            0
        });
        let status = ends_soon(child);
        let ended = (sys::exit_code(status), sys::term_signal(status));
        let want = match is_killed {
            true => (None, Some(SIGKILL)),
            false => (Some(0), None),
        };
        expect(ended, want, "the end of a child with reads under way");
    }
}

/// A thread that runs its program with reads under way has the result of each
/// once, those that are linked in their order, also if it left more of them
/// untaken than the ring holds. With `--rests` it comes to rest amid them, and a
/// ring that keeps its work until the thread asks has to let go of it for that.
fn runs_meanwhile() {
    const RUNS: Duration = Duration::from_millis(20);
    let deferred = setup::SINGLE_ISSUER | setup::DEFER_TASKRUN;
    let mut bufs: Vec<Aligned> = (0..2 * DEPTH).map(|_| Aligned::new(BLOCK)).collect();
    for (open, flags, how) in [
        (O_DIRECT, deferred, 0),
        (O_DIRECT, deferred, sqe::IO_LINK),
        (O_DIRECT, deferred, sqe::ASYNC),
        (O_DIRECT, 0, sqe::IO_LINK),
        (O_DIRECT, 0, sqe::ASYNC),
        (0, deferred, 0),
        (0, deferred, sqe::ASYNC),
        (0, 0, sqe::IO_LINK),
    ] {
        let file = random(open);
        let mut params = Params::flags(flags | setup::CQSIZE);
        params.cq_entries = DEPTH as u32;
        let ring = must(Ring::create(DEPTH as u32, params), "a small ring");
        drop_caches();
        for (group, bufs) in (0u64..).zip(bufs.chunks_mut(DEPTH)) {
            let numbers = group * DEPTH as u64..;
            let reads: Vec<Sqe> = numbers
                .zip(bufs)
                .map(|(at, buf)| {
                    buf.fill(0);
                    let read = Sqe::new(Op::READ, at).on(&file).into(buf);
                    read.off(place(at)).with(how)
                })
                .collect();
            ring.start(&reads);
        }
        let start = Instant::now();
        while start.elapsed() < RUNS {
            std::hint::spin_loop();
        }
        let ends: Vec<_> = ring.collect(2 * DEPTH).iter().map(brief).collect();
        ring.expect_none("one more result than there were reads");
        let numbers = |group: usize| {
            let numbers = ends.iter().map(|end| end.0);
            let its = numbers.filter(move |&at| at as usize / DEPTH == group);
            its.collect::<Vec<_>>()
        };
        for group in 0..2 {
            let mut numbers = numbers(group);
            if how != sqe::IO_LINK {
                numbers.sort_unstable();
            }
            let first = (group * DEPTH) as u64;
            let all: Vec<u64> = (first..first + DEPTH as u64).collect();
            expect(numbers, all, "the results of a group");
        }
        for (at, res) in ends {
            expect(res, BLOCK as i32, "a read while the program ran");
            let is_right = is_right(&bufs[at as usize], place(at));
            expect(is_right, true, "what was read while the program ran");
        }
    }
}

/// A wait for more than there will be ends with what there is by then.
fn waits_for_more() {
    let file = random(O_DIRECT);
    let mut buf = Aligned::new(BLOCK);
    let ring = Ring::with(4, setup::SINGLE_ISSUER | setup::DEFER_TASKRUN);
    ring.start(&[Sqe::new(Op::READ, 1).on(&file).into(&mut buf)]);
    let patience = Time::millis(500);
    let arg = Arg {
        ts: patience.address(),
        ..Arg::default()
    };
    let waited = ring.enter_arg(0, 2, enter::GETEVENTS, arg);
    expect(waited, Ok(0), "a wait for two results of one read");
    let end = ring.peek().map(|cqe| cqe.res);
    expect(end, Some(BLOCK as i32), "the read");
}

/// The wait status of `child`, which has to end within a few seconds.
fn ends_soon(child: sys::Pid) -> i32 {
    let until = Instant::now() + Duration::from_secs(10);
    let mut status = 0;
    while Instant::now() < until {
        // SAFETY: `status` is a valid out pointer.
        if unsafe { sys::waitpid(child, &mut status, sys::WNOHANG) } == child {
            return status;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    cases::fail("a child with reads under way does not end")
}

fn main() {
    reads();
    misses();
    for flags in kinds() {
        writes(flags);
    }
    hasty_writes();
    synced();
    unwaited_syncs();
    ends();
    ends_unasked();
    runs_meanwhile();
    waits_for_more();
}
