//! Writes with `RWF_ATOMIC`: `statx` says how long they may be, and one that
//! is not a power of two, does not start at a multiple of its length, comes
//! from two buffers or goes through the page cache is refused. That also holds
//! for one at the position of the file while another thread moves it, and for
//! those through AIO and io_uring. A filesystem that has none says so and
//! refuses them all.

use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use cases::aio::{self, Context, Iocb};
use cases::identity::{expect, must};
use cases::raw::{call, Sys, EINVAL, ENOSYS, EOPNOTSUPP};
use cases::uring::{Op, Params, Ring, Sqe};
use disk::device::{Aligned, O_DIRECT};
use disk::is_on_cairn;

const RWF_ATOMIC: u32 = 0x40;
const AT_EMPTY_PATH: u64 = 0x1000;
const STATX_WRITE_ATOMIC: u64 = 0x1_0000;
/// The attribute of the same name.
const ATTRIBUTE: u64 = 0x40_0000;
const PATH: &str = "/atomic_writes";
const PAGE: usize = 4096;

/// The least and the most bytes of an atomic write to `file`, both 0 if there
/// are none.
fn units(file: &File) -> (usize, usize) {
    let mut stat = [0u64; 32];
    let args = [
        file.as_raw_fd() as u64,
        c"".as_ptr() as u64,
        AT_EMPTY_PATH,
        STATX_WRITE_ATOMIC,
        stat.as_mut_ptr() as u64,
    ];
    must(call(Sys::statx, args), "statx");
    let (least, most) = (stat[21] as u32 as usize, (stat[21] >> 32) as usize);
    let has_any = most != 0;
    expect(stat[1] & ATTRIBUTE != 0, has_any, "the attribute");
    expect(stat[22] as u32, u32::from(has_any), "the number of buffers");
    if has_any {
        expect(stat[0] & STATX_WRITE_ATOMIC, STATX_WRITE_ATOMIC, "the mask");
    }
    (least, most)
}

/// The offset that means the position of the file.
const POSITION: usize = usize::MAX;

fn write(file: &File, parts: &[&[u8]], offset: usize) -> Result<usize, i32> {
    let vectors: Vec<_> = parts
        .iter()
        .map(|part| [part.as_ptr() as u64, part.len() as u64])
        .collect();
    let args = [
        file.as_raw_fd() as u64,
        vectors.as_ptr() as u64,
        vectors.len() as u64,
        offset as u64,
        0,
        RWF_ATOMIC.into(),
    ];
    call(Sys::pwritev2, args).map(|written| written as usize)
}

/// Writes units at the position of `file`, which another thread moves from
/// the start of the file to the middle of a unit and back. Each write that is
/// not refused is at the start.
fn beside_who_moves_the_position(file: &File, unit: usize) {
    const ROUNDS: usize = 20_000;
    /// Enough of them went through.
    const WRITTEN: usize = 1500;
    /// How long the other thread may take to move the position back once. All
    /// rounds are over in less time than a host may keep its CPU from it.
    const PATIENCE: Duration = Duration::from_secs(10);
    let seek = |offset: u64| {
        let args = [file.as_raw_fd() as u64, offset, 0];
        must(call(Sys::lseek, args), "lseek");
    };
    let is_over = AtomicBool::new(false);
    let mut written = 0;
    let mut refused = 0;
    thread::scope(|scope| {
        scope.spawn(|| {
            while !is_over.load(Ordering::Relaxed) {
                seek(512);
                seek(0);
            }
        });
        let mut data = Aligned::new(unit);
        let mut back = Aligned::new(unit);
        let begin = Instant::now();
        for round in 0.. {
            let is_enough = round >= ROUNDS && (written > 0 || begin.elapsed() > PATIENCE);
            if written == WRITTEN || is_enough {
                break;
            }
            // No other of the last writes has this byte.
            data.fill((round % 251) as u8);
            match write(file, &[&data[..]], POSITION) {
                Ok(len) => {
                    expect(len, unit, "a write at the position");
                    must(file.read_exact_at(&mut back, 0), "read");
                    let is_there = back[..] == data[..];
                    expect(is_there, true, "an atomic write from its multiple on");
                    written += 1;
                    seek(0);
                }
                Err(err) => {
                    expect(err, EINVAL, "a write between two units");
                    refused += 1;
                    // The other thread may need this CPU to move it back.
                    if refused % 16 == 0 {
                        thread::yield_now();
                    }
                }
            }
        }
        is_over.store(true, Ordering::Relaxed);
    });
    println!("{written} writes at the position, {refused} refused");
    expect(written > 0, true, "a write at the position");
}

/// The result of an atomic write of `data` to `file` at `offset` through AIO,
/// also if the kernel refuses to start it.
fn by_aio(context: &Context, file: &File, data: &[u8], offset: usize) -> i64 {
    let write = Iocb::new(aio::PWRITE, file.as_raw_fd(), 0);
    let write = write.with(data.as_ptr(), data.len(), offset as i64);
    let write = Iocb {
        rw_flags: RWF_ATOMIC,
        ..write
    };
    match context.submit(&mut [write]) {
        Ok(_) => context.results(1)[0].1,
        Err(err) => -i64::from(err),
    }
}

/// The same through io_uring.
fn by_uring(ring: &Ring, file: &File, data: &[u8], offset: usize) -> i64 {
    let write = Sqe::new(Op::WRITE, 0).on(file).from(data);
    ring.run(write.off(offset as u64).op_flags(RWF_ATOMIC))
        .into()
}

/// `write` of a unit full of `fill`, which goes through `way`, and of one that
/// starts within a unit. Neither starts where there are no units.
fn through(
    way: &str,
    file: &File,
    unit: Option<usize>,
    fill: u8,
    write: impl Fn(&[u8], usize) -> i64,
) {
    let mut data = Aligned::new(unit.unwrap_or(PAGE));
    let len = data.len();
    data.fill(0xff);
    let refused = if unit.is_some() { EINVAL } else { EOPNOTSUPP };
    let what = format!("a write between two units through {way}");
    expect(write(&data, len + 512), -i64::from(refused), &what);
    if unit.is_none() {
        return;
    }
    data.fill(fill);
    let what = format!("a write of a unit through {way}");
    expect(write(&data, len), len as i64, &what);
    let mut back = Aligned::new(3 * len);
    must(file.read_exact_at(&mut back, 0), "read");
    expect(back[len..2 * len] == data[..], true, &what);
    expect(back.contains(&0xff), false, "the refused write is there");
    println!("{way}: a unit written, one between two units refused");
}

/// Atomic writes through AIO and io_uring, as far as the kernel has them.
fn queued(file: &File, unit: Option<usize>) {
    match Context::create(1) {
        Ok(context) => through("AIO", file, unit, 3, |data, offset| {
            by_aio(&context, file, data, offset)
        }),
        Err(ENOSYS) => println!("no writes through AIO, which the kernel lacks"),
        Err(err) => cases::fail(format!("io_setup: error {err}")),
    }
    match Ring::create(1, Params::default()) {
        Ok(ring) => through("io_uring", file, unit, 4, |data, offset| {
            by_uring(&ring, file, data, offset)
        }),
        Err(ENOSYS) => println!("no writes through io_uring, which the kernel lacks"),
        Err(err) => cases::fail(format!("io_uring_setup: error {err}")),
    }
}

fn main() {
    must(fs::write(PATH, vec![1; 64 * PAGE]), "write");
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    let cached = must(options.open(PATH), "open");
    let direct = must(options.custom_flags(O_DIRECT).open(PATH), "open O_DIRECT");
    let mut data = Aligned::new(64 * PAGE);
    data.fill(2);
    let (least, most) = units(&cached);
    expect(units(&direct), (least, most), "the units with O_DIRECT");
    if is_on_cairn() {
        expect((least, most), (PAGE, 16 * PAGE), "the units on Cairn");
    }
    if most == 0 {
        let refused = write(&direct, &[&data[..PAGE]], 0);
        expect(refused, Err(EOPNOTSUPP), "a write where there are none");
        queued(&direct, None);
        println!("no atomic writes here, so all are refused");
        must(fs::remove_file(PATH), "unlink");
        return;
    }

    let mut len = least;
    while len <= most {
        let written = write(&direct, &[&data[..len]], len);
        expect(written, Ok(len), "a write of a unit");
        // From a buffer that starts and ends within pages.
        let within = write(&direct, &[&data[512..512 + len]], len);
        expect(within, Ok(len), "a write of a unit from parts of pages");
        let off = write(&direct, &[&data[..len]], len / 2);
        expect(off, Err(EINVAL), "a write between two units");
        len *= 2;
    }
    let mut back = vec![0; most];
    must(cached.read_exact_at(&mut back, most as u64), "read");
    expect(back == data[..most], true, "what was written");
    let refused = [
        (vec![&data[..3 * least]], 0, "three units"),
        (vec![&data[..2 * most]], 0, "more than the most"),
        (vec![&data[..least / 2]], 0, "less than the least"),
        (vec![&data[..least], &data[..least]], 0, "two buffers"),
    ];
    for (parts, offset, what) in refused {
        expect(write(&direct, &parts, offset), Err(EINVAL), what);
    }
    let refused = write(&cached, &[&data[..least]], 0);
    expect(refused, Err(EOPNOTSUPP), "a write to the page cache");
    queued(&direct, Some(least));
    beside_who_moves_the_position(&direct, least);
    let mut buffer = vec![0u8; PAGE];
    let vector = [buffer.as_mut_ptr() as u64, PAGE as u64];
    let args = [
        direct.as_raw_fd() as u64,
        vector.as_ptr() as u64,
        1,
        0,
        0,
        RWF_ATOMIC.into(),
    ];
    expect(call(Sys::preadv2, args), Err(EOPNOTSUPP), "a read");
    must(fs::remove_file(PATH), "unlink");
}
