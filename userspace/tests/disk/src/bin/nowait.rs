//! `RWF_NOWAIT` on the ext4 root: a read of what the page cache has gets it,
//! one of what it does not have fails with `EAGAIN` but has the disk read
//! it, so that it can be had soon after. One with `O_DIRECT` goes to the disk
//! and waits for it.

use std::fs::{File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::time::{Duration, Instant};

use cases::identity::{expect, must};
use cases::raw::{call, Sys, EAGAIN};
use disk::device::{while_busy, Aligned, O_DIRECT};
use disk::{random_byte, RANDOM_BYTES, RANDOM_PATH};

const RWF_NOWAIT: u64 = 8;
const POSIX_FADV_RANDOM: u64 = 1;
const BLOCK: usize = 4096;
/// Blocks read cold, far enough apart that none is read ahead with another.
const BLOCKS: u64 = 64;
const STRIDE: u64 = RANDOM_BYTES / BLOCKS / BLOCK as u64 * BLOCK as u64;

fn read(file: &File, buf: &mut [u8], offset: u64) -> Result<u64, i32> {
    let vector = [buf.as_mut_ptr() as u64, buf.len() as u64];
    let fd = file.as_raw_fd() as u64;
    let args = [fd, vector.as_ptr() as u64, 1, offset, 0, RWF_NOWAIT];
    call(Sys::preadv2, args)
}

fn check(buf: &[u8], offset: u64) {
    let right = buf
        .iter()
        .zip(offset..)
        .all(|(&byte, at)| byte == random_byte(at));
    expect(right, true, "the bytes it read are the file's");
}

fn forget_all() {
    let dropped = std::fs::write("/proc/sys/vm/drop_caches", "3");
    must(dropped, "drop_caches");
}

fn main() {
    let file = must(File::open(RANDOM_PATH), "open");
    let random = [file.as_raw_fd() as u64, 0, 0, POSIX_FADV_RANDOM];
    must(call(Sys::fadvise64, random), "fadvise64");
    forget_all();
    let mut buf = Aligned::new(BLOCK);
    let mut cold = 0;
    while_busy(|| {
        for offset in (0..BLOCKS).map(|block| block * STRIDE) {
            let deadline = Instant::now() + Duration::from_secs(5);
            while let Err(errno) = read(&file, &mut buf, offset) {
                expect(errno, EAGAIN, "a read of what is not in memory");
                expect(Instant::now() < deadline, true, "the block comes");
                cold += 1;
                std::thread::sleep(Duration::from_micros(200));
            }
            check(&buf, offset);
            expect(
                read(&file, &mut buf, offset),
                Ok(BLOCK as u64),
                "a read again",
            );
        }
    });
    expect(cold > 0, true, "some read would have waited");
    expect(
        read(&file, &mut buf, RANDOM_BYTES),
        Ok(0),
        "a read past the end",
    );

    let mut options = OpenOptions::new();
    let direct = must(
        options.read(true).custom_flags(O_DIRECT).open(RANDOM_PATH),
        "open with O_DIRECT",
    );
    forget_all();
    while_busy(|| {
        for offset in (0..BLOCKS).map(|block| block * STRIDE + STRIDE / 2) {
            buf.fill(0);
            let got = read(&direct, &mut buf, offset);
            expect(got, Ok(BLOCK as u64), "O_DIRECT");
            check(&buf, offset);
        }
    });
}
