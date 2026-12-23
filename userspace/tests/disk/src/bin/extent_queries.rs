//! Birth time, direct I/O constraints and physical blocks of a sparse file, by
//! `FS_IOC_FIEMAP` and `FIBMAP`.
use cases::identity::{expect, must};
use cases::raw::{call, Sys, EINVAL, EOPNOTSUPP, EPERM};
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;

const FIBMAP: u64 = 1;
const FIGETBSZ: u64 = 2;
const ENOTTY: i32 = 25;

extern "C" {
    fn seteuid(user: u32) -> std::ffi::c_int;
}

fn main() {
    let path = "/extent-queries";
    let file = must(File::create_new(path), "create");
    let fd = file.as_raw_fd() as u64;
    let stat = || {
        let mut buf = [0u64; 32];
        must(
            call(
                Sys::statx,
                [
                    fd,
                    c"".as_ptr() as u64,
                    0x1000,
                    0x2800,
                    buf.as_mut_ptr() as u64,
                ],
            ),
            "statx",
        );
        expect(buf[0] & 0x2800, 0x2800, "birth and alignment");
        expect(buf[7] & 0x874, 0x874, "attributes");
        expect(buf[10] > 0, true, "creation time");
        expect(buf[19] as u32, 512, "memory alignment");
        expect(
            matches!(buf[19] >> 32, 512 | 4096),
            true,
            "offset alignment",
        );
        [buf[10], buf[11]]
    };
    let birth = stat();
    let old = std::time::UNIX_EPOCH;
    must(
        file.set_times(fs::FileTimes::new().set_accessed(old)),
        "set atime",
    );
    let mut reader = must(File::open(path), "reader");
    must(std::io::Read::read(&mut reader, &mut [0]), "read at EOF");
    let meta = must(file.metadata(), "stat");
    expect(
        must(meta.accessed(), "atime") > old,
        true,
        "read updates access time",
    );
    let mut map = [0u64; 18];
    map[1] = u64::MAX;
    map[2] = 0x8000;
    map[3] = 2;
    let query = |map: &mut [u64; 18]| call(Sys::ioctl, [fd, 0xc020660b, map.as_mut_ptr() as u64]);
    expect(query(&mut map), Err(53), "unknown fiemap flag");
    map[2] = 1;
    must(query(&mut map), "empty");
    expect(map[2] >> 32, 0, "no extents");
    must(file.write_all_at(&[42; 4096], 0), "first block");
    must(call(Sys::fallocate, [fd, 0, 8192, 4096]), "reserve");
    must(query(&mut map), "fiemap");
    expect(map[2] >> 32, 2, "hole skipped");
    expect((map[4], map[6], map[9] & 1), (0, 4096, 0), "first extent");
    expect(map[5] > 0, true, "physical address");
    expect(
        (map[11], map[13], map[16] & 0x801),
        (8192, 4096, 0x801),
        "last unwritten extent",
    );
    map[3] = 0;
    must(query(&mut map), "count");
    expect(map[2] >> 32, 2, "count only");
    let block = |fd: u64, index: i32| {
        let mut block = index;
        let args = [fd, FIBMAP, &raw mut block as u64];
        call(Sys::ioctl, args).map(|_| block)
    };
    let mut size = 0i32;
    let args = [fd, FIGETBSZ, &raw mut size as u64];
    must(call(Sys::ioctl, args), "FIGETBSZ");
    expect(size, 4096, "the size of a block");
    expect(block(fd, 0), Ok((map[5] / 4096) as i32), "the first block");
    for (index, what) in [(1, "a hole"), (2, "an unwritten block"), (3, "the end")] {
        expect(block(fd, index), Ok(0), what);
    }
    must(file.write_all_at(&[42; 4096], 4096), "the hole");
    let written = must(block(fd, 1), "a block written just before");
    expect(written > 0, true, "it has a place");
    expect(block(fd, -1), Err(EINVAL), "a negative block");
    let dir = must(File::open("/"), "open");
    expect(block(dir.as_raw_fd() as u64, 0), Err(ENOTTY), "a directory");
    let memory = call(Sys::memfd_create, [c"memory".as_ptr() as u64, 0]);
    let memory = must(memory, "memfd_create");
    expect(block(memory, 0), Err(EINVAL), "a file in memory");
    must(call(Sys::close, [memory]), "close");
    // SAFETY: a plain call.
    let as_user = |user| unsafe { seteuid(user) };
    as_user(1000);
    expect(block(fd, 0), Err(EPERM), "a user");
    as_user(0);
    expect(stat(), birth, "birth unchanged");
    expect(
        call(Sys::ioctl, [fd, 0x40049409, fd]),
        Err(EOPNOTSUPP),
        "clone",
    );
    must(fs::remove_file(path), "remove");
}
