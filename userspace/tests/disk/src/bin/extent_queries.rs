//! Birth time, direct I/O constraints and physical blocks of a sparse file.
use cases::identity::{expect, must};
use cases::raw::{call, Sys, EOPNOTSUPP};
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;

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
    expect(stat(), birth, "birth unchanged");
    expect(
        call(Sys::ioctl, [fd, 0x40049409, fd]),
        Err(EOPNOTSUPP),
        "clone",
    );
    must(fs::remove_file(path), "remove");
}
