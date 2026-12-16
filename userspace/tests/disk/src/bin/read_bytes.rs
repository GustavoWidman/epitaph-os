//! Reading cached bytes does not add to the disk reads in /proc/self/io.
use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;

fn reads() -> u64 {
    let io = must(fs::read_to_string("/proc/self/io"), "io");
    let bytes = io
        .lines()
        .find_map(|line| line.strip_prefix("read_bytes: "))
        .expect("read_bytes");
    must(bytes.parse(), "bytes")
}

fn main() {
    let path = "/read-bytes";
    must(fs::write(path, [1u8; 65536]), "write");
    let file = must(File::open(path), "open");
    must(file.sync_all(), "fsync");
    must(
        call(Sys::fadvise64, [file.as_raw_fd() as u64, 0, 0, 4]),
        "drop pages",
    );
    let mut buf = [0u8; 65536];
    let before = reads();
    must(file.read_exact_at(&mut buf, 0), "cold");
    let after = reads();
    expect(after >= before + 65536, true, "disk reads");
    must(file.read_exact_at(&mut buf, 0), "warm");
    expect(reads(), after, "no new disk reads");
    must(fs::remove_file(path), "remove");
}
