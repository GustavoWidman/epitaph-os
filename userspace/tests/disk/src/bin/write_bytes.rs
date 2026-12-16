//! Dirtying pages creates work for storage. Truncating the file before
//! writeback cancels that work.
use std::{fs, io::Write};
fn bytes(name: &str) -> u64 {
    fs::read_to_string("/proc/self/io")
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix(name))
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}
fn main() {
    let file = "/write-bytes";
    let mut fd = fs::File::create(file).unwrap();
    let data = vec![1; 1 << 20];
    let before = bytes("write_bytes:");
    let cancelled = bytes("cancelled_write_bytes:");
    fd.write_all(&data).unwrap();
    assert!(bytes("write_bytes:") >= before + data.len() as u64);
    fd.set_len(0).unwrap();
    assert!(bytes("cancelled_write_bytes:") > cancelled);
    fs::remove_file(file).unwrap();
}
