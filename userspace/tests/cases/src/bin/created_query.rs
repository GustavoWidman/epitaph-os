//! Creation belongs to the open file description, even after unlink.

use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;

use cases::identity::{expect, must};
use cases::raw::{call, Sys};

fn main() {
    const F_CREATED_QUERY: u64 = 1028;
    let path = "/tmp/created-query";
    let first = must(File::create_new(path), "create file");
    let copy = must(first.try_clone(), "duplicate descriptor");
    let mut options = OpenOptions::new();
    let second = must(
        options.write(true).create(true).truncate(false).open(path),
        "reopen file",
    );
    must(fs::remove_file(path), "unlink");
    for (file, created) in [(first, 1), (copy, 1), (second, 0)] {
        let args = [file.as_raw_fd() as u64, F_CREATED_QUERY, 0];
        expect(call(Sys::fcntl, args), Ok(created), "F_CREATED_QUERY");
    }
}
