//! Code in files in memory runs as it was written.

use std::fs::File;
use std::os::fd::FromRawFd;

use cases::identity::must;
use cases::raw::{call, Sys};

/// A new file in memory.
fn new_file() -> File {
    let name = c"code".as_ptr().addr() as u64;
    let descriptor = must(call(Sys::memfd_create, [name, 0]), "memfd_create");
    // SAFETY: nobody else has the descriptor.
    unsafe { File::from_raw_fd(descriptor as i32) }
}

fn main() {
    cases::fresh_code::test(new_file);
}
