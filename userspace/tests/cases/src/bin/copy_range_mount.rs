//! Copying between two tmpfs instances tells the caller to use a fallback.
//! All memfds are of one.

use std::fs::{self, File};
use std::io::{Read, Seek, Write};
use std::os::fd::{AsRawFd, FromRawFd};

use cases::identity::{expect, must};
use cases::raw::{at, call, text, Sys, EXDEV};

fn main() {
    let dir = "/tmp/copy-range-mount";
    let path = "/tmp/copy-range-source";
    must(fs::create_dir(dir), "mount point");
    let target = text(dir);
    let kind = text("tmpfs");
    must(
        call(Sys::mount, [at(&kind), at(&target), at(&kind), 0, 0]),
        "mount",
    );
    must(fs::write(path, b"x"), "create source");
    {
        let input = must(File::open(path), "source");
        let output = must(File::create(format!("{dir}/out")), "output");
        let args = [
            input.as_raw_fd() as u64,
            0,
            output.as_raw_fd() as u64,
            0,
            1,
            0,
        ];
        expect(
            call(Sys::copy_file_range, args),
            Err(EXDEV),
            "different filesystems",
        );
        expect(
            must(output.metadata(), "stat").len(),
            0,
            "destination unchanged",
        );
    }
    must(call(Sys::umount2, [at(&target), 0]), "unmount");
    must(fs::remove_dir(dir), "remove mount point");
    must(fs::remove_file(path), "remove source");

    let name = text("memfd");
    let [mut input, mut output] = [(); 2].map(|()| {
        let fd = must(call(Sys::memfd_create, [at(&name), 0]), "memfd");
        // SAFETY: the descriptor is new, and nothing else has it.
        unsafe { File::from_raw_fd(fd as i32) }
    });
    must(input.write_all(b"memory"), "fill memfd");
    let mut from = 0i64;
    let args = [
        input.as_raw_fd() as u64,
        &raw mut from as u64,
        output.as_raw_fd() as u64,
        0,
        64,
        0,
    ];
    expect(call(Sys::copy_file_range, args), Ok(6), "between memfds");
    must(output.rewind(), "rewind");
    let mut copied = String::new();
    must(output.read_to_string(&mut copied), "read memfd");
    expect(copied.as_str(), "memory", "the copy");
}
