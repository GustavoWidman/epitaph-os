//! With the lowest limits that `vm.dirty_bytes` and `vm.dirty_ratio` take,
//! hardly a page may wait for the disk, and writers still get on, with calls
//! and through a mapping.

use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::thread;

use cases::identity::{expect, must};
use cases::memory::{Region, MAP_SHARED, PAGE, PROT_RW};

const WRITERS: usize = 4;
const PAGES: usize = 8;
const FILES: &str = "/least-dirty";

fn setting(name: &str) -> String {
    format!("/proc/sys/vm/{name}")
}

fn open(path: &str) -> File {
    let mut options = OpenOptions::new();
    let file = options.read(true).write(true).create(true).open(path);
    must(file, path)
}

/// Writes each page of a file with calls and then through a mapping.
fn write_and_store(writer: usize) {
    let path = format!("{FILES}/{writer}");
    let file = open(&path);
    for page in 0..PAGES {
        let data = [page as u8 + 1; PAGE];
        must(file.write_all_at(&data, (page * PAGE) as u64), "write");
    }
    let mapping = Region::map(PAGES, PROT_RW, MAP_SHARED, file.as_raw_fd());
    let mapping = must(mapping, "mmap");
    for page in 0..PAGES {
        expect(mapping.get(page), page as u8 + 1, "what was written");
        mapping.set(page, 0xee);
    }
    must(file.sync_all(), "fsync");
    let data = must(fs::read(&path), "read");
    let stored = data.iter().step_by(PAGE).all(|&byte| byte == 0xee);
    expect((data.len(), stored), (PAGES * PAGE, true), "the stores");
}

fn main() {
    must(fs::create_dir(FILES), "mkdir");
    let defaults = ["dirty_background_ratio", "dirty_ratio"].map(|name| {
        let value = fs::read_to_string(setting(name));
        (name, must(value, name))
    });
    for limits in [
        [("dirty_background_bytes", "1"), ("dirty_bytes", "8192")],
        [("dirty_background_ratio", "0"), ("dirty_ratio", "0")],
    ] {
        for (name, value) in limits {
            must(fs::write(setting(name), value), name);
        }
        thread::scope(|scope| {
            for writer in 0..WRITERS {
                scope.spawn(move || write_and_store(writer));
            }
        });
    }
    for (name, value) in defaults {
        must(fs::write(setting(name), value), name);
    }
    must(fs::remove_dir_all(FILES), "remove the files");
}
