//! The page cache below a memory limit: a group that reads and writes more
//! of a disk than it may keep in memory goes on, and nobody in it ends.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;

use cases::groups::{spawn_in, touch, Group};
use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use cases::{fail, sys};
use disk::{random_byte, RANDOM_PATH};

const M: u64 = 1 << 20;
const LIMIT: u64 = 16 * M;
const FILE: &str = "/cgroup-cache";

fn main() {
    must(
        fs::write("/proc/sys/vm/drop_caches", "3").map_err(|_| 0),
        "drop_caches",
    );
    let group = Group::new("cache", "+memory");
    group.set("memory.max", LIMIT);
    for (what, work) in [
        ("reads", read as fn()),
        ("reads through a mapping", map),
        ("writes", write),
    ] {
        let child = spawn_in(&group, || {
            work();
            0
        });
        expect(sys::exit_code(sys::wait(child)), Some(0), what);
        let [file, now] = [("memory.stat", "file "), ("memory.current", "")]
            .map(|(file, key)| group.number(file, key));
        expect(
            file > 4 * M && now <= LIMIT,
            true,
            &format!("after {what}: {file} of files, {now} in all"),
        );
    }
    let events = ["max ", "oom "].map(|key| group.number("memory.events", key));
    expect(
        events[0] > 0 && events[1] == 0,
        true,
        &format!("max and oom {events:?}"),
    );
    let taken = group.number("memory.stat", "pgsteal ");
    expect(taken > 40 * M / 4096, true, &format!("pgsteal {taken}"));

    // Memory of a process's own takes the place of what is cached.
    let child = spawn_in(&group, || {
        touch(12 * M);
        0
    });
    expect(sys::exit_code(sys::wait(child)), Some(0), "memory instead");
    read_in(&group);
    let before = group.number("memory.stat", "file ");
    group.set("memory.reclaim", "4M");
    let after = group.number("memory.stat", "file ");
    expect(
        after + 4 * M <= before + M / 2,
        true,
        &format!("memory.reclaim: {before} then {after}"),
    );
    let _ = fs::remove_file(FILE);
}

fn read_in(group: &Group) {
    let child = spawn_in(group, || {
        read();
        0
    });
    expect(sys::exit_code(sys::wait(child)), Some(0), "reads again");
}

const LENGTH: u64 = 40 * M;

fn check(offset: u64, byte: u8) {
    if byte != random_byte(offset) {
        fail(format!("byte {offset} of {RANDOM_PATH} is wrong"));
    }
}

fn open() -> File {
    File::open(RANDOM_PATH).unwrap_or_else(|err| fail(format!("{RANDOM_PATH}: {err}")))
}

fn read() {
    let mut file = open();
    let mut piece = vec![0; 256 << 10];
    for offset in (0..LENGTH).step_by(piece.len()) {
        if let Err(err) = file.read_exact(&mut piece) {
            fail(format!("read {RANDOM_PATH}: {err}"));
        }
        check(offset, piece[0]);
    }
}

fn map() {
    const READ: u64 = 1;
    const SHARED: u64 = 1;
    let file = open();
    let args = [0, LENGTH, READ, SHARED, file.as_raw_fd() as u64, 0];
    let start = must(call(Sys::mmap, args), "mmap");
    for offset in (0..LENGTH).step_by(4096) {
        // SAFETY: the offset is inside the mapping.
        check(offset, unsafe {
            ((start + offset) as *const u8).read_volatile()
        });
    }
}

fn write() {
    let result = File::create(FILE).and_then(|mut file| {
        let piece = vec![7; M as usize];
        for _ in 0..6 {
            for _ in 0..4 {
                file.write_all(&piece)?;
            }
            // What is not on the disk yet cannot make room for what comes
            // next, and Linux ends a writer whose disk does not keep up.
            file.sync_data()?;
        }
        Ok(())
    });
    if let Err(err) = result {
        fail(format!("write {FILE}: {err}"));
    }
}
