//! What a filesystem costs that a program serves, with the same server on
//! either kernel: reading and writing a file from its start to its end,
//! asking for attributes, opening, and listing a directory. Prints `bench
//! fuse_<name> <value> <unit>` to /dev/console. The numbers are not judged.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::time::Instant;

use cases::bench::{least_micros_per, mib_per_second, report};
use cases::namespaces::{inside, must, umount};
use cases::served::{honest, spawn, Setup, S_IFREG};
use cases::supervise::put_down;
use fuse::proto::{flags, fopen};

const HERE: &str = "/tmp/fuse_bench";
const FILE: usize = 32 << 20;
const FILES: usize = 1000;
const TIMES: usize = 4;

/// The most MiB/s of a few tries at moving the file.
fn fastest(mut work: impl FnMut()) -> f64 {
    let once = |_| {
        let start = Instant::now();
        work();
        mib_per_second(FILE, start.elapsed())
    };
    (0..TIMES).map(once).fold(0.0, f64::max)
}

/// Runs `work` with a filesystem that has a large file and a directory of many.
fn served(setup: Setup, work: impl FnOnce(&mut dyn FnMut(&str, f64, &str))) {
    let fill = |tree: &mut cases::served::Tree| {
        tree.put("data", S_IFREG | 0o644, &vec![0x5a; FILE]);
        for number in 0..FILES {
            tree.put(&format!("file-{number}"), S_IFREG | 0o644, b"");
        }
    };
    let server = spawn(HERE, setup, fill, honest());
    work(&mut report());
    must(umount(HERE, 0), "umount");
    put_down(server);
}

fn read_all(piece: usize) {
    let mut file = must(File::open(format!("{HERE}/data")), "open");
    let mut piece = vec![0; piece];
    while must(file.read(&mut piece), "a read") > 0 {}
}

fn write_all(piece: usize) {
    let mut file = must(File::create(format!("{HERE}/new")), "create");
    let piece = vec![1; piece];
    for _ in 0..FILE / piece.len() {
        must(file.write_all(&piece), "a write");
    }
    must(file.sync_all(), "fsync");
}

fn contents(flags: u64, open_flags: u32, name: &str) {
    let base = Setup::default();
    let setup = Setup {
        flags: base.flags | flags,
        open_flags,
        attr_valid: 3600,
        entry_valid: 3600,
        ..base
    };
    served(setup, |report| {
        for (size, piece) in [("4k", 4 << 10), ("128k", 128 << 10)] {
            let read = fastest(|| read_all(piece));
            report(&format!("fuse_read_{name}_{size}"), read, "MiB/s");
            let written = fastest(|| write_all(piece));
            report(&format!("fuse_write_{name}_{size}"), written, "MiB/s");
        }
    });
}

fn names(flags: u64, valid: u64, name: &str) {
    let base = Setup::default();
    let setup = Setup {
        flags: base.flags | flags,
        attr_valid: valid,
        entry_valid: valid,
        ..base
    };
    served(setup, |report| {
        let path = format!("{HERE}/file-1");
        let stat = least_micros_per(2000, || {
            must(fs::metadata(&path), "stat");
        });
        report(&format!("fuse_stat_{name}"), stat, "us");
        let open = least_micros_per(2000, || drop(must(File::open(&path), "open")));
        report(&format!("fuse_open_{name}"), open, "us");
        let list = least_micros_per(20, || {
            let count = must(fs::read_dir(HERE), "a listing").count();
            assert_eq!(count, FILES + 1);
        });
        report(&format!("fuse_readdir_{name}"), list / FILES as f64, "us");
    });
}

fn main() {
    inside(0, || {
        contents(0, 0, "through");
        contents(flags::WRITEBACK_CACHE, 0, "back");
        contents(0, fopen::DIRECT_IO, "direct");
        names(0, 0, "asked");
        names(0, 3600, "known");
        names(flags::DO_READDIRPLUS, 3600, "plus");
    });
}
