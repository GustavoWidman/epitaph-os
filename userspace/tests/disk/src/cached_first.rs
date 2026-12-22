//! On a machine without swap, a program that takes all memory gets that of
//! the files in the cache before the kernel ends it: as much of it as when the
//! cache is empty, whether nobody has the files open or a program maps them.

use std::fs::{self, File};
use std::hint::black_box;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::ExitStatusExt;
use std::process::Command;

use cases::kernel_log::KernelLog;
use cases::memory::{Region, MAP_PRIVATE, PROT_READ};
use cases::supervise::{close, end_with_parent, pause, put_down};
use cases::{fail, sys};
use disk::written::must;

const MIB: usize = 1 << 20;
const SIGKILL: i32 = 9;
const FILE: &str = "/cached_first";
/// The size of the file, half of the machine's memory.
const FILE_MIB: usize = 128;
/// How much less memory the program may get, in MiB: what differs between two
/// runs, and the code of programs, which stays.
const LESS: u64 = 16;

/// A field of `/proc/meminfo`, in MiB.
fn meminfo(name: &str) -> u64 {
    let text = must(fs::read_to_string("/proc/meminfo"), "reading /proc/meminfo");
    let found = text
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
        .and_then(|rest| rest.split_whitespace().next()?.parse::<u64>().ok());
    found.unwrap_or_else(|| fail(format!("/proc/meminfo has no {name}"))) / 1024
}

/// Takes a MiB at a time, up to more than there can be.
fn hog() -> ! {
    let mut held = Vec::new();
    for _ in 0..2 * meminfo("MemTotal") {
        held.push(black_box(vec![1u8; MIB]));
    }
    fail("more memory than the machine has")
}

/// How many MiB a program had that took them until the kernel ended it.
fn taken(when: &str) -> u64 {
    let mut log = KernelLog::from_now();
    let cached = meminfo("Cached");
    let me = must(std::env::current_exe(), "finding this program");
    let mut hog = must(Command::new(me).arg("hog").spawn(), "starting a program");
    let status = must(hog.wait(), "waiting for it");
    if status.signal() != Some(SIGKILL) {
        fail(format!("{when}, the program ended with {status}"));
    }
    let had = log.killed("Out of memory", hog.id() as sys::Pid, "cached_first") / 1024;
    println!(
        "{when}: it had {had} MiB, of {cached} MiB in the cache {} MiB were left",
        meminfo("Cached")
    );
    had
}

/// Has the whole file in the cache, looked up more than once.
fn read_file() {
    let mut part = vec![0; MIB];
    for _ in 0..2 {
        let mut file = must(File::open(FILE), "opening the file");
        while must(file.read(&mut part), "reading the file") != 0 {}
    }
    let cached = meminfo("Cached");
    if cached < FILE_MIB as u64 {
        fail(format!("only {cached} MiB are in the cache"));
    }
}

/// Maps the whole file and reads a byte of each page once.
fn map_file() -> sys::Pid {
    let (ready, done) = sys::pipe_pair();
    let child = sys::spawn(|| {
        end_with_parent();
        must(
            fs::write("/proc/self/oom_score_adj", "-1000"),
            "asking not to end",
        );
        let file = must(File::open(FILE), "opening the file");
        let pages = FILE_MIB * MIB / cases::memory::PAGE;
        let mapped = Region::map(pages, PROT_READ, MAP_PRIVATE, file.as_raw_fd())
            .unwrap_or_else(|errno| fail(format!("mapping the file: {errno}")));
        black_box(mapped.first_bytes());
        must(sys::write_all(done, b"1"), "telling that it is mapped");
        close(done);
        pause()
    });
    close(done);
    let said = must(sys::read_to_end(ready), "waiting for the mapping");
    close(ready);
    if said.is_empty() {
        fail("the program that maps the file ended");
    }
    child
}

fn main() {
    if std::env::args().nth(1).is_some() {
        hog();
    }
    if meminfo("SwapTotal") != 0 {
        cases::skip("the machine has swap");
    }
    must(
        fs::write("/proc/sys/vm/drop_caches", "3"),
        "emptying the cache",
    );
    let alone = taken("with an empty cache");

    let part = vec![7; MIB];
    let mut file = must(File::create(FILE), "creating the file");
    for _ in 0..FILE_MIB {
        must(file.write_all(&part), "writing the file");
    }
    must(file.sync_all(), "syncing the file");
    read_file();
    let beside = taken("with a file in the cache");
    read_file();
    let mapper = map_file();
    let mapped = taken("with a file that is mapped");
    put_down(mapper);
    must(fs::remove_file(FILE), "removing the file");
    for (what, had) in [("cached", beside), ("mapped", mapped)] {
        if had + LESS < alone {
            fail(format!(
                "the program ended with {had} MiB beside a {what} file, and with {alone} MiB alone"
            ));
        }
    }
}
