//! `vm.dirty_writeback_centisecs`, `vm.dirty_expire_centisecs` and
//! `vm.dirtytime_expire_seconds`: data that nobody syncs is on the disk soon
//! where they are short, and stays in memory without the first.

use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::{expect, must};
use cases::raw::{call, Sys, EINVAL};

const PATH: &str = "/dirty-periods";
const WRITEBACK: &str = "dirty_writeback_centisecs";
const EXPIRE: &str = "dirty_expire_centisecs";
const TIMES: &str = "dirtytime_expire_seconds";
const DEFAULTS: [(&str, &str); 3] = [(WRITEBACK, "500"), (EXPIRE, "3000"), (TIMES, "43200")];

fn setting(name: &str) -> String {
    format!("/proc/sys/vm/{name}")
}

fn set(name: &str, value: &str) {
    must(fs::write(setting(name), value), name);
}

/// The other tests go by the defaults.
fn give_up(why: &str) -> ! {
    for (name, value) in DEFAULTS {
        set(name, value);
    }
    fail(why)
}

fn unwritten(file: &File) -> u64 {
    let range = [0u64; 2];
    let mut stat = [0u64; 5];
    let fd = file.as_raw_fd() as u64;
    let args = [fd, range.as_ptr() as u64, stat.as_mut_ptr() as u64, 0];
    must(call(Sys::cachestat, args), "cachestat");
    stat[1] + stat[2]
}

fn write(file: &File) {
    must(file.write_all_at(&[1; 100_000], 0), "write");
}

fn main() {
    for (name, value) in DEFAULTS {
        let there = must(fs::read_to_string(setting(name)), name);
        expect(there.trim_end(), value, name);
        let refused = fs::write(setting(name), "soon").map_err(|err| err.raw_os_error());
        expect(refused, Err(Some(EINVAL)), name);
    }
    let file = must(File::create_new(PATH), "create");

    set(EXPIRE, "1");
    set(WRITEBACK, "1");
    for _ in 0..20 {
        write(&file);
        let start = Instant::now();
        while unwritten(&file) > 0 {
            if start.elapsed() > Duration::from_secs(2) {
                give_up("data waits though the periods are short");
            }
            thread::sleep(Duration::from_millis(1));
        }
    }

    set(WRITEBACK, "0");
    // A pass that has begun may take it along.
    thread::sleep(Duration::from_millis(200));
    write(&file);
    thread::sleep(Duration::from_secs(7));
    if unwritten(&file) == 0 {
        give_up("data was written back though nothing asks for it");
    }
    // It is old by now.
    set(WRITEBACK, "1");
    let start = Instant::now();
    while unwritten(&file) > 0 {
        if start.elapsed() > Duration::from_secs(2) {
            give_up("data waits though there is a period again");
        }
        thread::sleep(Duration::from_millis(1));
    }

    for (name, value) in DEFAULTS {
        set(name, value);
        let there = must(fs::read_to_string(setting(name)), name);
        expect(there.trim_end(), value, name);
    }
    must(fs::remove_file(PATH), "remove");
}
