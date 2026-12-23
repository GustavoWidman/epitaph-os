//! What reading, opening and writing a file costs four processes, each with
//! one of its own, while nobody watches anything, while somebody hears of
//! every event in another filesystem, and while somebody watches 8192 other
//! files for every event. Each prints a line `bench <name> <value> ns` to
//! /dev/console, where it lands in the boot's log on any kernel. The numbers
//! are not judged: the test passes whenever it runs to the end.

use std::fs::{self, File};
use std::os::unix::fs::FileExt;

use cases::bench::{self, by_processes};
use cases::cpu;
use cases::fanotify::{Fanotify, BY_ALL, FAN_MARK_FILESYSTEM};
use cases::identity::must;
use cases::ipc::with_limit;
use cases::namespaces::{mount, umount};
use cases::watches::*;

const PLACE: &str = "/tmp/inotify_bench";
/// Another filesystem.
const ELSEWHERE: &str = "/tmp/inotify_bench/elsewhere";
const WATCHES: usize = 8192;
const PROCESSES: usize = 4;

type Round = Box<dyn FnMut()>;
type Make = fn(usize) -> Round;

fn own_file(of: usize) -> String {
    format!("{PLACE}/own_{of}")
}

fn read(of: usize) -> Round {
    let file = must(File::open(own_file(of)), "open");
    Box::new(move || must(file.read_exact_at(&mut [0; 16], 0), "pread"))
}

fn write(of: usize) -> Round {
    let file = must(File::options().write(true).open(own_file(of)), "open");
    Box::new(move || must(file.write_all_at(&[b'y'; 16], 0), "pwrite"))
}

fn open(of: usize) -> Round {
    let path = own_file(of);
    Box::new(move || drop(must(File::open(&path), "open")))
}

fn time(suffix: &str) {
    let mut report = bench::report();
    let processes = cpu::usable().len().min(PROCESSES);
    let rounds: [(&str, Make); 3] = [("read", read), ("write", write), ("open", open)];
    for (name, make) in rounds {
        let each = by_processes(processes, make);
        report(&format!("inotify_{name}_{suffix}"), each, "ns");
    }
}

fn main() {
    must(fs::create_dir_all(PLACE), PLACE);
    for of in 0..PROCESSES {
        must(fs::write(own_file(of), [b'x'; 16]), "a file");
    }
    time("unwatched");
    must(fs::create_dir_all(ELSEWHERE), ELSEWHERE);
    must(mount("tmpfs", ELSEWHERE, "tmpfs", 0), "a tmpfs");
    {
        let group = Fanotify::open(BY_ALL);
        group.mark(FAN_MARK_FILESYSTEM, IN_ALL_EVENTS.into(), ELSEWHERE);
        time("others_filesystem_watched");
    }
    must(umount(ELSEWHERE, 0), "unmount it");
    with_limit("fs/inotify/max_user_watches", &WATCHES.to_string(), || {
        let notify = Inotify::open();
        for at in 0..WATCHES {
            let path = format!("{PLACE}/{at}");
            must(fs::write(&path, ""), "a file");
            notify.add(&path, IN_ALL_EVENTS);
        }
        time("others_watched");
    });
    must(fs::remove_dir_all(PLACE), PLACE);
}
