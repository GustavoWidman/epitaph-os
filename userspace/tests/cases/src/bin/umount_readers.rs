//! Nobody who reads the table of mounts keeps a mount busy, however long the
//! table is and wherever the mount was when they began.

use std::fs;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::Duration;

use cases::namespaces::{inside, mount, must, umount};

const MS_BIND: u64 = 4096;
const MS_MOVE: u64 = 8192;

/// The mounts in a long table, which takes longer to read than a few changes
/// of it.
const MANY: usize = 2000;
const HERE: &str = "/tmp/umount_readers";

fn main() {
    inside(0, || {
        must(fs::create_dir_all(HERE), "mkdir");
        must(mount("tmpfs", HERE, "tmpfs", 0), "a place for the test");
        for name in ["one", "other", "shared"] {
            must(fs::create_dir(at(name)), "mkdir");
        }
        must(mount("tmpfs", &at("shared"), "tmpfs", 0), "a mount");
        for number in 0..MANY {
            another(&number.to_string());
        }
        beside("mountinfo", read_table, 20, "one that moved", || {
            must(mount("tmpfs", &at("other"), "tmpfs", 0), "a mount");
            // Time for a read to begin in.
            thread::sleep(Duration::from_millis(1));
            must(mount(&at("other"), &at("one"), "", MS_MOVE), "a move");
        });
    });
    let _ = fs::remove_dir(HERE);
}

fn at(name: &str) -> String {
    format!("{HERE}/{name}")
}

/// One more mount.
fn another(name: &str) {
    let place = at(name);
    must(fs::create_dir(&place), "mkdir");
    must(mount(&at("shared"), &place, "", MS_BIND), "another mount");
}

/// Has `make` put a mount on `one` and unmounts it, again and again, while
/// another thread does `read` so many times.
fn beside(reader: &str, read: fn(), times: u32, which: &str, make: impl Fn()) {
    let done = AtomicU32::new(0);
    thread::scope(|scope| {
        scope.spawn(|| {
            for _ in 0..times {
                read();
                done.fetch_add(1, Ordering::Relaxed);
            }
        });
        while done.load(Ordering::Relaxed) < times {
            make();
            let what = format!("umount of {which} beside {reader}");
            must(umount(&at("one"), 0), &what);
        }
    });
}

fn read_table() {
    must(fs::read("/proc/self/mountinfo"), "mountinfo");
}
