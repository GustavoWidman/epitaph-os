//! Landlock: a message queue is a file, which a program whose limits cover
//! files opens only where a rule allows it.

use std::fs;
use std::os::fd::AsRawFd;

use cases::identity::{expect, must};
use cases::landlock::{add_beneath, limited, open_path, Rules, EVERY};
use cases::namespaces::{mount, umount};
use cases::pty::{self, close};
use cases::raw::{at, call, text, Sys, EACCES, EBADFD};

const O_RDONLY: u64 = 0;
const O_RDWR: u64 = 2;
const O_CREAT: u64 = 0o100;
const QUEUES: &str = "/tmp/landlock_queues";
const KEPT: &str = "landlock-kept";
const MADE: &str = "landlock-made";

fn open(name: &str, flags: u64) -> Result<i32, i32> {
    call(Sys::mq_open, [at(&text(name)), flags, 0o600, 0]).map(|fd| fd as i32)
}

fn unlink(name: &str) -> Result<u64, i32> {
    call(Sys::mq_unlink, [at(&text(name))])
}

fn refused() {
    let kept = must(open(KEPT, O_RDWR), "a queue from before");
    let rules = Rules::files(EVERY);
    let ruleset = rules.0.as_raw_fd();
    expect(
        add_beneath(ruleset, kept, EVERY),
        Err(EBADFD),
        "a rule on a queue",
    );
    rules.enforce();
    expect(open(KEPT, O_RDWR), Err(EACCES), "open to read and write");
    expect(open(KEPT, O_RDONLY), Err(EACCES), "open to read");
    expect(open(MADE, O_RDWR | O_CREAT), Err(EACCES), "make a queue");
    let again = format!("/proc/self/fd/{kept}");
    expect(pty::open(&again, O_RDONLY), Err(EACCES), "open it again");
    expect(unlink(KEPT), Ok(0), "remove a queue");
}

/// The queues have one directory, wherever it is mounted.
fn allowed() {
    let rules = Rules::files(EVERY);
    let queues = open_path(QUEUES);
    let added = add_beneath(rules.0.as_raw_fd(), queues.as_raw_fd(), EVERY);
    expect(added, Ok(0), "a rule on the queues");
    rules.enforce();
    close(must(open(KEPT, O_RDWR), "open a queue by its name"));
    let path = format!("{QUEUES}/{KEPT}");
    close(must(pty::open(&path, O_RDWR), "open a queue by its path"));
}

fn main() {
    let _ = (unlink(KEPT), unlink(MADE));
    close(must(open(KEPT, O_RDWR | O_CREAT), "a queue"));
    must(fs::create_dir_all(QUEUES).map_err(|_| 0), QUEUES);
    must(mount("mqueue", QUEUES, "mqueue", 0), "mount the queues");
    limited("queues with a rule", allowed);
    must(umount(QUEUES, 0), "unmount the queues");
    limited("queues without a rule", refused);
}
