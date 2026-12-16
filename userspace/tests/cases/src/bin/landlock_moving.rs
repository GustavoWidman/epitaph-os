//! Landlock: a directory has the rights of the place it was moved to, though
//! it was opened while it moved.

use std::fs;
use std::hint::spin_loop;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::thread;
use std::time::{Duration, Instant};

use cases::identity::{expect, must};
use cases::landlock::{errno, path, sys_close, tree, Rules, O_PATH, READ_FILE};
use cases::raw::{at, call, text, Sys, CWD};

const READERS: u64 = 3;
const TIME: Duration = Duration::from_secs(1);

/// The last round that began, and the last whose directory has moved.
static BEGUN: AtomicU64 = AtomicU64::new(0);
static MOVED: AtomicU64 = AtomicU64::new(0);
/// How many rounds the readers finished a half of.
static OPENED: AtomicU64 = AtomicU64::new(0);
static TRIED: AtomicU64 = AtomicU64::new(0);
/// How many files they read where no rule is.
static STALE: AtomicU64 = AtomicU64::new(0);

fn reach(counter: &AtomicU64, value: u64) {
    while counter.load(SeqCst) < value {
        spin_loop();
    }
}

/// Opens `a/d` until it has left `a`, then reads through the last it got.
fn reader() {
    Rules::files(READ_FILE).beneath("a", READ_FILE).enforce();
    let (dir, file) = (text(&path("a/d")), text("file"));
    for round in 1..=u64::MAX {
        reach(&BEGUN, round);
        let mut last = None;
        for _ in 0..50 {
            let Ok(fd) = call(Sys::openat, [CWD, at(&dir), O_PATH]) else {
                break;
            };
            if let Some(old) = last.replace(fd) {
                sys_close(old);
            }
        }
        OPENED.fetch_add(1, SeqCst);
        reach(&MOVED, round);
        if let Some(dir) = last {
            if let Ok(fd) = call(Sys::openat, [dir, at(&file), 0]) {
                STALE.fetch_add(1, SeqCst);
                sys_close(fd);
            }
            sys_close(dir);
        }
        TRIED.fetch_add(1, SeqCst);
    }
}

fn main() {
    tree(&["a/d/file", "b/"]);
    for _ in 0..READERS {
        thread::spawn(reader);
    }
    let (inside, outside) = (path("a/d"), path("b/d"));
    let start = Instant::now();
    for round in 1..=u64::MAX {
        BEGUN.store(round, SeqCst);
        // The move meets the readers at another point each round.
        for _ in 0..round % 64 * 20 {
            spin_loop();
        }
        must(errno(fs::rename(&inside, &outside)), "move it out");
        reach(&OPENED, READERS * round);
        MOVED.store(round, SeqCst);
        reach(&TRIED, READERS * round);
        must(errno(fs::rename(&outside, &inside)), "move it back");
        if start.elapsed() > TIME {
            break;
        }
    }
    expect(STALE.load(SeqCst), 0, "files read where no rule is");
}
