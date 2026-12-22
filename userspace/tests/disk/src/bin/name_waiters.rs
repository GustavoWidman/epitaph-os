//! Hundreds of threads that change the names of one directory, so that most
//! of them wait for it: each gets its turn, and those that are killed as they
//! wait leave the directory to the others.

use std::fs::{self, File};
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::Command;
use std::sync::Barrier;
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::{expect, must};

const DIR: &str = "/name-waiters";
const THREADS: usize = 650;
/// How often each makes a name and removes it.
const ROUNDS: usize = 4;
/// How often such a program is killed, and how long it may take to go.
const KILLS: usize = 4;
const LONGEST: Duration = Duration::from_secs(20);
const SIGKILL: i32 = 9;

/// Runs `change` in many threads that begin at once.
fn all_at_once(change: impl Fn(&str) + Sync) {
    let begin = Barrier::new(THREADS);
    thread::scope(|scope| {
        for number in 0..THREADS {
            let (begin, change) = (&begin, &change);
            let run = move || {
                let path = format!("{DIR}/{number}");
                begin.wait();
                change(&path);
            };
            let small = thread::Builder::new().stack_size(64 << 10);
            must(small.spawn_scoped(scope, run), "starting a thread");
        }
    });
}

fn make_and_remove(path: &str) {
    must(File::create_new(path), "create");
    must(fs::remove_file(path), "remove");
}

/// What is left in the directory.
fn names() -> usize {
    must(fs::read_dir(DIR), "reading the directory").count()
}

/// Kills a program whose threads change names, and takes over what it left.
fn killed_as_they_wait() {
    let me = must(std::env::current_exe(), "finding this program");
    for round in 0..KILLS {
        let began = format!("{DIR}/began");
        let started = Command::new(&me).arg(&began).spawn();
        let mut child = must(started, "starting this program again");
        while !Path::new(&began).exists() {
            thread::sleep(Duration::from_millis(1));
        }
        thread::sleep(Duration::from_millis(50 + 7 * round as u64));
        must(child.kill(), "kill");
        let end = Instant::now() + LONGEST;
        let status = loop {
            if let Some(status) = must(child.try_wait(), "waiting for it") {
                break status;
            }
            if Instant::now() > end {
                fail("a killed program does not end");
            }
            thread::sleep(Duration::from_millis(1));
        };
        expect(status.signal(), Some(SIGKILL), "how it ended");
        for entry in must(fs::read_dir(DIR), "reading the directory") {
            let entry = must(entry, "reading a name");
            must(fs::remove_file(entry.path()), "removing what it left");
        }
        expect(names(), 0, "the names left");
    }
}

fn main() {
    if let Some(began) = std::env::args().nth(1) {
        all_at_once(|path| {
            if path.ends_with("/0") {
                must(File::create_new(&began), "saying that it began");
            }
            loop {
                make_and_remove(path);
            }
        });
    }
    must(fs::create_dir(DIR), "mkdir");
    all_at_once(|path| (0..ROUNDS).for_each(|_| make_and_remove(path)));
    expect(names(), 0, "the names left");
    killed_as_they_wait();
    all_at_once(make_and_remove);
    must(fs::remove_dir(DIR), "remove the directory");
}
