//! Names that one thread looks up or removes while another makes them, and
//! a directory's parent after the directory moved: what a directory is said
//! to hold is what it holds, and what it does not hold takes no memory.

use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;

use cases::fail;
use cases::handles::{path_of, Handle};
use cases::identity::{expect, must};

const DIR: &str = "/name-races";
const ROUNDS: u32 = 4000;

/// Runs all of `jobs` for each round, at the same moment, then `check`.
fn race(jobs: &[&(dyn Fn(u32) + Sync)], check: impl Fn(u32)) {
    let (begun, done) = (AtomicU32::new(0), AtomicU32::new(0));
    thread::scope(|scope| {
        for job in jobs {
            let (begun, done) = (&begun, &done);
            scope.spawn(move || {
                for round in 0..ROUNDS {
                    while begun.load(Ordering::Acquire) <= round {
                        thread::yield_now();
                    }
                    job(round);
                    done.fetch_add(1, Ordering::AcqRel);
                }
            });
        }
        for round in 0..ROUNDS {
            begun.store(round + 1, Ordering::Release);
            while done.load(Ordering::Acquire) < (round + 1) * jobs.len() as u32 {
                thread::yield_now();
            }
            check(round);
        }
    });
}

fn name(round: u32) -> String {
    format!("{DIR}/{round}")
}

fn made_while_looked_up() {
    let look = |round| drop(fs::metadata(name(round)));
    let make = |round| drop(must(File::create_new(name(round)), "create"));
    // More than there are CPUs, so that some stop halfway.
    race(
        &[&look, &look, &look, &look, &look, &look, &make],
        |round| {
            must(fs::metadata(name(round)), "stat of a file that was made");
            must(fs::remove_file(name(round)), "remove");
        },
    );
}

fn removed_while_made() {
    let make = |round| {
        let mut options = OpenOptions::new();
        let options = options.write(true).create(true).truncate(false);
        must(options.open(name(round)), "open");
    };
    let remove = |round| loop {
        match fs::remove_file(name(round)) {
            Ok(()) => return,
            Err(err) if err.kind() == ErrorKind::NotFound => thread::yield_now(),
            Err(err) => fail(format!("remove: {err}")),
        }
    };
    race(&[&make, &remove], |round| {
        match fs::metadata(name(round)).map_err(|err| err.kind()) {
            Err(ErrorKind::NotFound) => {}
            other => fail(format!("stat of a file that was removed: {other:?}")),
        }
    });
}

/// A handle finds a directory where it is, not where it was.
fn moved() {
    let root = must(File::open("/"), "open the root");
    for dir in ["from", "to", "from/dir"] {
        must(fs::create_dir(format!("{DIR}/{dir}")), "mkdir");
    }
    let (from, to) = (format!("{DIR}/from/dir"), format!("{DIR}/to/dir"));
    let (handle, _) = must(Handle::of(&from, 0), "the handle");
    for path in [&from, &to, &from] {
        let file = must(handle.open(&root), &format!("open {path} by its handle"));
        expect(path_of(&file), path.clone(), "the path");
        drop(file);
        let other = if path == &from { &to } else { &from };
        must(fs::rename(path, other), "rename");
    }
}

/// Names that nothing has fill no memory, however many are asked for.
fn missing() {
    const MANY: u64 = 200_000;
    let free = || {
        let text = must(fs::read_to_string("/proc/meminfo"), "meminfo");
        let line = text.lines().find_map(|line| line.strip_prefix("MemFree:"));
        let kib = line.and_then(|line| line.split_whitespace().next()?.parse::<u64>().ok());
        kib.unwrap_or_else(|| fail("no MemFree")) / 1024
    };
    let before = free();
    let pad = "x".repeat(200);
    for at in 0..MANY {
        if fs::metadata(format!("{DIR}/{at}{pad}")).is_ok() {
            fail("a file that nobody made");
        }
    }
    must(fs::write("/proc/sys/vm/drop_caches", "3"), "drop caches");
    let kept = before.saturating_sub(free());
    if kept > 40 {
        fail(format!("{MANY} names that nothing has keep {kept} MiB"));
    }
}

fn main() {
    must(fs::create_dir(DIR), "mkdir");
    moved();
    missing();
    made_while_looked_up();
    removed_while_made();
    must(fs::remove_dir_all(DIR), "remove the directory");
}
