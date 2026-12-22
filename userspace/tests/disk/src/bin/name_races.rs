//! Names that one thread looks up or removes while another makes them, a
//! directory that goes while it gets names, a directory's parent after the
//! directory moved, and attributes that change while they are read: what a
//! directory or a file is said to hold is what it holds, and what it does
//! not hold takes no memory.

use std::env::set_current_dir;
use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::handles::{path_of, Handle};
use cases::identity::{expect, must};
use cases::namespaces::{mount, umount, MS_BIND};
use cases::raw::{at, call, text, Sys, CWD};

const DIR: &str = "/name-races";
/// How often each race is run, and how long at most.
const ROUNDS: u32 = 4000;
const LONGEST: Duration = Duration::from_millis(400);
const RENAME_EXCHANGE: u64 = 2;
const EINVAL: i32 = 22;
const ENODATA: i32 = 61;

/// Runs all of `jobs` for each round, at the same moment, then `check`.
fn race(jobs: &[&(dyn Fn(u32) + Sync)], check: impl Fn(u32)) {
    // The rounds begun, `OVER` after the last, and the jobs done.
    const OVER: u32 = u32::MAX;
    let (begun, done) = (AtomicU32::new(0), AtomicU32::new(0));
    let end = Instant::now() + LONGEST;
    thread::scope(|scope| {
        for job in jobs {
            let (begun, done) = (&begun, &done);
            scope.spawn(move || {
                for round in 0..ROUNDS {
                    while begun.load(Ordering::Acquire) <= round {
                        thread::yield_now();
                    }
                    if begun.load(Ordering::Acquire) == OVER {
                        return;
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
            if Instant::now() > end {
                begun.store(OVER, Ordering::Release);
                break;
            }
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

/// What is made in a directory or moved there while the directory goes is
/// either in it, so that it stays, or finds no directory.
fn into_what_goes() {
    let dir = format!("{DIR}/goes");
    let others = [format!("{DIR}/other"), format!("{dir}/other")];
    must(File::create_new(&others[0]), "create the other file");
    must(fs::create_dir(&dir), "mkdir");
    let allowed = |what: &str, result: std::io::Result<()>| {
        let kinds = [ErrorKind::NotFound, ErrorKind::DirectoryNotEmpty];
        if let Err(err) = result {
            if !kinds.contains(&err.kind()) {
                fail(format!("{what}: {err}"));
            }
        }
    };
    let remove = |_| allowed("rmdir", fs::remove_dir(&dir));
    let make = |_| allowed("create", File::create(format!("{dir}/file")).map(drop));
    let rename = |_| allowed("rename", fs::rename(&others[0], &others[1]));
    race(&[&remove, &make, &rename], |_| {
        allowed("rename back", fs::rename(&others[1], &others[0]));
        allowed("remove", fs::remove_file(format!("{dir}/file")));
        match fs::create_dir(&dir) {
            Err(err) if err.kind() != ErrorKind::AlreadyExists => fail(format!("mkdir: {err}")),
            _ => {}
        }
    });
}

/// An attribute is read as it was written, whatever is written meanwhile.
fn attributes() {
    let paths = ["a", "b"].map(|file| text(&format!("{DIR}/attributes-{file}")));
    let name = text("user.value");
    // Too large for the inode, so that each has a block.
    let values = [[1u8; 2000], [2u8; 2000]];
    for path in &paths {
        must(File::create_new(path.to_str().unwrap()), "create");
    }
    let write = |round: u32| {
        // One file takes the block that the other leaves.
        let (from, to) = (round as usize % 2, (round as usize + 1) % 2);
        let remove = [at(&paths[from]), at(&name)];
        let _ = call(Sys::removexattr, remove);
        let value = &values[to];
        let set = [at(&paths[to]), at(&name), value.as_ptr() as u64, 2000, 0];
        must(call(Sys::setxattr, set), "setxattr");
    };
    let read = |round: u32| {
        for file in [round as usize % 2, (round as usize + 1) % 2] {
            let mut value = [0u8; 2000];
            let get = [at(&paths[file]), at(&name), value.as_mut_ptr() as u64, 2000];
            match call(Sys::getxattr, get) {
                Ok(2000) if value == values[file] => {}
                Err(ENODATA) => {}
                other => fail(format!("the value of {file}: {other:?}, {}", value[0])),
            }
        }
    };
    race(&[&write, &read, &read, &read], |_| {});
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
    // Linux frees what it drops a moment later.
    let end = Instant::now() + Duration::from_secs(2);
    loop {
        must(fs::write("/proc/sys/vm/drop_caches", "3"), "drop caches");
        let kept = before.saturating_sub(free());
        if kept <= 40 {
            return;
        }
        if Instant::now() > end {
            fail(format!("{MANY} names that nothing has keep {kept} MiB"));
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// A directory that moved through another mount of the disk takes none that
/// is above it now, though the caller got to it by its old name.
fn moved_elsewhere() {
    const OTHER: &str = "/tmp/name-races";
    must(fs::create_dir(OTHER), "a mount point");
    let (disk, kind) = disk::root();
    must(mount(&disk, OTHER, &kind, 0), "the disk again");
    for dir in ["top", "top/deep", "dir"] {
        must(fs::create_dir(format!("{DIR}/{dir}")), dir);
    }
    must(set_current_dir(format!("{DIR}/dir")), "chdir");
    let there = |name: &str| format!("{OTHER}{DIR}/{name}");
    must(
        fs::rename(there("dir"), there("top/deep/dir")),
        "a move in the other mount",
    );
    let moved = fs::rename(format!("{DIR}/top"), "top").map_err(|err| err.raw_os_error());
    expect(moved, Err(Some(EINVAL)), "a directory below itself");
    must(fs::metadata(format!("{DIR}/top/deep/dir")), "where it is");
    must(set_current_dir("/"), "chdir to the root");
    must(umount(OTHER, 0), "umount");
    must(fs::remove_dir(OTHER), "remove the mount point");
}

/// Directories trade places, one above moves, and one leaves the part of the
/// disk that another mount shows: none takes what is above it after that.
fn moved_with_others() {
    const PART: &str = "/tmp/name-races";
    let here = |name: &str| format!("{DIR}/{name}");
    let below_itself = |from: &str, to: &str| {
        let moved = fs::rename(here(from), here(to)).map_err(|err| err.raw_os_error());
        expect(moved, Err(Some(EINVAL)), "a directory below itself");
    };
    let moves = |from: &str, to: &str| must(fs::rename(here(from), here(to)), from);
    for dir in ["one/in/low", "two/in/low", "far"] {
        must(fs::create_dir_all(here(dir)), dir);
    }
    // Where each directory is has been looked at once.
    for dir in ["one/in/low", "two/in/low"] {
        moves("far", &format!("{dir}/far"));
        moves(&format!("{dir}/far"), "far");
    }

    // `two/in` is the old `one`, with `in/low` in it.
    let (one, two) = (text(&here("one")), text(&here("two/in")));
    let args = [CWD, at(&one), CWD, at(&two), RENAME_EXCHANGE];
    must(call(Sys::renameat2, args), "an exchange");
    below_itself("two", "two/in/in/low/new");
    moves("two", "one/low/two");
    below_itself("one", "one/low/two/in/in/low/new");

    // All of it goes along with the one at the top.
    moves("one", "far/one");
    below_itself("far", "far/one/low/two/in/in/low/new");

    must(fs::create_dir(PART), "a mount point");
    must(mount(&here("far/one/low"), PART, "", MS_BIND), "a part");
    must(set_current_dir(format!("{PART}/two/in/in")), "chdir");
    moves("far/one/low/two/in", "out");
    moves("far", "out/in/low/far");
    below_itself("out", "out/in/low/far/one/low/two/new");
    must(set_current_dir("/"), "chdir to the root");
    must(umount(PART, 0), "umount");
    must(fs::remove_dir(PART), "remove the mount point");
    must(fs::remove_dir_all(here("out")), "remove the directories");
}

fn main() {
    must(fs::create_dir(DIR), "mkdir");
    moved();
    missing();
    made_while_looked_up();
    removed_while_made();
    into_what_goes();
    attributes();
    moved_elsewhere();
    moved_with_others();
    must(fs::remove_dir_all(DIR), "remove the directory");
}
