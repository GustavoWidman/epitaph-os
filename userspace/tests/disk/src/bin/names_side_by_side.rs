//! Threads that change names of one filesystem in different directories: the
//! names of one file, while it is open; those of a directory that others list;
//! hundreds at a time with a small journal; and on a disk that has room for a
//! few of them or none.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Barrier;
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::{expect, must};
use cases::raw::{at, call, text, Sys, EINVAL, ENOSPC};

const IMAGE: &str = "/names-side-by-side.img";
const ROOT: &str = "/names-side-by-side";
const THREADS: usize = 4;
const BLOCK: usize = 4096;

fn run(tool: &str, args: &[&str]) {
    let status = Command::new(format!("/nix/profile/disk/{tool}"))
        .args(args)
        .status();
    if !must(status, tool).success() {
        fail(format!("{tool} {args:?} failed"));
    }
}

/// Runs `test` on a new filesystem of `mib` MiB, which has to be whole after
/// it. Its journal has 1024 blocks, the fewest there are.
fn on_disk(mib: u64, test: impl FnOnce()) {
    let image = must(File::create(IMAGE), "the image");
    must(image.set_len(mib << 20), "the image's size");
    drop(image);
    let args = "-q -F -b 4096 -m 0 -J size=4";
    let args: Vec<&str> = args.split(' ').chain([IMAGE]).collect();
    run("mkfs.ext4", &args);
    run("mount", &["-t", "ext4", "-o", "loop", IMAGE, ROOT]);
    test();
    run("umount", &[ROOT]);
    run("e2fsck", &["-fn", IMAGE]);
    must(fs::remove_file(IMAGE), "remove the image");
}

fn free_blocks() -> u64 {
    let mut counts = [0u64; 32];
    let root = text(ROOT);
    let args = [at(&root), counts.as_mut_ptr() as u64];
    must(call(Sys::statfs, args), "statfs");
    counts[3]
}

/// [`free_blocks`] once those that were freed are.
fn free_after_commit() -> u64 {
    let root = must(File::open(ROOT), "open the root");
    must(root.sync_all(), "fsync of the root");
    free_blocks()
}

/// Threads that each have a directory take the names of one file away, half of
/// them with a rename over the name. The file has as many links as it has
/// names, and its contents for as long as it is open.
fn names_of_one_file() {
    const NAMES: usize = 8;
    const ROUNDS: usize = 60;
    let all = (THREADS * NAMES) as u64;
    let contents: Vec<u8> = (0..20 * BLOCK).map(|at| (at / 7) as u8).collect();
    let dir = |thread: usize| format!("{ROOT}/links-{thread}");
    for thread in 0..THREADS {
        must(fs::create_dir(dir(thread)), "mkdir");
    }
    let mut free = None;
    for _ in 0..ROUNDS {
        let first = format!("{ROOT}/first");
        must(fs::write(&first, &contents), "write");
        for thread in 0..THREADS {
            for name in 0..NAMES {
                let name = format!("{}/name-{name}", dir(thread));
                must(fs::hard_link(&first, name), "link");
            }
        }
        must(fs::remove_file(&first), "remove the first name");
        let file = must(File::open(format!("{}/name-0", dir(0))), "open");
        let (begun, over) = (AtomicU64::new(0), AtomicU64::new(0));
        let begin = Barrier::new(THREADS);
        thread::scope(|scope| {
            for thread in 0..THREADS {
                let (file, begun, over, begin) = (&file, &begun, &over, &begin);
                scope.spawn(move || {
                    begin.wait();
                    for name in 0..NAMES {
                        let path = format!("{}/name-{name}", dir(thread));
                        let other = format!("{}/other", dir(thread));
                        if name % 2 == 0 {
                            must(File::create_new(&other), "create");
                        }
                        begun.fetch_add(1, Ordering::SeqCst);
                        match name % 2 {
                            0 => must(fs::rename(&other, &path), "rename over a name"),
                            _ => must(fs::remove_file(&path), "remove a name"),
                        }
                        over.fetch_add(1, Ordering::SeqCst);
                        let most = all - over.load(Ordering::SeqCst);
                        let links = must(file.metadata(), "fstat").nlink();
                        let least = all - begun.load(Ordering::SeqCst);
                        if !(least..=most).contains(&links) {
                            fail(format!("{links} links, not {least} to {most}"));
                        }
                    }
                    for name in (0..NAMES).step_by(2) {
                        let path = format!("{}/name-{name}", dir(thread));
                        must(fs::remove_file(path), "remove what took its place");
                    }
                });
            }
        });
        expect(must(file.metadata(), "fstat").nlink(), 0, "its links");
        let mut read = vec![0; contents.len()];
        must(file.read_exact_at(&mut read, 0), "read without a name");
        if read != contents {
            fail("a file without a name lost its contents");
        }
        drop(file);
        // The first round makes the directories as large as they get.
        let is_free = free_after_commit();
        let before = *free.get_or_insert(is_free);
        let end = Instant::now() + Duration::from_secs(10);
        while free_after_commit() != before {
            if Instant::now() > end {
                fail(format!("{} blocks are free, not {before}", free_blocks()));
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
}

/// Lists a directory while others add and remove names, for which it gets its
/// index and more levels of it. What stays is there in each listing, and
/// once nothing changes any more no name is there twice.
fn listed_beside_changes() {
    const STAY: usize = 200;
    const LISTINGS: usize = 60;
    const LONG: usize = 200;
    let dir = format!("{ROOT}/listed");
    must(fs::create_dir(&dir), "mkdir");
    let stays = |number: usize| format!("stays-{number}");
    let listing = || -> Vec<String> {
        must(fs::read_dir(&dir), "opening the directory")
            .map(|entry| {
                let name = must(entry, "listing the directory").file_name();
                name.into_string().expect("a name of ASCII")
            })
            .collect()
    };
    let over = AtomicBool::new(false);
    thread::scope(|scope| {
        for thread in 0..THREADS / 2 {
            let (dir, over) = (&dir, &over);
            scope.spawn(move || {
                let name = |number: usize| {
                    let name = format!("goes-{thread}-{number}-");
                    format!("{dir}/{name:x<LONG$}")
                };
                let mut number = 0;
                while !over.load(Ordering::Relaxed) {
                    must(File::create_new(name(number)), "create");
                    // It grows for a while, and then has as many as it has.
                    if number >= 1000 {
                        must(fs::remove_file(name(number - 1000)), "remove");
                    }
                    number += 1;
                }
            });
        }
        for number in 0..STAY {
            must(
                File::create_new(format!("{dir}/{}", stays(number))),
                "create",
            );
        }
        for _ in 0..LISTINGS {
            let seen = BTreeSet::from_iter(listing());
            for number in 0..STAY {
                if !seen.contains(&stays(number)) {
                    fail(format!("{} is not there", stays(number)));
                }
            }
        }
        over.store(true, Ordering::Relaxed);
    });
    let names = listing();
    let different = BTreeSet::from_iter(&names).len();
    expect(names.len(), different, "names that are there once");
    must(fs::remove_dir_all(&dir), "remove the directory");
}

/// Hundreds of threads change names in a directory each, more than there is
/// room for in a transaction at once.
fn in_a_small_journal() {
    const MANY: usize = 600;
    const ROUNDS: usize = 4;
    let begin = Barrier::new(MANY);
    thread::scope(|scope| {
        for number in 0..MANY {
            let begin = &begin;
            let change = move || {
                let dir = format!("{ROOT}/many-{number}");
                begin.wait();
                must(fs::create_dir(&dir), "mkdir");
                for _ in 0..ROUNDS {
                    let (file, moved) = (format!("{dir}/file"), format!("{dir}/below/file"));
                    must(File::create_new(&file), "create");
                    must(fs::create_dir(format!("{dir}/below")), "mkdir");
                    must(fs::rename(&file, &moved), "rename");
                    must(fs::hard_link(&moved, &file), "link");
                    must(fs::remove_file(&moved), "remove");
                    must(fs::remove_dir(format!("{dir}/below")), "rmdir");
                    must(fs::remove_file(&file), "remove");
                }
                must(fs::remove_dir(&dir), "rmdir");
            };
            let small = thread::Builder::new().stack_size(64 << 10);
            must(small.spawn_scoped(scope, change), "starting a thread");
        }
    });
}

/// Whether a call found room. It has to have worked otherwise.
fn found_room<T>(result: io::Result<T>, what: &str) -> bool {
    match result {
        Err(err) if err.kind() == ErrorKind::StorageFull => false,
        result => {
            must(result, what);
            true
        }
    }
}

/// Fills the disk until `left` blocks are free, or as few as it lets go.
fn fill(filler: &File, left: u64) {
    let fd = filler.as_raw_fd() as u64;
    let (mut len, mut piece) = (0, free_after_commit() * BLOCK as u64);
    while piece >= BLOCK as u64 {
        let more = free_blocks().saturating_sub(left) * BLOCK as u64;
        piece = piece.min(more);
        match call(Sys::fallocate, [fd, 0, len, piece]) {
            Ok(_) => len += piece,
            Err(ENOSPC | EINVAL) => piece = piece / 2 / BLOCK as u64 * BLOCK as u64,
            Err(err) => fail(format!("fallocate: error {err}")),
        }
    }
    // Directories take the last blocks, which a file may not get.
    let mut number = 0;
    while free_blocks() > left
        && found_room(fs::create_dir(format!("{ROOT}/fill/{number}")), "mkdir")
    {
        number += 1;
    }
}

/// Threads make names and remove them, with `left` blocks free, while another
/// writes a file. What was written reaches the disk, and everybody finds room
/// if there `is_enough` of it.
fn on_a_full_disk(left: u64, is_enough: bool) {
    const NAMES: usize = 40;
    let filler = format!("{ROOT}/filler");
    let file = must(File::create_new(&filler), "create");
    must(fs::create_dir(format!("{ROOT}/fill")), "mkdir");
    let dir = |thread: usize| format!("{ROOT}/full-{thread}");
    for thread in 0..THREADS {
        must(fs::create_dir(dir(thread)), "mkdir");
    }
    let written = must(File::create_new(format!("{ROOT}/written")), "create");
    fill(&file, left);
    let over = AtomicBool::new(false);
    let failed = AtomicU64::new(0);
    let count = |has_room: bool| {
        failed.fetch_add(u64::from(!has_room), Ordering::Relaxed);
        has_room
    };
    thread::scope(|scope| {
        let changers: Vec<_> = (0..THREADS)
            .map(|thread| {
                let count = &count;
                scope.spawn(move || {
                    for number in 0..NAMES {
                        let name = format!("{}/{number:0>200}", dir(thread));
                        if count(found_room(File::create_new(&name), "create")) {
                            must(fs::remove_file(&name), "remove");
                        }
                        if count(found_room(fs::create_dir(&name), "mkdir")) {
                            must(fs::remove_dir(&name), "rmdir");
                        }
                    }
                })
            })
            .collect();
        scope.spawn(|| {
            let mut block = 0;
            while !over.load(Ordering::Relaxed) {
                let wrote = written.write_at(&[1; BLOCK], block % 8 * BLOCK as u64);
                found_room(wrote, "write");
                must(written.sync_all(), "fsync of what was written");
                if block % 8 == 7 {
                    must(written.set_len(0), "truncate");
                }
                block += 1;
            }
        });
        for changer in changers {
            if changer.join().is_err() {
                fail("a thread that changes names ended early");
            }
        }
        over.store(true, Ordering::Relaxed);
    });
    let failed = failed.into_inner();
    if is_enough && failed != 0 {
        fail(format!(
            "{failed} names found no room beside {left} free blocks"
        ));
    }
    must(fs::remove_dir_all(format!("{ROOT}/fill")), "remove");
    for path in [filler, format!("{ROOT}/written")] {
        must(fs::remove_file(path), "remove");
    }
    for thread in 0..THREADS {
        must(fs::remove_dir(dir(thread)), "rmdir");
    }
    // It takes changes as before.
    let after = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(format!("{ROOT}/after"));
    must(must(after, "create").sync_all(), "fsync");
    must(fs::remove_file(format!("{ROOT}/after")), "remove");
}

fn main() {
    must(fs::create_dir(ROOT), "mkdir");
    on_disk(64, || {
        names_of_one_file();
        listed_beside_changes();
        in_a_small_journal();
    });
    on_disk(24, || {
        for left in [0, 1, 3, 8, 20, 40] {
            on_a_full_disk(left, false);
        }
        // Many more than all at once may need, with what is kept for extents.
        on_a_full_disk(1000, true);
    });
    must(fs::remove_dir(ROOT), "rmdir");
}
