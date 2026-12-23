//! The guest side of xtask's crash tests. On a disk without `/crash` it
//! writes there until xtask kills the machine, one of the workloads the
//! second argument names. `mixed` makes new files, overwrites, appends,
//! truncates, renames and removals, some of them made durable with `fsync`
//! of the file and its directory, or written through an `O_SYNC` or
//! `O_DSYNC` descriptor to a file whose name is already durable. `journal`
//! makes batches of small files, renames, mode changes and removals across
//! many directories, each batch made durable by `fsync` of one of its files
//! and the directories it touched, or by `syncfs`, so commits pile up in
//! the log until it fills and is checkpointed. `names` has threads change
//! the names of their own directories and of a shared one at the same time.
//! `datasync` rewrites files in
//! place and appends to them, through the page cache or `O_DIRECT`, with
//! `fdatasync` after each change. `copy_up` changes files of the lower
//! layer of overlays, each of which is copied to the upper layer first.
//! `trim` is `mixed` while a thread discards the free blocks with `FITRIM`.
//! `large` appends to files that are several times what the kernel writes
//! back at once, some made durable with `fsync` or `syncfs`. Of the others,
//! and of one that a thread appends to all along on Epitaph, the crash may
//! leave any length, but no byte below it that was not written.
//! After each durable change it prints
//! `crash: synced <path> <hash> <size>` on the console, and it never
//! touches that file again. On a disk that has `/crash`, after the crash,
//! it prints `crash: file <path> <hash> <size>` for every file there and
//! writes one more, so xtask can check that every synced file survived
//! and that the replayed filesystem takes changes. It mounts every overlay
//! again first, where each file must be whole: the one of the lower layer
//! or the changed copy, under one of its names.
//!
//! The hash is the 64-bit FNV-1a of the contents in hex; the first
//! argument seeds what it writes, and the third names the kernel it runs
//! on, `epitaph` or `linux`.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{chown, FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::thread;
use std::time::{Duration, Instant};

use cases::namespaces::umount;
use cases::overlays;
use disk::device::{Aligned, O_DIRECT};
use disk::fnv64;
use disk::written::{must, Rng, PAGE};

const ROOT: &str = "/crash";
/// The file that the `loop` and `luks` workloads have their filesystem in.
const IMAGE: &str = "/crash.img";
const KEY: &str = "/crash.key";
const MAPPED: &str = "/dev/mapper/crash";
const DIRS: usize = 4;
/// The directories of the `journal` workload.
const JOURNAL_DIRS: usize = 32;
const O_DSYNC: i32 = 0o10000;
const O_SYNC: i32 = 0o4010000;
/// More than a file can keep in an inode of the test disk.
const INLINE: usize = 256;
/// How long it writes before it stops on its own.
const WRITING: Duration = Duration::from_secs(8);
/// How much the `mixed` workload writes in a millisecond at most. The disk has
/// room for 1 GiB, which a fast machine fills in two seconds.
const PACE: usize = 96 << 10;
/// The same of the `large` workload, whose files the checker reads whole.
const LARGE_PACE: usize = 48 << 10;
/// What `large` files are called, before their number.
const LARGE: &str = "/crash/large";
/// The number of the one that a thread appends to.
const APPENDED: usize = 1 << 20;

extern "C" {
    fn syncfs(fd: i32) -> i32;
    fn ioctl(fd: i32, request: std::ffi::c_ulong, ...) -> i32;
}

fn console() -> File {
    OpenOptions::new()
        .write(true)
        .open("/dev/console")
        .unwrap_or_else(|err| cases::fail(format!("cannot open the console: {err}")))
}

fn say(console: &mut File, line: &str) {
    let _ = console.write_all(format!("{line}\n").as_bytes());
}

fn sync_dir(dir: &str) {
    must(
        File::open(dir).and_then(|dir| dir.sync_all()),
        &format!("fsync of {dir}"),
    );
}

/// Makes the new, empty file at `path` and its name durable.
fn synced_empty(path: &str) {
    must(
        File::open(path).and_then(|file| file.sync_all()),
        &format!("fsync of {path}"),
    );
    sync_dir(parent(path));
}

/// A file the run may still change: it was never synced.
struct Loose {
    path: String,
    data: Vec<u8>,
}

fn say_synced(console: &mut File, path: &str, data: &[u8]) {
    say(
        console,
        &format!("crash: synced {path} {:016x} {}", fnv64(data), data.len()),
    );
}

fn parent(path: &str) -> &str {
    &path[..path.rfind('/').expect("an absolute path")]
}

fn write(rng: &mut Rng, console: &mut File, workload: &str, kernel: &str) {
    for d in 0..DIRS {
        must(
            fs::create_dir_all(format!("{ROOT}/d{d}")),
            "creating a directory",
        );
    }
    if matches!(workload, "journal" | "names") {
        for d in 0..JOURNAL_DIRS {
            must(
                fs::create_dir(format!("{ROOT}/j{d}")),
                "creating a directory",
            );
        }
    }
    must(
        fs::write(format!("{ROOT}/started"), b"started"),
        "creating the marker",
    );
    for d in 0..DIRS {
        sync_dir(&format!("{ROOT}/d{d}"));
    }
    if workload == "copy_up" {
        make_lower();
    }
    sync_dir(ROOT);
    sync_dir("/");
    say(console, "crash: ready");
    match workload {
        "loop" | "luks" => loop_writes(rng, console),
        "mixed" => mixed(rng, console, kernel == "linux"),
        "trim" => {
            thread::spawn(trim_forever);
            mixed(rng, console, kernel == "linux");
        }
        "journal" => journal(rng, console),
        "names" => names(rng, console),
        "datasync" => datasync(rng, console),
        "copy_up" => copy_up(rng, console),
        "large" => {
            // Linux reads the size a moment after it sent the data.
            if kernel == "epitaph" {
                thread::spawn(append_forever);
            }
            large(rng, console);
        }
        other => cases::fail(format!("no crash workload {other}")),
    }
    say(console, "crash: done");
}

/// With `linux`, no file small enough for its inode grows by `truncate`.
/// Linux then moves the contents to a block that it logs as metadata, and
/// never revokes that copy: a checkpoint or a replay puts it over whatever
/// was synced to the block later, in this file or in the block's next one.
fn mixed(rng: &mut Rng, console: &mut File, linux: bool) {
    let synced = |console: &mut File, path: &str, data: &[u8]| {
        let file = must(File::open(path), "opening a written file");
        must(file.sync_all(), &format!("fsync of {path}"));
        sync_dir(parent(path));
        say_synced(console, path, data);
    };
    let mut loose: Vec<Loose> = Vec::new();
    let start = Instant::now();
    let mut n = 0;
    let mut written = 0;
    while start.elapsed() < WRITING {
        while written / PACE > start.elapsed().as_millis() as usize {
            thread::sleep(Duration::from_millis(1));
        }
        n += 1;
        let dir = format!("{ROOT}/d{}", rng.below(DIRS));
        match rng.below(10) {
            0..=4 => {
                let len = match rng.below(3) {
                    0 => rng.below(100),
                    1 => rng.below(20_000),
                    _ => rng.below(300_000),
                };
                let data = rng.bytes(len);
                written += len;
                let path = format!("{dir}/f{n}");
                match rng.below(4) {
                    0 => {
                        must(fs::write(&path, &data), &format!("writing {path}"));
                        synced(console, &path, &data);
                    }
                    1 => {
                        // The name is made durable first, empty; the
                        // descriptor then makes the data durable as each
                        // write returns, with no fsync after it.
                        must(File::create(&path), &format!("creating {path}"));
                        synced_empty(&path);
                        let flags = if rng.below(2) == 0 { O_SYNC } else { O_DSYNC };
                        let mut file = must(
                            OpenOptions::new()
                                .write(true)
                                .custom_flags(flags)
                                .open(&path),
                            &format!("opening {path}"),
                        );
                        must(file.write_all(&data), &format!("writing {path}"));
                        say_synced(console, &path, &data);
                    }
                    _ => {
                        must(fs::write(&path, &data), &format!("writing {path}"));
                        loose.push(Loose { path, data });
                    }
                }
            }
            5 if !loose.is_empty() => {
                let pick = rng.below(loose.len());
                let file = &mut loose[pick];
                let at = rng.below(file.data.len() + 1);
                let len = 1 + rng.below(30_000);
                let data = rng.bytes(len);
                written += len;
                let handle = must(OpenOptions::new().write(true).open(&file.path), "opening");
                must(handle.write_all_at(&data, at as u64), "overwriting");
                if file.data.len() < at + data.len() {
                    file.data.resize(at + data.len(), 0);
                }
                file.data[at..at + data.len()].copy_from_slice(&data);
            }
            6 if !loose.is_empty() => {
                let file = loose.swap_remove(rng.below(loose.len()));
                must(fs::remove_file(&file.path), "removing");
            }
            7 if !loose.is_empty() => {
                // Write, sync, rename into place and sync the directory: the
                // new name is durable with its contents.
                let file = loose.swap_remove(rng.below(loose.len()));
                let handle = must(File::open(&file.path), "opening");
                must(handle.sync_all(), "fsync before a rename");
                let to = format!("{dir}/r{n}");
                must(fs::rename(&file.path, &to), "renaming");
                sync_dir(&dir);
                sync_dir(&file.path[..file.path.rfind('/').expect("an absolute path")]);
                say_synced(console, &to, &file.data);
            }
            8 => {
                let path = format!("{dir}/big{n}");
                let data = rng.bytes(1 << 20);
                let handle = must(File::create(&path), "creating");
                for at in (0..4).map(|i| i * data.len()) {
                    must(handle.write_all_at(&data, at as u64), "appending");
                }
                written += 4 * data.len();
                let mut all = Vec::with_capacity(4 * data.len());
                for _ in 0..4 {
                    all.extend_from_slice(&data);
                }
                loose.push(Loose { path, data: all });
            }
            9 if !loose.is_empty() => {
                let pick = rng.below(loose.len());
                let file = &mut loose[pick];
                let len = rng.below(file.data.len() + 10_000);
                if linux && file.data.len() <= INLINE && len > file.data.len() {
                    continue;
                }
                let handle = must(OpenOptions::new().write(true).open(&file.path), "opening");
                must(handle.set_len(len as u64), "truncating");
                file.data.resize(len, 0);
            }
            _ => {}
        }
    }
}

/// The first `pages` pages of large file `n`.
fn large_data(n: usize, pages: usize) -> Vec<u8> {
    let mut rng = Rng((n as u64) << 32);
    rng.bytes(pages * PAGE)
}

fn large(rng: &mut Rng, console: &mut File) {
    let root = must(File::open(ROOT), "opening the root");
    let start = Instant::now();
    let mut written = 0;
    for n in 0.. {
        while written / LARGE_PACE > start.elapsed().as_millis() as usize {
            thread::sleep(Duration::from_millis(1));
        }
        if start.elapsed() >= WRITING {
            return;
        }
        let data = large_data(n, 3000 + rng.below(7000));
        written += data.len();
        let path = format!("{LARGE}{n}");
        let mut file = must(File::create(&path), "creating");
        for piece in data.chunks(1 << 20) {
            must(file.write_all(piece), "appending");
        }
        match rng.below(3) {
            0 => {
                must(file.sync_all(), "fsync of a large file");
                sync_dir(ROOT);
            }
            1 => {
                // SAFETY: a plain call on an open descriptor.
                if unsafe { syncfs(root.as_raw_fd()) } != 0 {
                    cases::fail("syncfs failed");
                }
            }
            _ => continue,
        }
        say_synced(console, &path, &data);
    }
}

/// Appends less than a page at a time, so that the last page changes while
/// the disk has it.
fn append_forever() {
    const STEP: usize = 500;
    let path = format!("{LARGE}{APPENDED}");
    let mut file = must(File::create(&path), "creating");
    for piece in large_data(APPENDED, 10_000).chunks(STEP) {
        must(file.write_all(piece), "appending");
        thread::sleep(Duration::from_micros(50));
    }
}

/// Every large file there is must hold what was written, as far as it goes.
fn check_large() {
    for entry in must(fs::read_dir(ROOT), "listing the root") {
        let path = must(entry, "listing the root").path();
        let path = path.to_str().expect("a plain name");
        let Some(n) = path.strip_prefix(LARGE).and_then(|n| n.parse().ok()) else {
            continue;
        };
        let found = must(fs::read(path), "reading a large file");
        let want = large_data(n, found.len().div_ceil(PAGE));
        let differs = found.iter().zip(&want).position(|(a, b)| a != b);
        if let Some(at) = differs {
            cases::fail(format!(
                "{path} of {} bytes holds what nobody wrote at {at}",
                found.len()
            ));
        }
    }
}

fn trim_forever() {
    const FITRIM: std::ffi::c_ulong = 0xc018_5879;
    let root = must(File::open(ROOT), "opening the root");
    loop {
        let mut range = [0, u64::MAX, 0];
        // SAFETY: the request takes three words.
        if unsafe { ioctl(root.as_raw_fd(), FITRIM, range.as_mut_ptr()) } != 0 {
            cases::fail(format!("FITRIM: {}", std::io::Error::last_os_error()));
        }
    }
}

/// Batches of metadata changes across [`JOURNAL_DIRS`] directories, each
/// batch made durable at its end.
fn journal(rng: &mut Rng, console: &mut File) {
    let dirs: Vec<String> = (0..JOURNAL_DIRS).map(|d| format!("{ROOT}/j{d}")).collect();
    let start = Instant::now();
    let mut n = 0;
    while start.elapsed() < WRITING {
        let mut batch: Vec<Loose> = Vec::new();
        let mut touched = std::collections::BTreeSet::new();
        for _ in 0..8 + rng.below(24) {
            n += 1;
            let dir = &dirs[rng.below(JOURNAL_DIRS)];
            touched.insert(dir.clone());
            match rng.below(8) {
                0 if !batch.is_empty() => {
                    let file = batch.swap_remove(rng.below(batch.len()));
                    must(fs::remove_file(&file.path), "removing");
                    touched.insert(parent(&file.path).to_string());
                }
                1 if !batch.is_empty() => {
                    let pick = rng.below(batch.len());
                    let to = format!("{dir}/r{n}");
                    must(fs::rename(&batch[pick].path, &to), "renaming");
                    touched.insert(parent(&batch[pick].path).to_string());
                    batch[pick].path = to;
                }
                2 if !batch.is_empty() => {
                    let file = &batch[rng.below(batch.len())];
                    let mode = 0o600 | rng.below(0o100) as u32;
                    must(
                        fs::set_permissions(&file.path, fs::Permissions::from_mode(mode)),
                        "changing the mode",
                    );
                }
                _ => {
                    // Small enough to stay in the inode, or a block or two.
                    let len = match rng.below(2) {
                        0 => rng.below(60),
                        _ => rng.below(6000),
                    };
                    let path = format!("{dir}/f{n}");
                    let data = rng.bytes(len);
                    must(fs::write(&path, &data), &format!("writing {path}"));
                    batch.push(Loose { path, data });
                }
            }
        }
        if batch.is_empty() {
            continue;
        }
        if rng.below(4) == 0 {
            let file = must(File::open(ROOT), "opening the root");
            // SAFETY: a plain call on an open descriptor.
            if unsafe { syncfs(file.as_raw_fd()) } != 0 {
                cases::fail("syncfs failed");
            }
            for file in &batch {
                say_synced(console, &file.path, &file.data);
            }
        } else {
            let file = batch.swap_remove(rng.below(batch.len()));
            must(
                File::open(&file.path).and_then(|handle| handle.sync_all()),
                &format!("fsync of {}", file.path),
            );
            for dir in &touched {
                sync_dir(dir);
            }
            say_synced(console, &file.path, &file.data);
            // The rest go in the next batch's transaction, which keeps the
            // listing after the crash short.
            for file in batch {
                must(fs::remove_file(&file.path), "removing");
            }
        }
    }
}

/// Threads that make, move and remove names at the same time, each in a
/// directory of its own and in one that all have. A file is reported once it
/// and its name are durable.
fn names(rng: &mut Rng, console: &File) {
    let shared = format!("{ROOT}/j0");
    let start = Instant::now();
    thread::scope(|scope| {
        for thread in 0..DIRS {
            let (mut rng, shared) = (Rng(rng.word() | 1), &shared);
            let mut console = must(console.try_clone(), "the console");
            scope.spawn(move || {
                let own = format!("{ROOT}/d{thread}");
                let mut loose: Vec<Loose> = Vec::new();
                let mut n = 0;
                while start.elapsed() < WRITING {
                    n += 1;
                    let dir = [&own, shared][rng.below(2)];
                    match rng.below(8) {
                        0 if !loose.is_empty() => {
                            let file = loose.swap_remove(rng.below(loose.len()));
                            must(fs::remove_file(&file.path), "removing");
                        }
                        1 | 2 if !loose.is_empty() => {
                            let pick = rng.below(loose.len());
                            let to = format!("{dir}/r{thread}-{n}");
                            must(fs::rename(&loose[pick].path, &to), "renaming");
                            loose[pick].path = to;
                        }
                        3 => {
                            // It grows below one directory and goes from the other.
                            let (from, to) = (format!("{own}/m{n}"), format!("{shared}/m{thread}"));
                            must(fs::create_dir(&from), "creating a directory");
                            must(File::create(format!("{from}/file")), "creating");
                            must(fs::rename(&from, &to), "renaming a directory");
                            must(fs::remove_file(format!("{to}/file")), "removing");
                            must(fs::remove_dir(&to), "removing a directory");
                        }
                        4 if !loose.is_empty() => {
                            let file = loose.swap_remove(rng.below(loose.len()));
                            let handle = must(File::open(&file.path), "opening");
                            must(handle.sync_all(), "fsync");
                            sync_dir(parent(&file.path));
                            say_synced(&mut console, &file.path, &file.data);
                        }
                        _ => {
                            let len = rng.below(3000);
                            let path = format!("{dir}/f{thread}-{n}");
                            let data = rng.bytes(len);
                            must(fs::write(&path, &data), &format!("writing {path}"));
                            loose.push(Loose { path, data });
                        }
                    }
                }
            });
        }
    });
}

/// Files whose names are durable first, then changed in place and at
/// their ends with `fdatasync` after each change, through the page cache
/// or `O_DIRECT` in whole pages. A file is reported once its last change
/// is durable.
fn datasync(rng: &mut Rng, console: &mut File) {
    let start = Instant::now();
    let mut n = 0;
    while start.elapsed() < WRITING {
        n += 1;
        let path = format!("{ROOT}/d{}/s{n}", rng.below(DIRS));
        must(File::create(&path), &format!("creating {path}"));
        synced_empty(&path);
        let direct = rng.below(3) == 0;
        let file = must(
            OpenOptions::new()
                .write(true)
                .custom_flags(if direct { O_DIRECT } else { 0 })
                .open(&path),
            &format!("opening {path}"),
        );
        let mut data: Vec<u8> = Vec::new();
        for _ in 0..2 + rng.below(6) {
            // Appends, overwrites, and writes past the end over a hole.
            let (at, len) = match rng.below(3) {
                0 => (data.len(), 1 + rng.below(16 * PAGE)),
                1 if !data.is_empty() => {
                    let at = rng.below(data.len());
                    (at, 1 + rng.below((data.len() - at).min(8 * PAGE)))
                }
                _ => (data.len() + rng.below(4 * PAGE), 1 + rng.below(4 * PAGE)),
            };
            let (at, len) = match direct {
                true => (at / PAGE * PAGE, len.div_ceil(PAGE) * PAGE),
                false => (at, len),
            };
            let bytes = Aligned::from(&rng.bytes(len));
            must(
                file.write_all_at(&bytes, at as u64),
                &format!("writing {path}"),
            );
            if data.len() < at + len {
                data.resize(at + len, 0);
            }
            data[at..at + len].copy_from_slice(&bytes);
            must(file.sync_data(), &format!("fdatasync of {path}"));
        }
        say_synced(console, &path, &data);
    }
}

/// How many files the lower layer of the `copy_up` workload has.
const LOWER: usize = 200;
/// Where its overlays are mounted.
const MERGED: &str = "/crash/merged";

/// What file `n` of the lower layer holds, and what is appended to it.
fn contents(n: usize) -> (Vec<u8>, Vec<u8>) {
    let mut rng = Rng(n as u64);
    let len = match n % 4 {
        0 => 200_000 + rng.below(300_000),
        1 => rng.below(100),
        _ => rng.below(30_000),
    };
    let more = 1 + rng.below(20_000);
    (rng.bytes(len), rng.bytes(more))
}

/// The lower layer, whose files are another user's, and on the disk.
fn make_lower() {
    must(fs::create_dir(MERGED), "creating a directory");
    must(
        fs::create_dir(format!("{ROOT}/low")),
        "creating a directory",
    );
    for n in 0..LOWER {
        let path = format!("{ROOT}/low/f{n}");
        must(fs::write(&path, contents(n).0), &format!("writing {path}"));
        let mode = fs::Permissions::from_mode(0o640);
        must(fs::set_permissions(&path, mode), "changing the mode");
        must(chown(&path, Some(7), Some(8)), "changing the owner");
        must(
            File::open(&path).and_then(|file| file.sync_all()),
            &format!("fsync of {path}"),
        );
    }
    sync_dir(&format!("{ROOT}/low"));
}

/// Mounts overlay `round`, whose upper layer is its own.
fn mount_round(round: usize) {
    let of = format!("{ROOT}/o{round}");
    let options = format!("lowerdir={ROOT}/low,upperdir={of}/upper,workdir={of}/work");
    if let Err(error) = overlays::mount(MERGED, &options) {
        cases::fail(format!(
            "mounting overlay {round} failed with error {error}"
        ));
    }
}

/// Goes through the files of one overlay after the other. A change gives
/// each another mode, more at its end, or another name.
fn copy_up(rng: &mut Rng, console: &mut File) {
    let start = Instant::now();
    for round in 0.. {
        for dir in ["upper", "work"] {
            let dir = format!("{ROOT}/o{round}/{dir}");
            must(fs::create_dir_all(&dir), &format!("creating {dir}"));
        }
        sync_dir(&format!("{ROOT}/o{round}"));
        sync_dir(ROOT);
        mount_round(round);
        let first = rng.below(LOWER);
        for n in (0..LOWER).map(|n| (first + n) % LOWER) {
            if start.elapsed() > WRITING {
                return;
            }
            let (mut name, (mut data, more)) = (format!("f{n}"), contents(n));
            let path = format!("{MERGED}/{name}");
            match rng.below(3) {
                0 => {
                    let mode = fs::Permissions::from_mode(0o600);
                    must(fs::set_permissions(&path, mode), "changing the mode");
                }
                1 => {
                    let file = OpenOptions::new().append(true).open(&path);
                    must(file.and_then(|mut file| file.write_all(&more)), "appending");
                    data.extend_from_slice(&more);
                }
                _ => {
                    name = format!("r{n}");
                    must(fs::rename(&path, format!("{MERGED}/{name}")), "renaming");
                }
            }
            if rng.below(4) == 0 {
                let path = format!("{MERGED}/{name}");
                must(
                    File::open(&path).and_then(|file| file.sync_all()),
                    &format!("fsync of {path}"),
                );
                sync_dir(MERGED);
                say_synced(console, &format!("{ROOT}/o{round}/upper/{name}"), &data);
            }
        }
        let _ = umount(MERGED, 0);
    }
}

/// Checks every file of every overlay there is after the crash.
fn check_copies() {
    let made = |round: &usize| fs::metadata(format!("{ROOT}/o{round}/work")).is_ok();
    for round in (0..).take_while(made) {
        mount_round(round);
        for n in 0..LOWER {
            let (old, more) = contents(n);
            let found = ["f", "r"].map(|name| fs::metadata(format!("{MERGED}/{name}{n}")));
            let (name, meta) = match found {
                [Ok(meta), Err(_)] => (format!("f{n}"), meta),
                [Err(_), Ok(meta)] => (format!("r{n}"), meta),
                _ => cases::fail(format!("file {n} of overlay {round} has not one name")),
            };
            let wrong = |what: &str| -> ! {
                cases::fail(format!("{name} of overlay {round} {what} after the crash"))
            };
            if (meta.uid(), meta.gid()) != (7, 8)
                || ![0o640, 0o600].contains(&(meta.mode() & 0o7777))
            {
                wrong("has another owner or mode");
            }
            let data = must(fs::read(format!("{MERGED}/{name}")), "reading a copy");
            let Some(rest) = data.strip_prefix(old.as_slice()) else {
                wrong("lost what it had");
            };
            if !more.starts_with(rest) {
                wrong("has something else at its end");
            }
        }
        if let Err(error) = umount(MERGED, 0) {
            cases::fail(format!(
                "unmounting overlay {round} failed with error {error}"
            ));
        }
    }
}

fn walk(dir: &str, console: &mut File) {
    let mut entries: Vec<_> = must(fs::read_dir(dir), &format!("listing {dir}"))
        .map(|entry| must(entry, &format!("listing {dir}")))
        .collect();
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = format!("{dir}/{}", entry.file_name().to_string_lossy());
        let kind = must(entry.file_type(), "stat");
        if kind.is_dir() {
            walk(&path, console);
        } else if kind.is_file() {
            let data = must(fs::read(&path), &format!("reading {path}"));
            say(
                console,
                &format!("crash: file {path} {:016x} {}", fnv64(&data), data.len()),
            );
        }
    }
}

fn check(console: &mut File, workload: &str) {
    if fs::metadata(format!("{ROOT}/low")).is_ok() {
        check_copies();
    }
    check_large();
    walk(ROOT, console);
    let path = format!("{ROOT}/after");
    must(
        fs::write(&path, b"the replayed filesystem takes changes"),
        "writing after the crash",
    );
    must(
        File::open(&path).and_then(|file| file.sync_all()),
        "fsync after the crash",
    );
    if workload == "loop" {
        run("umount", &[ROOT]);
        run("e2fsck", &["-fn", IMAGE]);
    }
    if workload == "luks" {
        run("umount", &[ROOT]);
        run("e2fsck", &["-fn", MAPPED]);
        run("cryptsetup", &["close", "crash"]);
    }
    say(console, "crash: checked");
}

/// Both boots mount the same file. Only the first makes a filesystem in
/// it. No sync of the outer filesystem follows the inner file's fsync.
fn loop_mount() {
    if is_new() {
        run("mkfs.ext4", &["-q", "-F", "-b", "4096", IMAGE]);
        sync_dir("/");
    }
    run("mount", &["-t", "ext4", "-o", "loop", IMAGE, ROOT]);
}

/// Makes the file and the mount point, unless they are there.
fn is_new() -> bool {
    if std::path::Path::new(IMAGE).exists() {
        return false;
    }
    must(fs::create_dir(ROOT), "creating the mount point");
    run("truncate", &["-s", "128M", IMAGE]);
    true
}

/// [`loop_mount`] with a LUKS volume in the file and the filesystem in that.
fn luks_mount() {
    let new = is_new();
    let _ = fs::create_dir("/run");
    must(fs::write(KEY, "crash"), "writing the key");
    let key = ["-q", "--key-file", KEY];
    if new {
        // Memory-hard functions would take most of the machine's.
        let quick = ["--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000"];
        run(
            "cryptsetup",
            &[&key[..], &quick, &["luksFormat", IMAGE]].concat(),
        );
    }
    run(
        "cryptsetup",
        &[&key[..], &["open", IMAGE, "crash"]].concat(),
    );
    if new {
        run("mkfs.ext4", &["-q", "-b", "4096", MAPPED]);
        sync_dir("/");
    }
    run("mount", &["-t", "ext4", MAPPED, ROOT]);
}

fn run(tool: &str, args: &[&str]) {
    let dir = if tool == "truncate" { "bin" } else { "disk" };
    let result = std::process::Command::new(format!("/nix/profile/{dir}/{tool}"))
        .args(args)
        .status();
    if !must(result, tool).success() {
        cases::fail(format!("{tool} failed"));
    }
}

/// Writes a page at a time, each to a file whose name is durable already.
fn loop_writes(rng: &mut Rng, console: &mut File) {
    let start = Instant::now();
    for index in 0..16_384 {
        let path = format!("{ROOT}/f{index}");
        let file = must(File::create(&path), "creating the file");
        synced_empty(&path);
        let data = rng.bytes(PAGE);
        must(file.write_all_at(&data, 0), "writing the page");
        must(file.sync_all(), "fsync on the inner filesystem");
        say_synced(console, &path, &data);
        if start.elapsed() >= WRITING {
            break;
        }
    }
}

fn main() {
    let seed = std::env::args()
        .nth(1)
        .and_then(|seed| seed.parse().ok())
        .unwrap_or(1);
    let workload = std::env::args().nth(2).unwrap_or_else(|| "mixed".into());
    let kernel = std::env::args().nth(3).unwrap_or_else(|| "epitaph".into());
    let mut console = console();
    match workload.as_str() {
        "loop" => loop_mount(),
        "luks" => luks_mount(),
        _ => {}
    }
    if fs::metadata(format!("{ROOT}/started")).is_ok() {
        check(&mut console, &workload);
    } else {
        write(
            &mut Rng(0x6372_6173_6800 + seed),
            &mut console,
            &workload,
            &kernel,
        );
    }
}
