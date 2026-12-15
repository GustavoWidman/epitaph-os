//! The guest side of xtask's crash tests. On a disk without `/crash` it
//! writes there until xtask kills the machine, one of three workloads the
//! second argument names. `mixed` makes new files, overwrites, appends,
//! truncates, renames and removals, some of them made durable with `fsync`
//! of the file and its directory, or written through an `O_SYNC` or
//! `O_DSYNC` descriptor to a file whose name is already durable. `journal`
//! makes batches of small files, renames, mode changes and removals across
//! many directories, each batch made durable by `fsync` of one of its files
//! and the directories it touched, or by `syncfs`, so commits pile up in
//! the log until it fills and is checkpointed. `datasync` rewrites files in
//! place and appends to them, through the page cache or `O_DIRECT`, with
//! `fdatasync` after each change. After each durable change it prints
//! `crash: synced <path> <hash> <size>` on the console, and it never
//! touches that file again. On a disk that has `/crash`, after the crash,
//! it prints `crash: file <path> <hash> <size>` for every file there and
//! writes one more, so xtask can check that every synced file survived
//! and that the replayed filesystem takes changes.
//!
//! The hash is the 64-bit FNV-1a of the contents in hex; the first
//! argument seeds what it writes, and the third names the kernel it runs
//! on, `epitaph` or `linux`.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{FileExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::time::{Duration, Instant};

use disk::device::{Aligned, O_DIRECT};
use disk::fnv64;
use disk::written::{must, Rng, PAGE};

const ROOT: &str = "/crash";
const DIRS: usize = 4;
/// The directories of the `journal` workload.
const JOURNAL_DIRS: usize = 32;
const O_DSYNC: i32 = 0o10000;
const O_SYNC: i32 = 0o4010000;
/// More than a file can keep in an inode of the test disk.
const INLINE: usize = 256;
/// How long it writes before it stops on its own.
const WRITING: Duration = Duration::from_secs(8);

extern "C" {
    fn syncfs(fd: i32) -> i32;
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
    if workload == "journal" {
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
    sync_dir(ROOT);
    sync_dir("/");
    say(console, "crash: ready");
    match workload {
        "mixed" => mixed(rng, console, kernel == "linux"),
        "journal" => journal(rng, console),
        "datasync" => datasync(rng, console),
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
    while start.elapsed() < WRITING {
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

fn walk(dir: &str, console: &mut File) {
    let mut entries: Vec<_> = must(fs::read_dir(dir), &format!("listing {dir}"))
        .map(|entry| must(entry, &format!("listing {dir}")))
        .collect();
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = format!("{dir}/{}", entry.file_name().to_string_lossy());
        if must(entry.file_type(), "stat").is_dir() {
            walk(&path, console);
        } else {
            let data = must(fs::read(&path), &format!("reading {path}"));
            say(
                console,
                &format!("crash: file {path} {:016x} {}", fnv64(&data), data.len()),
            );
        }
    }
}

fn check(console: &mut File) {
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
    say(console, "crash: checked");
}

fn main() {
    let seed = std::env::args()
        .nth(1)
        .and_then(|seed| seed.parse().ok())
        .unwrap_or(1);
    let workload = std::env::args().nth(2).unwrap_or_else(|| "mixed".into());
    let kernel = std::env::args().nth(3).unwrap_or_else(|| "epitaph".into());
    let mut console = console();
    if fs::metadata(format!("{ROOT}/started")).is_ok() {
        check(&mut console);
    } else {
        write(
            &mut Rng(0x6372_6173_6800 + seed),
            &mut console,
            &workload,
            &kernel,
        );
    }
}
