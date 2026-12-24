//! The `orders` workload of the replay tests: changes that a filesystem has
//! to bring to the disk in an order of their own. Four threads, or one on
//! Linux, each in a directory of its own and one that they share, make files
//! durable through the page cache or `O_DIRECT | O_DSYNC`, write over them,
//! append to them, rename others over them, link them, move them and remove
//! them, some while they are open. On Epitaph each also appends to a file
//! that it never syncs.
//!
//! The log has a mark for what each file may be after a power cut:
//! `synced:<path>:<state>` for the one thing it is from there on, and before
//! a change `may:<path>:<state>` for what it may be as well. A state is the
//! hash and the length of the contents, `gone`, `any` for a file with any
//! contents, or `grows:<seed>` for one that may be missing or end anywhere,
//! but has no byte that was not written.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::thread;

use cases::fail;
use disk::device::{Aligned, O_DIRECT};
use disk::fnv64;
use disk::log::mark;
use disk::written::{must, Rng, PAGE};

pub const GONE: &str = "gone";
pub const ANY: &str = "any";
pub const GROWS: &str = "grows:";

const THREADS: usize = 4;
/// What all threads do together.
const STEPS: usize = 600;
/// How many files a thread keeps, and how many removed ones it has open.
const FILES: usize = 24;
const HELD: usize = 6;
/// The longest a file that grows gets.
const GROWN: usize = 600_000;
const O_DSYNC: i32 = 0o10000;

extern "C" {
    fn sync_file_range(fd: i32, offset: i64, len: i64, flags: u32) -> i32;
}

/// The state of a file that has `data`.
pub fn state(data: &[u8]) -> String {
    format!("{:016x}:{}", fnv64(data), data.len())
}

/// The first `len` bytes of the file that grows from `seed`.
pub fn grown(seed: u64, len: usize) -> Vec<u8> {
    Rng(seed).bytes(len)
}

/// Runs the workload in `root`, which `disk` logs. On Linux one thread does
/// all, and leaves out the file that is never synced: it may have zeros there
/// that nobody wrote.
pub fn run(root: &str, disk: &str, seed: u64, is_linux: bool) {
    let threads = if is_linux { 1 } else { THREADS };
    let shared = format!("{root}/shared");
    must(fs::create_dir(&shared), "creating a directory");
    thread::scope(|scope| {
        for n in 0..threads {
            let dir = format!("{root}/o{n}");
            must(fs::create_dir(&dir), "creating a directory");
            sync_dir(root);
            let mut changes = Changes {
                disk,
                dir,
                shared: shared.clone(),
                rng: Rng(seed << 8 | n as u64),
                files: Vec::new(),
                held: Vec::new(),
                growing: None,
                names: 0,
            };
            scope.spawn(move || {
                for _ in 0..STEPS / threads {
                    changes.step(!is_linux);
                }
            });
        }
    });
}

fn sync_dir(dir: &str) {
    let synced = File::open(dir).and_then(|dir| dir.sync_all());
    must(synced, &format!("fsync of {dir}"));
}

fn parent(path: &str) -> &str {
    &path[..path.rfind('/').expect("an absolute path")]
}

/// Has the kernel write out all of `file`, which makes nothing durable.
fn write_out(file: &File) {
    /// Wait before, write and wait after.
    const ALL: u32 = 7;
    // SAFETY: a plain call on an open descriptor.
    if unsafe { sync_file_range(file.as_raw_fd(), 0, 0, ALL) } != 0 {
        let error = std::io::Error::last_os_error();
        fail(format!("sync_file_range: {error}"));
    }
}

/// A durable file and its names.
struct Durable {
    names: Vec<String>,
    data: Vec<u8>,
}

/// What one thread does, and has.
struct Changes<'a> {
    disk: &'a str,
    dir: String,
    shared: String,
    rng: Rng,
    files: Vec<Durable>,
    held: Vec<File>,
    /// The file that is never synced, its seed and its length.
    growing: Option<(File, u64, usize)>,
    names: usize,
}

impl Changes<'_> {
    fn step(&mut self, grows: bool) {
        match self.rng.below(12) {
            _ if self.files.len() > FILES => self.remove(),
            0..=2 => self.make(),
            _ if self.files.is_empty() => self.make(),
            3 => self.overwrite(),
            4 => self.append(),
            5 | 6 => self.replace(),
            7 => self.link(),
            8 => self.shift(),
            9 => self.remove(),
            _ if grows => self.grow(),
            _ => self.make(),
        }
    }

    fn synced(&self, path: &str, state: &str) {
        mark(self.disk, &format!("synced:{path}:{state}"));
    }

    fn may(&self, path: &str, state: &str) {
        mark(self.disk, &format!("may:{path}:{state}"));
    }

    fn name(&mut self, dir: &str) -> String {
        self.names += 1;
        let own = self.dir.rsplit('/').next().unwrap_or_default();
        format!("{dir}/{own}-{}", self.names)
    }

    /// A new file with contents that are durable.
    fn written(&mut self) -> (String, Vec<u8>) {
        let dir = self.dir.clone();
        let path = self.name(&dir);
        let mut file = must(File::create(&path), "creating a file");
        let len = match self.rng.below(3) {
            0 => 1 + self.rng.below(200),
            1 => 1 + self.rng.below(40_000),
            _ => PAGE * (1 + self.rng.below(8)),
        };
        let data = self.rng.bytes(len);
        if len.is_multiple_of(PAGE) {
            self.write_through(&path, &data, 0);
            return (path, data);
        }
        must(file.write_all(&data), "writing a file");
        if self.rng.below(2) == 0 {
            write_out(&file);
        }
        must(file.sync_all(), "fsync of a file");
        (path, data)
    }

    fn write_through(&self, path: &str, data: &[u8], at: usize) {
        let mut options = OpenOptions::new();
        options.write(true).custom_flags(O_DIRECT | O_DSYNC);
        let file = must(options.open(path), "opening for direct writes");
        must(
            file.write_all_at(&Aligned::from(data), at as u64),
            "a durable direct write",
        );
    }

    fn make(&mut self) {
        let (path, data) = self.written();
        sync_dir(&self.dir);
        self.synced(&path, &state(&data));
        self.files.push(Durable {
            names: vec![path],
            data,
        });
    }

    /// Changes the contents of a file with `change`, which makes them durable.
    fn change(&mut self, change: impl FnOnce(&mut Self, &str, &mut Vec<u8>)) {
        let pick = self.rng.below(self.files.len());
        let mut file = self.files.swap_remove(pick);
        for name in &file.names {
            self.may(name, ANY);
        }
        change(self, &file.names[0], &mut file.data);
        let state = state(&file.data);
        for name in &file.names {
            self.synced(name, &state);
        }
        self.files.push(file);
    }

    fn overwrite(&mut self) {
        self.change(|changes, path, data| {
            let pages = data.len() / PAGE;
            if pages == 0 {
                return;
            }
            let from = changes.rng.below(pages);
            let len = 1 + changes.rng.below(pages - from);
            let new = changes.rng.bytes(len * PAGE);
            changes.write_through(path, &new, from * PAGE);
            data[from * PAGE..(from + len) * PAGE].copy_from_slice(&new);
        });
    }

    fn append(&mut self) {
        self.change(|changes, path, data| {
            let len = 1 + changes.rng.below(20_000);
            let new = changes.rng.bytes(len);
            let file = OpenOptions::new().append(true).open(path);
            let mut file = must(file, "opening for appends");
            must(file.write_all(&new), "appending");
            must(file.sync_data(), "fdatasync of a file");
            data.extend_from_slice(&new);
        });
    }

    /// Takes one name of a file, which stays if it has others. Some files are
    /// opened first, and stay open for a while when the name is gone.
    fn take_name(&mut self) -> String {
        let pick = self.rng.below(self.files.len());
        let names = &mut self.files[pick].names;
        let name = names.swap_remove(self.rng.below(names.len()));
        if names.is_empty() {
            self.files.swap_remove(pick);
        }
        if self.rng.below(2) == 0 {
            self.held.push(must(File::open(&name), "opening a file"));
        }
        if self.held.len() > HELD {
            self.held.swap_remove(self.rng.below(HELD));
        }
        name
    }

    /// Renames a durable file over another.
    fn replace(&mut self) {
        let (path, data) = self.written();
        let name = self.take_name();
        let state = state(&data);
        self.may(&name, &state);
        must(fs::rename(&path, &name), "renaming over a file");
        sync_dir(parent(&name));
        self.synced(&name, &state);
        self.files.push(Durable {
            names: vec![name],
            data,
        });
    }

    fn link(&mut self) {
        let dir = [&self.dir, &self.shared][self.rng.below(2)].clone();
        let new = self.name(&dir);
        let pick = self.rng.below(self.files.len());
        must(
            fs::hard_link(&self.files[pick].names[0], &new),
            "linking a file",
        );
        sync_dir(&dir);
        self.synced(&new, &state(&self.files[pick].data));
        self.files[pick].names.push(new);
    }

    /// Moves a name to the shared directory or back.
    fn shift(&mut self) {
        let pick = self.rng.below(self.files.len());
        let old = self.files[pick].names[0].clone();
        let dir = match parent(&old) == self.shared {
            true => self.dir.clone(),
            false => self.shared.clone(),
        };
        let new = self.name(&dir);
        let state = state(&self.files[pick].data);
        self.may(&old, GONE);
        self.may(&new, &state);
        must(fs::rename(&old, &new), "moving a file");
        sync_dir(&dir);
        sync_dir(parent(&old));
        self.synced(&new, &state);
        self.synced(&old, GONE);
        self.files[pick].names[0] = new;
    }

    fn remove(&mut self) {
        let name = self.take_name();
        self.may(&name, GONE);
        must(fs::remove_file(&name), "removing a file");
        sync_dir(parent(&name));
        self.synced(&name, GONE);
    }

    /// Appends to the file that is never synced. The kernel writes out what
    /// it has, so that others' commits have its new length.
    fn grow(&mut self) {
        let (mut file, seed, len) = self.growing.take().unwrap_or_else(|| {
            let dir = self.dir.clone();
            let path = self.name(&dir);
            let seed = self.rng.word();
            self.synced(&path, &format!("{GROWS}{seed}"));
            (must(File::create(&path), "creating a file"), seed, 0)
        });
        let more = 1 + self.rng.below(60_000);
        let data = grown(seed, len + more);
        must(file.write_all(&data[len..]), "appending");
        if self.rng.below(4) > 0 {
            write_out(&file);
        }
        if data.len() < GROWN {
            self.growing = Some((file, seed, data.len()));
        }
    }
}
