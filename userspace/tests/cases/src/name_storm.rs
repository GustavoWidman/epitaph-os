//! Threads that make, link, remove and move names in the same directories,
//! while they move the directories too.
//!
//! Every call reaches its directories by descriptors, so a move of one does
//! not change what the call means. Some names belong to one thread, which
//! knows what each call has to return and what is left in the end. The
//! threads fight over the others, of which the numbers have to add up.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, Metadata};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::fail;
use crate::identity::{expect, must};
use crate::raw::{at, call, text, Sys, EEXIST, EINVAL, EISDIR, ENOENT, ENOTDIR, ENOTEMPTY, EPERM};

const THREADS: usize = 4;
const LONG: Duration = Duration::from_millis(400);
/// The directories the names are in, the top one among them.
const DIRS: usize = 5;
/// The names a thread has to itself in each directory, and those that all
/// fight over.
const OWN: usize = 3;
const FOUGHT: usize = 2;

const O_WRONLY: u64 = 1;
const O_CREAT: u64 = 0o100;
const O_EXCL: u64 = 0o200;
const O_PATH: u64 = 0o10_000_000;
const AT_REMOVEDIR: u64 = 0x200;
const RENAME_NOREPLACE: u64 = 1;
const RENAME_EXCHANGE: u64 = 2;

type Outcome<T = ()> = Result<T, String>;

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        ((self.0 >> 32) % n as u64) as usize
    }

    fn flags(&mut self) -> u64 {
        [0, RENAME_NOREPLACE, RENAME_EXCHANGE][self.below(3)]
    }
}

/// A name in one of the directories.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Place {
    dir: usize,
    name: usize,
}

/// A file a thread made for itself.
struct Mine {
    ino: u64,
    number: u64,
    links: u64,
}

/// What became of the names that all fight over.
#[derive(Default)]
struct Tally {
    made: usize,
    removed: usize,
    /// Moves that may have replaced a name, or left both to one file.
    moved: usize,
}

struct Worker<'a> {
    id: usize,
    rng: Rng,
    dirs: &'a [File],
    files: Vec<Mine>,
    own: BTreeMap<Place, usize>,
    tally: Tally,
    /// How many files it made. Each holds its number.
    made: u64,
}

fn own_name(id: usize, name: usize) -> String {
    format!("own-{id}-{name}")
}

/// Fails unless a call whose result nobody can know succeeded or failed
/// with one of `errors`. Returns whether it succeeded.
fn one_of(result: Result<u64, i32>, errors: &[i32], what: &str) -> Outcome<bool> {
    match result {
        Ok(_) => Ok(true),
        Err(err) if errors.contains(&err) => Ok(false),
        Err(err) => Err(format!("{what}: error {err}")),
    }
}

impl Worker<'_> {
    fn place(&mut self, names: usize) -> Place {
        Place {
            dir: self.rng.below(DIRS),
            name: self.rng.below(names),
        }
    }

    fn at(&self, dir: usize) -> u64 {
        self.dirs[dir].as_raw_fd() as u64
    }

    fn create(&mut self, dir: usize, name: &str) -> Result<File, i32> {
        let flags = O_CREAT | O_EXCL | O_WRONLY;
        let made = call(Sys::openat, [self.at(dir), at(&text(name)), flags, 0o600])?;
        // SAFETY: the descriptor is new and nobody else's.
        let mut file = unsafe { File::from_raw_fd(made as i32) };
        self.made += 1;
        let number = self.number();
        must(file.write_all(&number.to_le_bytes()), "a write");
        Ok(file)
    }

    /// That of the file made last.
    fn number(&self) -> u64 {
        (self.id as u64) << 32 | self.made
    }

    fn mkdir(&self, dir: usize, name: &str) -> Result<u64, i32> {
        call(Sys::mkdirat, [self.at(dir), at(&text(name)), 0o700])
    }

    fn unlink(&self, dir: usize, name: &str, flags: u64) -> Result<u64, i32> {
        call(Sys::unlinkat, [self.at(dir), at(&text(name)), flags])
    }

    fn link(&self, from: (usize, &str), to: (usize, &str)) -> Result<u64, i32> {
        let (old, new) = (text(from.1), text(to.1));
        let args = [self.at(from.0), at(&old), self.at(to.0), at(&new), 0];
        call(Sys::linkat, args)
    }

    fn rename(&self, from: (usize, &str), to: (usize, &str), flags: u64) -> Result<u64, i32> {
        let (old, new) = (text(from.1), text(to.1));
        let args = [self.at(from.0), at(&old), self.at(to.0), at(&new), flags];
        call(Sys::renameat2, args)
    }

    /// Changes or looks at names of its own, whose outcome is certain.
    fn own_step(&mut self) -> Outcome {
        let (from, to) = (self.place(OWN), self.place(OWN));
        let (old, new) = (own_name(self.id, from.name), own_name(self.id, to.name));
        let (source, target) = (self.own.get(&from).copied(), self.own.get(&to).copied());
        let (what, got, want) = match self.rng.below(9) {
            0..=2 => {
                let got = self.create(from.dir, &old).map(|file| {
                    let made = must(file.metadata(), "fstat");
                    self.files.push(Mine {
                        ino: made.ino(),
                        number: self.number(),
                        links: 1,
                    });
                });
                let want = match source {
                    Some(_) => Err(EEXIST),
                    None => Ok(()),
                };
                if got.is_ok() {
                    self.own.insert(from, self.files.len() - 1);
                }
                ("create", got, want)
            }
            3 => {
                let got = self.link((from.dir, &old), (to.dir, &new)).map(drop);
                let want = match (source, target) {
                    (None, _) => Err(ENOENT),
                    (_, Some(_)) => Err(EEXIST),
                    (Some(file), None) => {
                        self.files[file].links += 1;
                        self.own.insert(to, file);
                        Ok(())
                    }
                };
                ("link", got, want)
            }
            4 | 5 => {
                let got = self.unlink(from.dir, &old, 0).map(drop);
                let want = match self.own.remove(&from) {
                    None => Err(ENOENT),
                    Some(file) => {
                        self.files[file].links -= 1;
                        Ok(())
                    }
                };
                ("unlink", got, want)
            }
            6 | 7 => {
                let flags = self.rng.flags();
                let got = self.rename((from.dir, &old), (to.dir, &new), flags);
                let want = match (source, target) {
                    (None, _) => Err(ENOENT),
                    (_, Some(_)) if flags == RENAME_NOREPLACE => Err(EEXIST),
                    (_, None) if flags == RENAME_EXCHANGE => Err(ENOENT),
                    // Two names of one file stay.
                    (source, target) if source == target => Ok(()),
                    (Some(source), target) => {
                        self.own.remove(&from);
                        self.own.insert(to, source);
                        if let Some(target) = target {
                            if flags == RENAME_EXCHANGE {
                                self.own.insert(from, target);
                            } else {
                                self.files[target].links -= 1;
                            }
                        }
                        Ok(())
                    }
                };
                ("rename", got.map(drop), want)
            }
            _ => {
                let name = text(&old);
                let args = [self.at(from.dir), at(&name), O_PATH, 0];
                let got = call(Sys::openat, args).map(|found| {
                    // SAFETY: the descriptor is new and nobody else's.
                    let file = unsafe { File::from_raw_fd(found as i32) };
                    let meta = must(file.metadata(), "fstat");
                    (meta.ino(), meta.nlink())
                });
                let want = source.map(|file| (self.files[file].ino, self.files[file].links));
                if got != want.ok_or(ENOENT) {
                    let what = format!("the file {old}: got {got:?}, want {want:?}");
                    return Err(what);
                }
                return Ok(());
            }
        };
        if got != want {
            let places = format!("{old} in {}, {new} in {}", from.dir, to.dir);
            return Err(format!("{what} of {places}: got {got:?}, want {want:?}"));
        }
        Ok(())
    }

    /// Changes names that the others change too.
    fn fought_step(&mut self) -> Outcome {
        let (from, to) = (self.place(FOUGHT), self.place(FOUGHT));
        let [old, new] = [from, to].map(|place| format!("fought-{}", place.name));
        match self.rng.below(8) {
            0 | 1 => {
                let made = self.create(from.dir, &old).map(|_| 0);
                self.tally.made += usize::from(one_of(made, &[EEXIST], "create")?);
            }
            2 => {
                let made = self.mkdir(from.dir, &old);
                self.tally.made += usize::from(one_of(made, &[EEXIST], "mkdir")?);
            }
            3 => {
                let made = self.link((from.dir, &old), (to.dir, &new));
                let errors = [ENOENT, EEXIST, EPERM];
                self.tally.made += usize::from(one_of(made, &errors, "link")?);
            }
            4 => {
                let gone = self.unlink(from.dir, &old, 0);
                let errors = [ENOENT, EISDIR];
                self.tally.removed += usize::from(one_of(gone, &errors, "unlink")?);
            }
            5 => {
                let gone = self.unlink(from.dir, &old, AT_REMOVEDIR);
                let errors = [ENOENT, ENOTDIR];
                self.tally.removed += usize::from(one_of(gone, &errors, "rmdir")?);
            }
            _ => {
                let flags = self.rng.flags();
                let moved = self.rename((from.dir, &old), (to.dir, &new), flags);
                let errors: &[i32] = match flags {
                    RENAME_NOREPLACE => &[ENOENT, EEXIST],
                    RENAME_EXCHANGE => &[ENOENT],
                    _ => &[ENOENT, EISDIR, ENOTDIR],
                };
                let moved = one_of(moved, errors, "rename")?;
                self.tally.moved += usize::from(moved && flags == 0);
            }
        }
        Ok(())
    }

    /// Moves one of the directories, or has two trade places.
    fn move_dir(&mut self) -> Outcome {
        let (from, to) = (self.rng.below(DIRS), self.rng.below(DIRS));
        let old = 1 + self.rng.below(DIRS - 1);
        let flags = self.rng.flags();
        let new = match flags {
            RENAME_EXCHANGE => 1 + self.rng.below(DIRS - 1),
            _ => old,
        };
        let names = [old, new].map(|dir| format!("dir-{dir}"));
        let moved = self.rename((from, &names[0]), (to, &names[1]), flags);
        let errors = [ENOENT, EEXIST, EINVAL, ENOTEMPTY];
        one_of(moved, &errors, "rename of a directory").map(drop)
    }

    /// Lists a directory: each name of its own is there once, whatever the
    /// others do meanwhile.
    fn list(&mut self) -> Outcome {
        let dir = self.rng.below(DIRS);
        let here = text(".");
        let args = [self.at(dir), at(&here), 0, 0];
        let open = call(Sys::openat, args).map_err(|err| format!("open to list: error {err}"))?;
        // SAFETY: the descriptor is new and nobody else's.
        let file = unsafe { File::from_raw_fd(open as i32) };
        let prefix = own_name(self.id, 0);
        let prefix = prefix.trim_end_matches('0').as_bytes();
        let mut names = Vec::new();
        // Room for a few names only, so that a list takes several calls.
        let mut buf = [0u8; 256];
        loop {
            let args = [file.as_raw_fd() as u64, buf.as_mut_ptr() as u64, 256];
            let len = call(Sys::getdents64, args).map_err(|err| format!("list: error {err}"))?;
            if len == 0 {
                break;
            }
            let mut records = &buf[..len as usize];
            while !records.is_empty() {
                let (record, rest) =
                    records.split_at(usize::from(u16::from_le_bytes([records[16], records[17]])));
                let name = record[19..].split(|&byte| byte == 0).next().unwrap();
                if let Some(name) = name.strip_prefix(prefix) {
                    names.push(usize::from(name[0] - b'0'));
                }
                records = rest;
            }
        }
        names.sort_unstable();
        let own = self.own.keys().filter(|place| place.dir == dir);
        let want: Vec<usize> = own.map(|place| place.name).collect();
        if names != want {
            return Err(format!(
                "its own names in {dir}: got {names:?}, want {want:?}"
            ));
        }
        Ok(())
    }

    fn run(mut self, over: &AtomicBool) -> Outcome<Self> {
        while !over.load(Ordering::Relaxed) {
            match self.rng.below(20) {
                0..=8 => self.own_step(),
                9..=17 => self.fought_step(),
                18 => self.move_dir(),
                _ => self.list(),
            }
            .map_err(|err| format!("thread {}: {err}", self.id))?;
        }
        Ok(self)
    }
}

/// What a walk through the whole tree finds.
#[derive(Default)]
struct Found {
    /// The inode and the number of each file by its path's last two parts:
    /// the inode of the directory and the name.
    files: BTreeMap<(u64, String), (u64, u64)>,
    /// How many names each inode of a file has, and its count of links.
    links: BTreeMap<u64, (u64, u64)>,
    dirs: BTreeSet<u64>,
    fought: usize,
}

impl Found {
    fn walk(&mut self, path: &str, dir: &Metadata, counts_dirs: bool) {
        expect(self.dirs.insert(dir.ino()), true, "a directory seen once");
        let mut below = 0;
        for entry in must(fs::read_dir(path), path) {
            let name = must(entry, path).file_name().into_string().unwrap();
            let path = format!("{path}/{name}");
            let meta = must(fs::symlink_metadata(&path), &path);
            self.fought += usize::from(name.starts_with("fought"));
            if meta.is_dir() {
                below += 1;
                let above = must(fs::metadata(format!("{path}/..")), "stat of ..");
                expect(above.ino(), dir.ino(), &format!("the parent of {path}"));
                self.walk(&path, &meta, counts_dirs);
                continue;
            }
            let mut number = [0; 8];
            let mut file = must(File::open(&path), &path);
            must(file.read_exact(&mut number), &path);
            let number = u64::from_le_bytes(number);
            self.links.entry(meta.ino()).or_insert((0, meta.nlink())).0 += 1;
            let twice = self.files.insert((dir.ino(), name), (meta.ino(), number));
            expect(twice, None, &format!("{path} listed twice"));
        }
        if counts_dirs {
            expect(dir.nlink(), 2 + below, &format!("the links of {path}"));
        }
    }
}

/// The free inodes of the filesystem `path` is on.
fn free_inodes(path: &str) -> u64 {
    let mut counts = [0u64; 32];
    let path = text(path);
    let args = [at(&path), counts.as_mut_ptr() as u64];
    must(call(Sys::statfs, args), "statfs");
    counts[6]
}

fn check(top: &str, dirs: &[File], workers: &[Worker], counts_dirs: bool) {
    let mut found = Found::default();
    found.walk(top, &must(fs::metadata(top), top), counts_dirs);
    let inos: Vec<u64> = dirs
        .iter()
        .map(|dir| must(dir.metadata(), "fstat").ino())
        .collect();
    for ino in &inos {
        expect(found.dirs.contains(ino), true, "a directory in the tree");
    }
    for (ino, (names, links)) in &found.links {
        expect(*links, *names, &format!("the links of file {ino}"));
    }

    // Every name of a thread is one it knows, with the file it made.
    for worker in workers {
        for (place, &file) in &worker.own {
            let name = own_name(worker.id, place.name);
            let what = format!("{name} in {}", place.dir);
            let file = &worker.files[file];
            let got = found.files.remove(&(inos[place.dir], name));
            expect(got, Some((file.ino, file.number)), &what);
        }
    }
    let mut numbers = BTreeMap::new();
    for ((_, name), (ino, number)) in &found.files {
        expect(name.starts_with("fought"), true, &format!("{name} is left"));
        let (id, made) = ((number >> 32) as usize, number & 0xffff_ffff);
        let known = workers
            .get(id)
            .is_some_and(|by| (1..=by.made).contains(&made));
        expect(known, true, &format!("the number {number:#x} of {name}"));
        let one = *numbers.entry(number).or_insert(ino);
        expect(one, ino, &format!("the file with the number {number:#x}"));
    }

    let sum = |of: fn(&Tally) -> usize| workers.iter().map(|worker| of(&worker.tally)).sum();
    let [made, removed, moved]: [usize; 3] = [
        sum(|all| all.made),
        sum(|all| all.removed),
        sum(|all| all.moved),
    ];
    // What is missing was replaced.
    let there = found.fought;
    if there + removed > made || there + removed + moved < made {
        fail(format!(
            "{there} names of {made} made, {removed} removed and {moved} moved"
        ));
    }
}

/// Runs the threads in a new directory `top`. `beside` runs along with them
/// until the flag it gets is set.
pub fn run(top: &str, beside: impl Fn(&AtomicBool) + Sync) {
    // SAFETY: a plain call.
    let settle = || unsafe { sync() };
    settle();
    let parent = match top.rsplit_once('/') {
        Some((parent, _)) if !parent.is_empty() => parent,
        _ => "/",
    };
    let free = free_inodes(parent);
    must(fs::create_dir(top), top);
    let mut dirs = vec![must(File::open(top), top)];
    for dir in 1..DIRS {
        let path = format!("{top}/dir-{dir}");
        must(fs::create_dir(&path), &path);
        dirs.push(must(File::open(&path), &path));
    }
    // Some filesystems say 1 for every directory.
    let counts_dirs = must(fs::metadata(top), top).nlink() == 1 + DIRS as u64;

    let over = AtomicBool::new(false);
    let workers: Vec<Outcome<Worker>> = thread::scope(|scope| {
        let threads: Vec<_> = (0..THREADS)
            .map(|id| {
                let worker = Worker {
                    id,
                    rng: Rng((id as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15)),
                    dirs: &dirs,
                    files: Vec::new(),
                    own: BTreeMap::new(),
                    tally: Tally::default(),
                    made: 0,
                };
                scope.spawn(|| worker.run(&over))
            })
            .collect();
        scope.spawn(|| beside(&over));
        let end = Instant::now() + LONG;
        while Instant::now() < end && !threads.iter().any(|thread| thread.is_finished()) {
            thread::sleep(Duration::from_millis(5));
        }
        over.store(true, Ordering::Relaxed);
        threads
            .into_iter()
            .map(|thread| thread.join().unwrap_or(Err("a thread panicked".into())))
            .collect()
    });
    let workers: Vec<Worker> = workers.into_iter().map(|one| must(one, top)).collect();
    check(top, &dirs, &workers, counts_dirs);

    drop(workers);
    drop(dirs);
    must(fs::remove_dir_all(top), "removing the tree");
    let end = Instant::now() + Duration::from_secs(2);
    loop {
        settle();
        let left = free.saturating_sub(free_inodes(parent));
        if left == 0 {
            return;
        }
        if Instant::now() > end {
            fail(format!("{left} inodes of {top} are never freed"));
        }
        thread::sleep(Duration::from_millis(20));
    }
}

extern "C" {
    fn sync();
}
