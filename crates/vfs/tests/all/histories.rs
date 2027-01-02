//! Threads change the names of a small tree at the same time. What the calls
//! returned and the tree they left have to be what the same calls do one
//! after another, in some order that keeps each call after those that ended
//! before it began.
//!
//! The calls reach directories and the files they link by descriptors, so
//! that each depends on the tree at one moment only: a walk of several names
//! may see a move between two of them, on Linux too.
//!
//! A directory may have two dentries, once somebody has moved it who has none,
//! as an overlay does in its layers.

use crate::common;

use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};

use abi::{AtFlags, OpenFlags, Stat, AT_FDCWD};
use common::*;
use vfs::{directories, Errno, FileType, RenameMode, Result, RENAME_EXCHANGE, RENAME_NOREPLACE};

const THREADS: usize = 3;
const CALLS: usize = 3;
const NAMES: [&str; 3] = ["a", "b", "c"];

/// The directories and files that are there from the start and that the
/// calls hold open. Directory 0 is the top of the tree.
const DIRS: usize = 4;
const FILES: usize = 2;
const HELD: usize = DIRS + FILES;
const NODES: usize = HELD + THREADS * CALLS;

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng((seed + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15))
    }

    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        ((self.0 >> 32) % n as u64) as usize
    }
}

/// A name in a directory that is held open.
#[derive(Clone, Copy, Debug)]
struct Place {
    dir: usize,
    name: usize,
    /// Which of the descriptors of the directory the call goes by.
    by: usize,
}

impl Place {
    fn any(rng: &mut Rng) -> Place {
        Place {
            dir: rng.below(DIRS),
            name: rng.below(NAMES.len()),
            by: rng.below(2),
        }
    }
}

/// A call. What it makes gets the number `node`.
#[derive(Clone, Copy, Debug)]
enum Call {
    Create { at: Place, node: usize },
    Mkdir { at: Place, node: usize },
    Link { file: usize, at: Place },
    Unlink(Place),
    Rmdir(Place),
    Rename { from: Place, to: Place, flags: u32 },
    Look(Place),
}

impl Call {
    fn any(rng: &mut Rng, node: usize) -> Call {
        let at = Place::any(rng);
        match rng.below(12) {
            0 | 1 => Call::Create { at, node },
            2 => Call::Mkdir { at, node },
            3 => Call::Link {
                file: DIRS + rng.below(FILES),
                at,
            },
            4 | 5 => Call::Unlink(at),
            6 => Call::Rmdir(at),
            7 => Call::Look(at),
            kind => Call::Rename {
                from: at,
                to: Place::any(rng),
                flags: match kind {
                    8 => RENAME_NOREPLACE,
                    9 => RENAME_EXCHANGE,
                    _ => 0,
                },
            },
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Node {
    is_dir: bool,
    entries: [Option<usize>; NAMES.len()],
    /// The directory a directory is in, or was in when it was removed: it
    /// still counts as within that one.
    above: Option<usize>,
    nlink: u32,
}

/// The tree as calls that run one after another leave it.
#[derive(Clone, Copy, PartialEq)]
struct Model([Node; NODES]);

impl fmt::Debug for Model {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        for (index, node) in self.0.iter().enumerate() {
            writeln!(f, "{index}: {node:?}")?;
        }
        Ok(())
    }
}

impl Model {
    /// A tree with everything that is held somewhere in it.
    fn any(rng: &mut Rng) -> Model {
        let mut model = Model([Node::default(); NODES]);
        model.0[0] = Node {
            is_dir: true,
            nlink: 2,
            ..Node::default()
        };
        for node in 1..HELD {
            loop {
                let at = Place {
                    dir: rng.below(node.min(DIRS)),
                    name: rng.below(NAMES.len()),
                    by: 0,
                };
                if model.make(at, node, node < DIRS).is_ok() {
                    break;
                }
            }
        }
        model
    }

    fn entry(&mut self, at: Place) -> &mut Option<usize> {
        &mut self.0[at.dir].entries[at.name]
    }

    fn find(&mut self, at: Place) -> Result<usize> {
        self.entry(at).ok_or(Errno::ENOENT)
    }

    fn put(&mut self, at: Place, node: usize) {
        *self.entry(at) = Some(node);
        if self.0[node].is_dir {
            self.0[node].above = Some(at.dir);
            self.0[at.dir].nlink += 1;
        }
    }

    fn take(&mut self, at: Place) -> Option<usize> {
        let node = self.entry(at).take()?;
        if self.0[node].is_dir {
            self.0[at.dir].nlink -= 1;
        }
        Some(node)
    }

    /// Fails for a directory that is removed, which takes no names.
    fn takes_names(&self, dir: usize) -> Result<()> {
        if self.0[dir].nlink == 0 {
            return Err(Errno::ENOENT);
        }
        Ok(())
    }

    fn make(&mut self, at: Place, node: usize, is_dir: bool) -> Result<()> {
        if self.find(at).is_ok() {
            return Err(Errno::EEXIST);
        }
        self.takes_names(at.dir)?;
        self.0[node] = Node {
            is_dir,
            nlink: if is_dir { 2 } else { 1 },
            ..Node::default()
        };
        self.put(at, node);
        Ok(())
    }

    /// Takes the name at `at` away for good, of a directory if `is_dir`.
    fn remove(&mut self, at: Place, is_dir: bool) -> Result<()> {
        let node = self.find(at)?;
        match (self.0[node].is_dir, is_dir) {
            (true, false) => return Err(Errno::EISDIR),
            (false, true) => return Err(Errno::ENOTDIR),
            _ => {}
        }
        if self.0[node].entries.iter().any(Option::is_some) {
            return Err(Errno::ENOTEMPTY);
        }
        self.take(at);
        let removed = &mut self.0[node];
        removed.nlink = if is_dir { 0 } else { removed.nlink - 1 };
        Ok(())
    }

    fn is_within(&self, mut dir: usize, ancestor: usize) -> bool {
        while dir != ancestor {
            match self.0[dir].above {
                Some(above) => dir = above,
                None => return false,
            }
        }
        true
    }

    fn rename(&mut self, from: Place, to: Place, flags: u32) -> Result<()> {
        let source = self.find(from)?;
        let target = self.find(to).ok();
        match (target, flags) {
            (Some(_), RENAME_NOREPLACE) => return Err(Errno::EEXIST),
            (None, RENAME_EXCHANGE) => return Err(Errno::ENOENT),
            _ => {}
        }
        if self.is_within(to.dir, source) {
            return Err(Errno::EINVAL);
        }
        if target.is_some_and(|target| self.is_within(from.dir, target)) {
            return Err(match flags {
                RENAME_EXCHANGE => Errno::EINVAL,
                _ => Errno::ENOTEMPTY,
            });
        }
        if target == Some(source) {
            return Ok(());
        }
        self.takes_names(to.dir)?;
        if flags == RENAME_EXCHANGE {
            self.take(to);
        } else if target.is_some() {
            let is_dir = self.0[source].is_dir;
            self.remove(to, is_dir)?;
        }
        self.take(from);
        self.put(to, source);
        if let Some(target) = target.filter(|_| flags == RENAME_EXCHANGE) {
            self.put(from, target);
        }
        Ok(())
    }

    /// Does `call`. A look returns the number of what it found, all others 0.
    fn run(&mut self, call: Call) -> Result<usize> {
        match call {
            Call::Create { at, node } => self.make(at, node, false)?,
            Call::Mkdir { at, node } => self.make(at, node, true)?,
            Call::Link { file, at } => {
                if self.find(at).is_ok() {
                    return Err(Errno::EEXIST);
                }
                self.takes_names(at.dir)?;
                if self.0[file].nlink == 0 {
                    return Err(Errno::ENOENT);
                }
                self.put(at, file);
                self.0[file].nlink += 1;
            }
            Call::Unlink(at) => self.remove(at, false)?,
            Call::Rmdir(at) => self.remove(at, true)?,
            Call::Rename { from, to, flags } => self.rename(from, to, flags)?,
            Call::Look(at) => return self.find(at),
        }
        Ok(0)
    }

    /// Where the held directories are, if they are in any of them.
    fn places(&self) -> [Option<Place>; DIRS] {
        let mut places = [None; DIRS];
        for (dir, above) in self.0.iter().enumerate().take(DIRS) {
            for (name, node) in above.entries.iter().enumerate() {
                if let Some(node) = node.filter(|&node| node < DIRS) {
                    places[node] = Some(Place { dir, name, by: 0 });
                }
            }
        }
        places
    }

    /// Whether a held directory is at one of the two places.
    fn has_dir(&self, from: Place, to: Place) -> bool {
        let is_dir = |at: Place| self.0[at.dir].entries[at.name].is_some_and(|node| node < DIRS);
        is_dir(from) || is_dir(to)
    }

    /// Forgets what nobody can see any more: where removed directories were,
    /// and what nobody holds and has no name.
    fn visible(mut self) -> Model {
        for (index, node) in self.0.iter_mut().enumerate() {
            if node.nlink == 0 {
                node.above = None;
                node.is_dir &= index < HELD;
            }
        }
        self
    }
}

/// The number of a node is in the mode it is made with.
fn mode(node: usize) -> u32 {
    0o700 | node as u32
}

fn number(stat: &Stat) -> usize {
    (stat.mode & 0o77) as usize
}

fn is_dir(stat: &Stat) -> bool {
    FileType::from_mode(stat.mode) == Some(FileType::Directory)
}

/// The tree of a model on a tmpfs, with two descriptors for each held node.
struct Tree {
    world: World,
    held: [[i32; 2]; HELD],
}

impl Tree {
    fn new(model: &Model) -> Tree {
        let world = World::new();
        world.fs.set_umask(0);
        let mut tree = Tree {
            world,
            held: [[-1; 2]; HELD],
        };
        tree.mkdir(AT_FDCWD, "/top", 0).unwrap();
        tree.held[0] = [tree.world.open("/top", RDONLY, 0).unwrap(); 2];
        // Whatever is held is in a directory with a lower number.
        for node in 1..HELD {
            let (dir, name) = (0..DIRS)
                .flat_map(|dir| (0..NAMES.len()).map(move |name| (dir, name)))
                .find(|&(dir, name)| model.0[dir].entries[name] == Some(node))
                .unwrap();
            let at = Place { dir, name, by: 0 };
            if node < DIRS {
                tree.run(Call::Mkdir { at, node }).unwrap();
            } else {
                tree.run(Call::Create { at, node }).unwrap();
            }
            tree.held[node] = [tree.open(at, RDONLY, 0).unwrap(); 2];
        }
        tree
    }

    /// Gives each directory a second dentry, which its second descriptor has.
    fn add_dentries(&mut self, model: &Model) {
        for node in 0..DIRS {
            let dentry = self.world.file(self.held[node][0]).path().unwrap().clone();
            let above = dentry.inode().above().unwrap();
            let (dir, name) = match model.places()[node] {
                Some(at) => (self.held[at.dir][0], NAMES[at.name].as_bytes()),
                None => (AT_FDCWD, &b"top"[..]),
            };
            let fs = &**dentry.filesystem();
            let rename = |from: &[u8], to: &[u8]| {
                let mode = RenameMode::NoReplace;
                directories::rename(fs, (&above, from), (&above, to), mode, |_, _| Ok(())).unwrap();
            };
            rename(name, b"aside");
            let caller = self.world.caller();
            let aside = self.world.vfs.openat(&caller, dir, b"aside", RDONLY, 0);
            self.held[node][1] = aside.unwrap();
            rename(b"aside", name);
        }
    }

    fn open(&self, at: Place, flags: OpenFlags, mode: u32) -> Result<i32> {
        let name = NAMES[at.name].as_bytes();
        let caller = self.world.caller();
        let dir = self.held[at.dir][at.by];
        self.world.vfs.openat(&caller, dir, name, flags, mode)
    }

    fn mkdir(&self, dir: i32, name: &str, node: usize) -> Result<()> {
        let caller = self.world.caller();
        let mode = mode(node);
        self.world.vfs.mkdirat(&caller, dir, name.as_bytes(), mode)
    }

    fn run(&self, call: Call) -> Result<usize> {
        let (vfs, caller) = (&self.world.vfs, self.world.caller());
        let split = |at: Place| (self.held[at.dir][at.by], NAMES[at.name].as_bytes());
        match call {
            Call::Create { at, node } => {
                let fd = self.open(at, CREAT | OpenFlags::O_EXCL, mode(node))?;
                self.world.files.close(fd).unwrap();
            }
            Call::Mkdir { at, node } => {
                self.mkdir(self.held[at.dir][at.by], NAMES[at.name], node)?
            }
            Call::Link { file, at } => {
                let (dir, name) = split(at);
                let empty = AtFlags::AT_EMPTY_PATH;
                vfs.linkat(&caller, self.held[file][0], b"", dir, name, empty)?;
            }
            Call::Unlink(at) => {
                let (dir, name) = split(at);
                vfs.unlinkat(&caller, dir, name, AtFlags::empty())?;
            }
            Call::Rmdir(at) => {
                let (dir, name) = split(at);
                vfs.unlinkat(&caller, dir, name, AtFlags::AT_REMOVEDIR)?;
            }
            Call::Rename { from, to, flags } => {
                let ((old_dir, old), (new_dir, new)) = (split(from), split(to));
                vfs.renameat2(&caller, old_dir, old, new_dir, new, flags)?;
            }
            Call::Look(at) => {
                let (dir, name) = split(at);
                let found = vfs.lookup(&caller, dir, name, AtFlags::empty())?;
                return Ok(number(&found.stat()));
            }
        }
        Ok(0)
    }

    /// The whole tree, as walks and listings show it.
    fn survey(&self) -> Model {
        let mut seen = Model([Node::default(); NODES]);
        for (node, &[fd, _]) in self.held.iter().enumerate() {
            let stat = self.world.file(fd).path().unwrap().stat();
            assert_eq!(number(&stat), node);
            seen.0[node].is_dir = is_dir(&stat);
            seen.0[node].nlink = stat.nlink;
        }
        self.survey_dir("/top", 0, &mut seen);
        seen
    }

    fn survey_dir(&self, path: &str, dir: usize, seen: &mut Model) {
        let mut listed = self.world.list(path);
        listed.retain(|name| name != "." && name != "..");
        listed.sort();
        let mut found = Vec::new();
        for (index, name) in NAMES.iter().enumerate() {
            let path = format!("{path}/{name}");
            let stat = match self.world.lstat(&path) {
                Ok(stat) => stat,
                Err(err) => {
                    assert_eq!(err, Errno::ENOENT, "{path}");
                    continue;
                }
            };
            found.push(*name);
            let node = number(&stat);
            seen.0[dir].entries[index] = Some(node);
            seen.0[node].is_dir = is_dir(&stat);
            seen.0[node].nlink = stat.nlink;
            if is_dir(&stat) {
                let above = self.world.stat(&format!("{path}/..")).unwrap();
                seen.0[node].above = Some(number(&above));
                self.survey_dir(&path, node, seen);
            }
        }
        assert_eq!(listed, found, "the listing of {path} and its names");
    }
}

/// A call that ran, from one moment to another.
#[derive(Clone, Copy, Debug)]
struct Done {
    call: Call,
    result: Result<usize>,
    began: usize,
    ended: usize,
}

/// Whether the calls that are left, of which each thread did its own in
/// order, can follow `model` one after another and end in `last`.
fn explained(model: &Model, left: [&[Done]; THREADS], last: &Model) -> bool {
    if left.iter().all(|calls| calls.is_empty()) {
        return model.visible() == *last;
    }
    // A call can be next if none of the others ended before it began.
    let ended = left.iter().filter_map(|calls| calls.first());
    let first_end = ended.map(|done| done.ended).min().unwrap();
    (0..THREADS).any(|thread| {
        let Some((done, rest)) = left[thread].split_first() else {
            return false;
        };
        if done.began > first_end {
            return false;
        }
        let mut next = *model;
        if next.run(done.call) != done.result {
            return false;
        }
        let mut left = left;
        left[thread] = rest;
        explained(&next, left, last)
    })
}

/// Runs one history and checks it. With `two_dentries` each directory has
/// two, and stays where it is as long as it is there: a move through one of
/// them tells the other nothing.
fn history(seed: u64, two_dentries: bool) {
    let mut rng = Rng::new(seed);
    let first = Model::any(&mut rng);
    let calls: [[Call; CALLS]; THREADS] = std::array::from_fn(|thread| {
        std::array::from_fn(|call| {
            let any = Call::any(&mut rng, HELD + thread * CALLS + call);
            match any {
                Call::Rename { from, to, .. } if two_dentries && first.has_dir(from, to) => {
                    Call::Look(from)
                }
                any => any,
            }
        })
    });
    let mut tree = Tree::new(&first);
    if two_dentries {
        tree.add_dentries(&first);
    }
    let (ready, clock) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let run = |calls: [Call; CALLS]| {
        ready.fetch_add(1, Ordering::SeqCst);
        while ready.load(Ordering::SeqCst) < THREADS {
            std::thread::yield_now();
        }
        calls.map(|call| {
            let began = clock.fetch_add(1, Ordering::SeqCst);
            let result = tree.run(call);
            let ended = clock.fetch_add(1, Ordering::SeqCst);
            Done {
                call,
                result,
                began,
                ended,
            }
        })
    };
    let done: [[Done; CALLS]; THREADS] = std::thread::scope(|scope| {
        calls
            .map(|calls| scope.spawn(move || run(calls)))
            .map(|thread| thread.join().unwrap())
    });
    let last = tree.survey();
    assert!(
        explained(&first, done.each_ref().map(|calls| &calls[..]), &last),
        "seed {seed}: no order of the calls explains them\n\
         {first:?}\n{}\n{last:?}",
        done.iter()
            .flatten()
            .map(|done| format!("{done:?}\n"))
            .collect::<String>()
    );
}

/// The model itself: calls of one thread do what it says.
#[test]
fn one_thread_does_what_the_model_says() {
    for seed in 0..2000 {
        let mut rng = Rng::new(seed);
        let mut model = Model::any(&mut rng);
        let tree = Tree::new(&model);
        for node in HELD..NODES {
            let call = Call::any(&mut rng, node);
            assert_eq!(tree.run(call), model.run(call), "seed {seed}: {call:?}");
            assert_eq!(tree.survey(), model.visible(), "seed {seed}: {call:?}");
        }
    }
}

#[test]
fn changes_at_the_same_time_have_an_order() {
    (0..8000).for_each(|seed| history(seed, false));
}

#[test]
fn a_directory_with_two_dentries_is_one() {
    (0..8000).for_each(|seed| history(seed, true));
}
