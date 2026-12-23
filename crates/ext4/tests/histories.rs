//! Threads change the names of a small tree at the same time, on an image
//! they share, while others commit. What the calls returned, the tree they
//! left and the tree on the disk after each commit have to be what the same
//! calls do one after another, in some order that keeps each call after those
//! that ended before it began. `e2fsck` has to find nothing wrong on the disk.
//!
//! The threads hold what a caller of the crate holds: the directories whose
//! names a call changes, those it removes and those it moves elsewhere. They
//! keep a copy of each inode that is held open, from what the calls return.
//! In some histories the transaction has little room left.
//!
//! Blocks of 1 KiB and names of 200 bytes make a directory turn into an
//! indexed one, and split its leaves, after a few names.

mod rw;

use std::fmt;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, RwLock};

use ext4::{Error, FileType, Filesystem, Inode, Named, NewNode, Newest, NodeKind, Rename, Xattr};
use rw::churn::Rng;
use rw::shared::Shared;
use rw::{assert_clean, at, mkfs, EXT4};

const THREADS: usize = 4;
const CALLS: usize = 3;
const NAMES: usize = 3;

/// The directories and files that are there from the start and that the calls
/// hold open. Directory 0 is the top of the tree.
const DIRS: usize = 4;
const FILES: usize = 3;
const HELD: usize = DIRS + FILES;
const NODES: usize = HELD + THREADS * CALLS;

/// The owner of the file that has the names which are only there to fill
/// directories.
const FILLER: u32 = 1000;
const MAX_FILLERS: u64 = 12;

/// The owner of what no survey sees.
const UNSEEN: u32 = 1001;

/// A name in a directory that is held open.
#[derive(Clone, Copy, Debug)]
struct Place {
    dir: usize,
    name: usize,
}

impl Place {
    fn any(rng: &mut Rng) -> Place {
        Place {
            dir: rng.below(DIRS as u64) as usize,
            name: rng.below(NAMES as u64) as usize,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    Dir,
    File,
    /// With a target that takes a block.
    Symlink,
    Whiteout,
}

/// A call. What it makes gets the number `node`.
#[derive(Clone, Copy, Debug)]
enum Call {
    Make {
        at: Place,
        kind: Kind,
        node: usize,
    },
    Link {
        file: usize,
        at: Place,
    },
    Unlink(Place),
    Rmdir(Place),
    Rename {
        from: Place,
        to: Place,
        how: Rename,
    },
    Look(Place),
    /// Looks at a file, and at one that is gone, by their file handles.
    Handles {
        file: usize,
    },
    /// Makes a file that never gets a name, and frees it.
    Unnamed,
    Commit {
        checkpoint: bool,
    },
}

impl Call {
    fn any(rng: &mut Rng, node: usize) -> Call {
        let at = Place::any(rng);
        let make = |kind| Call::Make { at, kind, node };
        let how = match rng.below(23) {
            0 | 1 => return make(Kind::File),
            2 => return make(Kind::Symlink),
            3 | 4 => return make(Kind::Dir),
            5 | 6 => {
                let file = DIRS + rng.below(FILES as u64) as usize;
                return Call::Link { file, at };
            }
            7..=9 => return Call::Unlink(at),
            10 | 11 => return Call::Rmdir(at),
            12 => return Call::Look(at),
            13 => {
                let checkpoint = rng.below(2) == 0;
                return Call::Commit { checkpoint };
            }
            20 | 21 => {
                let file = DIRS + rng.below(FILES as u64) as usize;
                return Call::Handles { file };
            }
            22 => return Call::Unnamed,
            14 => Rename::NoReplace,
            15 | 16 => Rename::Exchange,
            17 => Rename::Whiteout {
                replace: rng.below(2) == 0,
                uid: node as u32,
                gid: 0,
            },
            _ => Rename::Replace,
        };
        let to = Place::any(rng);
        Call::Rename { from: at, to, how }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Node {
    /// `None` for what nobody can see.
    kind: Option<Kind>,
    links: u16,
    /// It was made without a name and may get one.
    is_linkable: bool,
    entries: [Option<usize>; NAMES],
    /// How many other names it has.
    fillers: u64,
    above: Option<usize>,
}

/// The tree as calls that run one after another leave it.
#[derive(Clone, Copy, PartialEq)]
struct Model([Node; NODES]);

impl fmt::Debug for Model {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        for (index, node) in self.0.iter().enumerate() {
            if node.kind.is_some() {
                writeln!(f, "{index}: {node:?}")?;
            }
        }
        Ok(())
    }
}

impl Model {
    /// A tree with everything that is held somewhere in it, but perhaps for
    /// the last file, which has no name yet then.
    fn any(rng: &mut Rng) -> Model {
        let mut model = Model([Node::default(); NODES]);
        for node in 0..HELD {
            let kind = match node < DIRS {
                true => Kind::Dir,
                false => Kind::File,
            };
            if node == 0 || (node == HELD - 1 && rng.below(2) == 0) {
                model.0[node].kind = Some(kind);
                model.0[node].links = if node == 0 { 2 } else { 0 };
                model.0[node].is_linkable = node != 0;
            } else {
                loop {
                    let mut at = Place::any(rng);
                    at.dir %= node.min(DIRS);
                    if model.make(at, node, kind).is_ok() {
                        break;
                    }
                }
            }
            if kind == Kind::Dir {
                model.0[node].fillers = match rng.below(4) {
                    0 | 1 => 0,
                    2 => 2,
                    _ => rng.below(MAX_FILLERS),
                };
            }
        }
        model
    }

    fn is_dir(&self, node: usize) -> bool {
        self.0[node].kind == Some(Kind::Dir)
    }

    fn is_empty(&self, dir: usize) -> bool {
        self.0[dir].fillers == 0 && self.0[dir].entries == [None; NAMES]
    }

    fn entry(&mut self, at: Place) -> &mut Option<usize> {
        &mut self.0[at.dir].entries[at.name]
    }

    /// Fails for a directory that is removed.
    fn has_names(&self, dir: usize) -> Result<(), Error> {
        match self.0[dir].links {
            0 => Err(Error::NotFound),
            _ => Ok(()),
        }
    }

    fn put(&mut self, at: Place, node: usize) {
        *self.entry(at) = Some(node);
        if self.is_dir(node) {
            self.0[node].above = Some(at.dir);
            self.0[at.dir].links += 1;
        }
    }

    fn take(&mut self, at: Place) {
        if let Some(node) = self.entry(at).take() {
            self.0[at.dir].links -= u16::from(self.is_dir(node));
        }
    }

    fn make(&mut self, at: Place, node: usize, kind: Kind) -> Result<(), Error> {
        self.has_names(at.dir)?;
        if self.entry(at).is_some() {
            return Err(Error::Exists);
        }
        self.0[node] = Node {
            kind: Some(kind),
            links: if kind == Kind::Dir { 2 } else { 1 },
            ..Node::default()
        };
        self.put(at, node);
        Ok(())
    }

    /// Whether a directory, for `is_dir`, or something else can take the
    /// place of `node` or go like it.
    fn may_go(&self, node: usize, is_dir: bool) -> Result<(), Error> {
        match (is_dir, self.is_dir(node)) {
            (true, false) => Err(Error::NotDir),
            (false, true) => Err(Error::IsDir),
            (true, true) if !self.is_empty(node) => Err(Error::NotEmpty),
            _ => Ok(()),
        }
    }

    fn remove(&mut self, at: Place, is_dir: bool) -> Result<(), Error> {
        self.has_names(at.dir)?;
        let node = self.entry(at).ok_or(Error::NotFound)?;
        self.may_go(node, is_dir)?;
        self.drop_name(at, node);
        Ok(())
    }

    fn drop_name(&mut self, at: Place, node: usize) {
        self.take(at);
        self.0[node].links = match self.is_dir(node) {
            true => 0,
            false => self.0[node].links - 1,
        };
    }

    fn is_within(&self, dir: usize, ancestor: usize) -> bool {
        let mut above = Some(dir);
        while let Some(dir) = above.filter(|&dir| dir != ancestor) {
            above = self.0[dir].above;
        }
        above.is_some()
    }

    fn rename(&mut self, from: Place, to: Place, how: Rename) -> Result<(), Error> {
        self.has_names(from.dir)?;
        self.has_names(to.dir)?;
        let moved = self.entry(from).ok_or(Error::NotFound)?;
        let there = *self.entry(to);
        let spares = matches!(
            how,
            Rename::NoReplace | Rename::Whiteout { replace: false, .. }
        );
        match there {
            Some(_) if spares => return Err(Error::Exists),
            Some(there) if there == moved => return Ok(()),
            None if how == Rename::Exchange => return Err(Error::NotFound),
            Some(there) if how != Rename::Exchange => self.may_go(there, self.is_dir(moved))?,
            _ => {}
        }
        let swapped = there.filter(|_| how == Rename::Exchange);
        if (self.is_dir(moved) && self.is_within(to.dir, moved))
            || swapped.is_some_and(|there| self.is_dir(there) && self.is_within(from.dir, there))
        {
            return Err(Error::Invalid);
        }
        self.take(from);
        match (there, swapped) {
            (_, Some(_)) => self.take(to),
            (Some(there), None) => self.drop_name(to, there),
            (None, None) => {}
        }
        self.put(to, moved);
        if let Some(there) = swapped {
            self.put(from, there);
        }
        if let Rename::Whiteout { uid, .. } = how {
            self.make(from, uid as usize, Kind::Whiteout)?;
        }
        Ok(())
    }

    fn link(&mut self, file: usize, at: Place) -> Result<(), Error> {
        self.has_names(at.dir)?;
        if self.0[file].links == 0 && !self.0[file].is_linkable {
            return Err(Error::NotFound);
        }
        if self.entry(at).is_some() {
            return Err(Error::Exists);
        }
        self.put(at, file);
        self.0[file].links += 1;
        self.0[file].is_linkable = false;
        Ok(())
    }

    /// Whether `done` is what its call does here, which it then does.
    fn follows(&mut self, done: &Done) -> bool {
        let expected = match done.call {
            Call::Make { at, kind, node } => self.make(at, node, kind),
            Call::Link { file, at } => self.link(file, at),
            Call::Unlink(at) => self.remove(at, false),
            Call::Rmdir(at) => self.remove(at, true),
            Call::Rename { from, to, how } => self.rename(from, to, how),
            Call::Look(at) => {
                let found = self.has_names(at.dir).map(|()| *self.entry(at));
                return done.result == found.map(Seen::Entry);
            }
            Call::Handles { file } => {
                return done.result == Ok(Seen::Links(self.0[file].links));
            }
            Call::Unnamed => Ok(()),
            Call::Commit { .. } => {
                return done.result == Ok(Seen::Tree(Box::new(self.visible())));
            }
        };
        done.result == expected.map(|()| Seen::Nothing)
    }

    /// Without what has no names.
    fn visible(mut self) -> Model {
        for node in &mut self.0 {
            if node.links == 0 {
                *node = Node::default();
            }
        }
        self
    }
}

/// What a call found.
#[derive(Clone, Debug, PartialEq)]
enum Seen {
    Nothing,
    Entry(Option<usize>),
    Links(u16),
    /// The tree on the disk after a commit.
    Tree(Box<Model>),
}

/// Entry `name` of a directory, or one of those that only fill it.
fn name(name: usize) -> Vec<u8> {
    format!("{name:0200}").into_bytes()
}

fn filler(name: u64) -> Vec<u8> {
    format!("{name:x>200}").into_bytes()
}

fn target(node: usize) -> Vec<u8> {
    format!("{node:t>300}").into_bytes()
}

/// The attributes of a node that a call makes. Every second one has some that
/// take a block.
fn xattrs(node: usize) -> Vec<Xattr> {
    let has_some = (HELD..NODES).contains(&node) && node.is_multiple_of(2);
    let attribute = || Xattr {
        name: b"user.large".to_vec(),
        value: vec![node as u8; 500],
    };
    has_some.then(attribute).into_iter().collect()
}

/// The owner of a node is its number.
fn new_node(kind: NodeKind<'_>, node: u32) -> NewNode<'_> {
    NewNode {
        kind,
        perm: 0o700,
        uid: node,
        gid: 0,
        xattrs: &[],
    }
}

/// What a caller that has a copy of an inode uses of it, but for its blocks.
fn uses(inode: &Inode) -> impl PartialEq + fmt::Debug {
    let times = (inode.mtime, inode.ctime);
    (inode.links, inode.size, inode.blocks, inode.flags, times)
}

/// Puts blocks into the transaction until it has room for about `left` more,
/// and has it take no more than that.
fn fill_transaction(fs: &mut Filesystem<Shared>, left: usize) {
    let dir = new_node(NodeKind::Directory, UNSEEN);
    let dir = fs.create(2, b"padding", dir, at(1_800_000_001)).unwrap();
    let target = target(0);
    for i in 0.. {
        if fs.pending_blocks() + left + 2 >= fs.transaction_limit() {
            break;
        }
        let node = new_node(NodeKind::Symlink(&target), UNSEEN);
        let name = format!("{i}");
        fs.create(dir.inode.ino, name.as_bytes(), node, at(1_800_000_001))
            .unwrap();
    }
    fs.limit_transaction(true);
}

/// The tree of a model on an image.
struct Tree {
    device: Shared,
    fs: RwLock<Filesystem<Shared>>,
    committing: Mutex<()>,
    /// The inode numbers of what is held.
    held: [u32; HELD],
    copies: [Mutex<Newest>; HELD],
    is_linkable: [AtomicBool; HELD],
    /// The number and the generation of a file that is gone.
    stale: (u32, u32),
    /// Inodes without names that wait for a transaction with room.
    doomed: Mutex<Vec<u32>>,
    /// Who holds this may wait for a directory while it holds another.
    names: Mutex<()>,
    dirs: [Mutex<()>; DIRS],
    clock: AtomicUsize,
}

impl Tree {
    fn new(image: &[u8], model: &Model, rng: &mut Rng) -> Tree {
        let device = Shared::new(image.to_vec());
        let mut fs = Filesystem::mount(device.clone(), at(1_800_000_000)).unwrap();
        let make = |dir, name: &[u8], kind, node| {
            let node = new_node(kind, node);
            let made = fs.create(dir, name, node, at(1_800_000_001));
            made.unwrap().inode.ino
        };
        let mut held = [make(2, b"top", NodeKind::Directory, 0); HELD];
        // Whatever is held is in a directory with a lower number.
        for node in 1..HELD {
            let mut places = (0..DIRS).flat_map(|dir| (0..NAMES).map(move |name| (dir, name)));
            let place = places.find(|&(dir, name)| model.0[dir].entries[name] == Some(node));
            let kind = match node < DIRS {
                true => NodeKind::Directory,
                false => NodeKind::Regular,
            };
            held[node] = match place {
                Some((dir, at)) => make(held[dir], &name(at), kind, node as u32),
                None => 0,
            };
        }
        let fillers = make(2, b"fillers", NodeKind::Regular, FILLER);
        for (dir, node) in model.0[..DIRS].iter().enumerate() {
            for name in 0..node.fillers {
                fs.link(held[dir], &filler(name), fillers, at(1_800_000_001))
                    .unwrap();
            }
        }
        for (node, ino) in held.iter_mut().enumerate().filter(|(_, ino)| **ino == 0) {
            let node = new_node(NodeKind::Regular, node as u32);
            *ino = fs.create_unnamed(2, node, at(1_800_000_001)).unwrap().ino;
        }
        let gone = fs.create_unnamed(2, new_node(NodeKind::Regular, UNSEEN), at(1_800_000_001));
        let gone = gone.unwrap();
        fs.release(gone.ino, at(1_800_000_001)).unwrap();
        // What the calls change is in the running transaction, or before it.
        if rng.below(2) == 0 {
            fs.commit().unwrap();
        }
        if rng.below(4) == 0 {
            fill_transaction(&mut fs, rng.below(80) as usize);
        }
        Tree {
            copies: held.map(|ino| Mutex::new(Newest::new(fs.unlinked_inode(ino).unwrap()))),
            stale: (gone.ino, gone.generation),
            doomed: Mutex::default(),
            device,
            fs: RwLock::new(fs),
            committing: Mutex::new(()),
            held,
            is_linkable: std::array::from_fn(|node| AtomicBool::new(model.0[node].is_linkable)),
            names: Mutex::new(()),
            dirs: Default::default(),
            clock: AtomicUsize::new(1_800_000_002),
        }
    }

    /// Held directory `dir`, unless it is removed.
    fn dir(&self, fs: &Filesystem<Shared>, dir: usize) -> Result<Inode, Error> {
        let inode = fs.unlinked_inode(self.held[dir])?;
        match inode.links {
            0 => Err(Error::NotFound),
            _ => Ok(inode),
        }
    }

    /// The held directory at `at`, if there is one.
    fn dir_at(&self, at: Place) -> Option<usize> {
        let fs = self.fs.read().unwrap();
        let dir = fs.unlinked_inode(self.held[at.dir]).unwrap();
        let entry = fs.lookup(&dir, &name(at.name)).unwrap()?;
        self.held[..DIRS].iter().position(|&ino| ino == entry.ino)
    }

    /// Holds the directories that `places` are in, and those that have the
    /// names at `gone`, which the caller removes or moves elsewhere. Only who
    /// has the lock on names waits for one of them while it holds another.
    fn hold(&self, places: &[Place], gone: &[Place]) -> Vec<MutexGuard<'_, ()>> {
        loop {
            let across = places.iter().any(|at| at.dir != places[0].dir);
            let mut held = Vec::new();
            if across {
                held.push(self.names.lock().unwrap());
            }
            let mut taken: Vec<usize> = places.iter().map(|at| at.dir).collect();
            taken.dedup();
            held.extend(taken.iter().map(|&dir| self.dirs[dir].lock().unwrap()));
            let named: Vec<_> = gone.iter().filter_map(|&at| self.dir_at(at)).collect();
            let is_complete = named.iter().all(|&dir| {
                if taken.contains(&dir) {
                    return true;
                }
                taken.push(dir);
                let lock = match across {
                    true => self.dirs[dir].lock().ok(),
                    false => self.dirs[dir].try_lock().ok(),
                };
                let is_free = lock.is_some();
                held.extend(lock);
                is_free
            });
            if is_complete {
                return held;
            }
            drop(held);
            std::thread::yield_now();
        }
    }

    /// Does `attempt`, again after a commit if the transaction has no room.
    fn change<T>(&self, attempt: impl Fn() -> Result<T, Error>) -> Result<T, Error> {
        loop {
            let done = attempt();
            let (pending, limit) = {
                let fs = self.fs.read().unwrap();
                (fs.pending_blocks(), fs.transaction_limit())
            };
            assert!(pending <= limit, "{pending} blocks, not {limit}");
            match done {
                Err(Error::TransactionFull) => {}
                done => return done,
            }
            let _turn = self.committing.lock().unwrap();
            self.commit(false);
        }
    }

    /// Takes over the copies of inodes that a call returned.
    fn keep<'a>(&self, inodes: impl IntoIterator<Item = &'a Inode>) {
        for inode in inodes {
            if let Some(node) = self.held.iter().position(|&ino| ino == inode.ino) {
                self.copies[node].lock().unwrap().offer(inode.clone());
            }
        }
    }

    fn keep_named(&self, named: Named) -> Inode {
        self.keep([&named.inode, &named.dir]);
        named.inode
    }

    /// Frees what lost its last name, or keeps it for who holds it.
    fn unlinked(&self, fs: &Filesystem<Shared>, inode: &Inode) -> Result<(), Error> {
        if inode.links != 0 {
            return Ok(());
        }
        if self.held.contains(&inode.ino) {
            return fs.orphan(inode.ino);
        }
        match fs.room_to_release(inode) {
            Ok(_room) => fs.release(inode.ino, inode.ctime),
            Err(Error::TransactionFull) => {
                self.doomed.lock().unwrap().push(inode.ino);
                fs.orphan(inode.ino)
            }
            Err(err) => Err(err),
        }
    }

    fn run(&self, call: Call) -> Result<Seen, Error> {
        let now = at(self.clock.fetch_add(1, Ordering::Relaxed) as i64);
        match call {
            Call::Make { at, kind, node } => {
                let _held = self.hold(&[at], &[]);
                let (target, xattrs) = (target(node), xattrs(node));
                let kind = match kind {
                    Kind::Dir => NodeKind::Directory,
                    Kind::File => NodeKind::Regular,
                    Kind::Symlink => NodeKind::Symlink(&target),
                    Kind::Whiteout => NodeKind::CharDevice(0, 0),
                };
                self.change(|| {
                    let node = NewNode {
                        xattrs: &xattrs,
                        ..new_node(kind, node as u32)
                    };
                    let fs = self.fs.read().unwrap();
                    let made = fs.create(self.held[at.dir], &name(at.name), node, now)?;
                    self.keep_named(made);
                    Ok(())
                })?;
            }
            Call::Link { file, at } => {
                let _held = self.hold(&[at], &[]);
                let ino = self.held[file];
                self.change(|| {
                    let mut fs = self.fs.write().unwrap();
                    self.dir(&fs, at.dir)?;
                    let is_unnamed = fs.unlinked_inode(ino)?.links == 0;
                    if is_unnamed && !self.is_linkable[file].load(Ordering::Relaxed) {
                        return Err(Error::NotFound);
                    }
                    let linked = fs.link(self.held[at.dir], &name(at.name), ino, now)?;
                    self.is_linkable[file].store(false, Ordering::Relaxed);
                    self.keep_named(linked);
                    Ok(())
                })?;
            }
            Call::Unlink(at) => {
                let _held = self.hold(&[at], &[]);
                self.change(|| {
                    let fs = self.fs.read().unwrap();
                    let gone = fs.unlink(self.held[at.dir], &name(at.name), now)?;
                    self.unlinked(&fs, &self.keep_named(gone))
                })?;
            }
            Call::Rmdir(at) => {
                let _held = self.hold(&[at], &[at]);
                self.change(|| {
                    let fs = self.fs.read().unwrap();
                    let gone = fs.rmdir(self.held[at.dir], &name(at.name), now)?;
                    self.unlinked(&fs, &self.keep_named(gone))
                })?;
            }
            Call::Rename { from, to, how } => {
                let places = [from, to];
                let gone = match (from.dir != to.dir, how) {
                    (true, _) => &places[..],
                    (false, Rename::Replace | Rename::Whiteout { .. }) => &places[1..],
                    (false, Rename::NoReplace | Rename::Exchange) => &[],
                };
                let _held = self.hold(&places, gone);
                let (old, new) = (name(from.name), name(to.name));
                let (from, to) = (self.held[from.dir], self.held[to.dir]);
                self.change(|| {
                    let fs = self.fs.read().unwrap();
                    let Some(renamed) = fs.rename(from, &old, to, &new, how, now)? else {
                        return Ok(());
                    };
                    self.keep([&renamed.from, &renamed.moved]);
                    self.keep(renamed.to.iter().chain(&renamed.other));
                    match &renamed.other {
                        Some(other) => self.unlinked(&fs, other),
                        None => Ok(()),
                    }
                })?;
            }
            Call::Handles { file } => {
                let fs = self.fs.read().unwrap();
                let (ino, generation) = self.stale;
                let gone = fs.inode_made_with(ino, generation)?;
                assert!(gone.is_none_or(|inode| inode.links == 0));
                let generation = self.copies[file].lock().unwrap().generation;
                let found = fs.inode_made_with(self.held[file], generation)?;
                let found = found.expect("a file that is held");
                self.keep([&found]);
                return Ok(Seen::Links(found.links));
            }
            Call::Unnamed => {
                let node = || new_node(NodeKind::Regular, UNSEEN);
                let made =
                    self.change(|| self.fs.read().unwrap().create_unnamed(2, node(), now))?;
                let fs = self.fs.read().unwrap();
                match fs.room_to_release(&made) {
                    Ok(_room) => fs.release(made.ino, now)?,
                    Err(Error::TransactionFull) => self.doomed.lock().unwrap().push(made.ino),
                    Err(err) => return Err(err),
                };
            }
            Call::Look(at) => {
                let _held = self.hold(&[at], &[]);
                let fs = self.fs.read().unwrap();
                let dir = self.dir(&fs, at.dir)?;
                let entry = fs.lookup(&dir, &name(at.name))?;
                let found = entry.map(|entry| fs.inode(entry.ino)).transpose()?;
                return Ok(Seen::Entry(found.map(|inode| inode.uid as usize)));
            }
            Call::Commit { checkpoint } => {
                let _turn = self.committing.lock().unwrap();
                self.commit(checkpoint);
                return Ok(Seen::Tree(Box::new(recovered(self.device.bytes()))));
            }
        }
        Ok(Seen::Nothing)
    }

    /// Commits as the kernel does: changes go on while the log is written.
    fn commit(&self, checkpoint: bool) {
        let commit = self.fs.write().unwrap().prepare_commit().unwrap();
        if let Some(commit) = commit {
            let written = commit.write(&self.device);
            let mut fs = self.fs.write().unwrap();
            fs.finish_commit(commit, written).unwrap();
        }
        if !checkpoint {
            return;
        }
        let checkpoint = self.fs.write().unwrap().prepare_checkpoint().unwrap();
        if let Some(checkpoint) = checkpoint {
            let written = checkpoint.write(&self.device);
            let mut fs = self.fs.write().unwrap();
            fs.finish_checkpoint(checkpoint, written).unwrap();
        }
    }

    /// The tree at the end. Has threads free what is held and has no names
    /// at the same time then, and returns the image.
    fn finish(self) -> (Model, Vec<u8>) {
        let mut gone = std::mem::take(&mut *self.doomed.lock().unwrap());
        let seen = {
            let fs = self.fs.read().unwrap();
            let seen = survey(&fs);
            for (node, &ino) in self.held.iter().enumerate() {
                let inode = fs.unlinked_inode(ino).unwrap();
                assert_eq!(inode.links, seen.0[node].links, "links of node {node}");
                let copy = self.copies[node].lock().unwrap();
                assert_eq!(uses(&copy), uses(&inode), "the copy of node {node}");
                if inode.links == 0 {
                    gone.push(ino);
                } else if node < DIRS {
                    for name in (0..NAMES).map(name) {
                        let found = fs.lookup(&inode, &name).unwrap();
                        assert_eq!(fs.lookup(&copy, &name).unwrap(), found);
                    }
                }
            }
            seen
        };
        std::thread::scope(|scope| {
            for &ino in &gone {
                let fs = &self.fs;
                scope.spawn(move || fs.read().unwrap().release(ino, at(1_800_000_100)).unwrap());
            }
        });
        self.fs.into_inner().unwrap().unmount().unwrap();
        (seen, self.device.bytes())
    }
}

/// The tree that a mount finds on `image`, which needs recovery.
fn recovered(image: Vec<u8>) -> Model {
    let device = Shared::new(image);
    let mut fs = Filesystem::mount(device.clone(), at(1_800_000_200)).unwrap();
    let seen = survey(&fs);
    fs.unmount().unwrap();
    assert_clean(&device.bytes());
    seen
}

/// The whole tree, as listings and lookups show it.
fn survey(fs: &Filesystem<Shared>) -> Model {
    let mut seen = Model([Node::default(); NODES]);
    let root = fs.root().unwrap();
    let top = fs.lookup(&root, b"top").unwrap().unwrap();
    survey_node(fs, &fs.inode(top.ino).unwrap(), None, &mut seen);
    seen
}

fn survey_node(fs: &Filesystem<Shared>, inode: &Inode, above: Option<usize>, seen: &mut Model) {
    let number = inode.uid as usize;
    // A rename makes its whiteout without any.
    let expected = match inode.file_type() {
        FileType::CharDevice => Vec::new(),
        _ => xattrs(number),
    };
    assert!(fs.xattrs(inode).unwrap() == expected, "of node {number}");
    let mut node = Node {
        links: inode.links,
        ..Node::default()
    };
    node.kind = Some(match inode.file_type() {
        FileType::Regular => Kind::File,
        FileType::Symlink => {
            assert_eq!(fs.read_link(inode).unwrap(), target(number));
            Kind::Symlink
        }
        FileType::CharDevice => Kind::Whiteout,
        FileType::Directory => {
            node.above = above;
            let mut listed = Vec::new();
            fs.read_dir(inode, 0, &mut |entry| {
                listed.push((entry.name.to_vec(), entry.ino));
                true
            })
            .unwrap();
            for (name, ino) in &listed {
                let found = fs.lookup(inode, name).unwrap();
                assert_eq!(found.map(|entry| entry.ino), Some(*ino), "{name:?}");
            }
            for (at, entry) in node.entries.iter_mut().enumerate() {
                let Some(found) = fs.lookup(inode, &name(at)).unwrap() else {
                    continue;
                };
                assert!(listed.contains(&(name(at), found.ino)));
                let found = fs.inode(found.ino).unwrap();
                *entry = Some(found.uid as usize);
                if found.file_type() == FileType::Directory {
                    let above = fs.lookup(&found, b"..").unwrap().unwrap();
                    assert_eq!(above.ino, inode.ino, "`..` of node {}", found.uid);
                }
                survey_node(fs, &found, Some(number), seen);
            }
            let names = node.entries.iter().flatten().count();
            node.fillers = (listed.len() - names) as u64;
            Kind::Dir
        }
        other => panic!("{other:?}"),
    });
    seen.0[number] = node;
}

/// A call that ran, from one moment to another.
#[derive(Clone, Debug)]
struct Done {
    call: Call,
    result: Result<Seen, Error>,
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
        let mut next = *model;
        if done.began > first_end || !next.follows(done) {
            return false;
        }
        let mut left = left;
        left[thread] = rest;
        explained(&next, left, last)
    })
}

/// Runs one history and checks it.
fn history(image: &[u8], seed: u64) {
    let mut rng = seeded(seed);
    let first = Model::any(&mut rng);
    let calls: [[Call; CALLS]; THREADS] = std::array::from_fn(|thread| {
        std::array::from_fn(|call| Call::any(&mut rng, HELD + thread * CALLS + call))
    });
    let tree = Tree::new(image, &first, &mut rng);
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
    let (last, image) = tree.finish();
    assert!(
        explained(&first, done.each_ref().map(|calls| &calls[..]), &last),
        "seed {seed}: no order of the calls explains them\n\
         {first:?}\n{}\n{last:?}",
        done.iter()
            .flatten()
            .map(|done| format!("{done:?}\n"))
            .collect::<String>()
    );
    assert_clean(&image);
}

fn seeded(seed: u64) -> Rng {
    let mut rng = Rng((seed + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    rng.next();
    rng
}

/// A filesystem of a few small groups.
fn small_image() -> Vec<u8> {
    let features = format!("none,{EXT4}");
    #[rustfmt::skip]
    let args = ["-b", "1024", "-I", "256", "-g", "1024", "-N", "512", "-J", "size=1", "-O", &features];
    mkfs(4 << 20, &args)
}

/// Does `check` with an image for each seed, some at the same time.
fn for_seeds(seeds: Range<u64>, check: impl Fn(&[u8], u64) + Sync) {
    const AT_ONCE: usize = 4;
    let (image, check) = (small_image(), &check);
    std::thread::scope(|scope| {
        for first in 0..AT_ONCE {
            let (image, seeds) = (&image, seeds.clone());
            scope.spawn(move || {
                seeds
                    .skip(first)
                    .step_by(AT_ONCE)
                    .for_each(|seed| check(image, seed))
            });
        }
    });
}

/// The model itself: calls of one thread do what it says.
#[test]
fn one_thread_does_what_the_model_says() {
    for_seeds(0..400, |image, seed| {
        let mut rng = seeded(seed);
        let mut model = Model::any(&mut rng);
        let tree = Tree::new(image, &model, &mut rng);
        for _ in 0..60 {
            let unused = (HELD..NODES).find(|&node| model.0[node].links == 0);
            let call = match unused {
                Some(node) => Call::any(&mut rng, node),
                None => Call::Unlink(Place::any(&mut rng)),
            };
            let done = Done {
                call,
                result: tree.run(call),
                began: 0,
                ended: 0,
            };
            let before = model;
            assert!(
                model.follows(&done),
                "seed {seed}: {done:?} after\n{before:?}"
            );
            let seen = survey(&tree.fs.read().unwrap());
            assert_eq!(seen, model.visible(), "seed {seed}: {call:?}");
        }
        assert_clean(&tree.finish().1);
    });
}

#[test]
fn changes_at_the_same_time_have_an_order() {
    for_seeds(0..2000, history);
}

/// Threads take the names of one file out of a directory each, and rename one
/// of them there meanwhile. The directories have nothing in common but the
/// file, whose links have to come out right.
#[test]
fn names_of_one_file_change_side_by_side() {
    const LINKS: usize = 200;
    let device = Shared::new(small_image());
    let mut fs = Filesystem::mount(device.clone(), at(1_800_000_000)).unwrap();
    let now = at(1_800_000_001);
    let make = |fs: &Filesystem<Shared>, name: &[u8], kind| {
        let made = fs.create(2, name, new_node(kind, 0), now);
        made.unwrap().inode.ino
    };
    let file = make(&fs, b"file", NodeKind::Regular);
    let dirs: [u32; THREADS] =
        std::array::from_fn(|dir| make(&fs, format!("dir-{dir}").as_bytes(), NodeKind::Directory));
    for round in 0..20 {
        for dir in dirs {
            for name in 0..LINKS {
                let name = name.to_string();
                fs.link(dir, name.as_bytes(), file, now).unwrap();
            }
        }
        let (fs, ready) = (&fs, &AtomicUsize::new(0));
        std::thread::scope(|scope| {
            for dir in dirs {
                scope.spawn(move || {
                    ready.fetch_add(1, Ordering::SeqCst);
                    while ready.load(Ordering::SeqCst) < THREADS {
                        std::hint::spin_loop();
                    }
                    for name in 0..LINKS {
                        let name = name.to_string();
                        let moved =
                            fs.rename(dir, name.as_bytes(), dir, b"moved", Rename::NoReplace, now);
                        assert!(moved.unwrap().is_some());
                        fs.unlink(dir, b"moved", now).unwrap();
                    }
                });
            }
        });
        let links = fs.unlinked_inode(file).unwrap().links;
        assert_eq!(links, 1, "links lost in round {round}");
    }
    fs.unmount().unwrap();
    assert_clean(&device.bytes());
}

/// A listing that holds nothing goes on beside one who removes names. It sees
/// all that were there from its beginning to its end, and none that were gone
/// by then.
#[test]
fn listings_go_on_beside_removals() {
    const FILES: usize = 300;
    let device = Shared::new(small_image());
    let mut fs = Filesystem::mount(device.clone(), at(1_800_000_000)).unwrap();
    let now = at(1_800_000_001);
    let make = |fs: &Filesystem<Shared>, dir, name: &[u8], kind| {
        let made = fs.create(dir, name, new_node(kind, 0), now);
        made.unwrap().inode.ino
    };
    let dir = make(&fs, 2, b"dir", NodeKind::Directory);
    let file = make(&fs, 2, b"file", NodeKind::Regular);
    let name = |i: usize| format!("{i:0>width$}", width = [3, 40, 200][i % 3]).into_bytes();
    for _ in 0..10 {
        for i in 0..FILES {
            fs.link(dir, &name(i), file, now).unwrap();
        }
        let (begun, ended) = (&AtomicUsize::new(0), &AtomicUsize::new(0));
        let fs = &fs;
        std::thread::scope(|scope| {
            scope.spawn(move || {
                for i in 0..FILES {
                    begun.store(i + 1, Ordering::SeqCst);
                    fs.unlink(dir, &name(i), now).unwrap();
                    ended.store(i + 1, Ordering::SeqCst);
                }
            });
            while ended.load(Ordering::SeqCst) < FILES {
                let gone = ended.load(Ordering::SeqCst);
                let mut listed = [false; FILES];
                fs.read_dir(&fs.inode(dir).unwrap(), 0, &mut |entry| {
                    let i = std::str::from_utf8(entry.name).unwrap().parse();
                    let i: usize = i.unwrap();
                    assert_eq!((entry.name, entry.ino), (&name(i)[..], file));
                    assert!(!std::mem::replace(&mut listed[i], true), "{i} twice");
                    true
                })
                .unwrap();
                let going = begun.load(Ordering::SeqCst);
                assert!(!listed[..gone].contains(&true));
                assert!(!listed[going..].contains(&false));
            }
        });
    }
    fs.unmount().unwrap();
    assert_clean(&device.bytes());
}

/// On a disk that is full, who counts what a call may get beside others that
/// free blocks finds no more than there was before.
#[test]
fn freed_blocks_are_never_to_be_had_too_early() {
    const FILES: usize = 60;
    let device = Shared::new(small_image());
    let mut fs = Filesystem::mount(device.clone(), at(1_800_000_000)).unwrap();
    let now = at(1_800_000_001);
    for _ in 0..10 {
        let files: Vec<u32> = (0..FILES)
            .map(|_| {
                let node = new_node(NodeKind::Regular, 0);
                let ino = fs.create_unnamed(2, node, now).unwrap().ino;
                let _ = fs.allocate_unwritten(ino, 0, 60);
                ino
            })
            .collect();
        fs.commit().unwrap();
        let (fs, before) = (&fs, fs.stats().takeable_blocks());
        let left = &AtomicUsize::new(THREADS);
        std::thread::scope(|scope| {
            for files in files.chunks(FILES / THREADS) {
                scope.spawn(move || {
                    for &ino in files {
                        fs.release(ino, now).unwrap();
                    }
                    left.fetch_sub(1, Ordering::SeqCst);
                });
            }
            while left.load(Ordering::SeqCst) != 0 {
                let takeable = fs.stats().takeable_blocks();
                assert!(takeable <= before, "{takeable} blocks, not {before}");
            }
        });
    }
    fs.unmount().unwrap();
    assert_clean(&device.bytes());
}
