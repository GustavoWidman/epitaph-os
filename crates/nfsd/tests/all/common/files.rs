//! A tree of files in memory that is served.

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

use buffer::Bytes;
use nfs::{
    attr::{Attributes, Bitmap, Changes, Filesystem, Fsid as Id, Kind, NewTime, Owner, Time},
    handle::Handle,
    locks::Span,
    ops::{New, Operation, Range, Stable, Verifier},
    rpc::AUTH_SYS,
    xdr::View,
};
use nfsd::{
    answer::{Details, Entry},
    handle::{compose, parse, File, Fsid},
    limits::Limits,
    serve::{write_list, Home, Host, List, Written},
    state::{Held, Random, State},
    Outcome, Status,
};

use super::onward::go_on;

pub const ROOT: usize = 0;
pub const VERIFIER: Verifier = [9; 8];

pub struct Node {
    pub kind: Kind,
    pub data: Vec<u8>,
    pub mode: u32,
    pub times: [Time; 2],
    pub owner: u32,
    pub change: u64,
}

/// A file with its name in a directory.
#[derive(Clone)]
struct Named {
    directory: usize,
    name: Vec<u8>,
    node: usize,
}

/// Bytes from the first to the last one that an owner has locked. 0 is a program
/// here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Locked {
    pub node: usize,
    pub owner: u64,
    pub first: u64,
    pub last: u64,
    pub is_write: bool,
}

impl Locked {
    pub fn new(node: usize, owner: u64, span: &Span) -> Locked {
        let Range { start, len } = span.range;
        Locked {
            node,
            owner,
            first: start,
            last: start.saturating_add(len - 1),
            is_write: span.is_write,
        }
    }

    fn overlaps(&self, other: &Locked) -> bool {
        self.node == other.node && self.first <= other.last && other.first <= self.last
    }

    fn held(&self) -> Held {
        let range = Range {
            start: self.first,
            len: match self.last {
                u64::MAX => Range::TO_END,
                last => last - self.first + 1,
            },
        };
        Held {
            span: Span {
                range,
                is_write: self.is_write,
            },
            owner: (self.owner != 0).then_some(self.owner),
        }
    }
}

/// Counts how many are open.
#[derive(Clone)]
pub struct Opened {
    pub node: usize,
    access: u32,
    _count: Rc<()>,
}

pub struct Files {
    pub nodes: RefCell<Vec<Node>>,
    /// Those that are gone leave a hole, so that the others stay where they
    /// are.
    names: RefCell<Vec<Option<Named>>>,
    pub state: RefCell<State<Opened>>,
    pub now: Cell<u64>,
    random: Cell<u64>,
    count: Rc<()>,
    /// None of the same owner overlap.
    pub locks: RefCell<Vec<Locked>>,
    /// Names of clients who may have something back after the next restart, and
    /// of those of before the last one.
    pub listed: RefCell<Vec<Vec<u8>>>,
    pub before: RefCell<Vec<Vec<u8>>>,
    /// Whoever keeps the list says nothing for now.
    pub is_list_silent: Cell<bool>,
    /// Nobody may change a file who has it not open to write.
    pub is_read_only: Cell<bool>,
    /// What the next look at a file comes to.
    pub failure: Cell<Option<Status>>,
}

impl Files {
    pub fn new(limits: Limits) -> Files {
        Files {
            nodes: RefCell::new(vec![node(Kind::Directory, b"")]),
            names: RefCell::new(Vec::new()),
            state: RefCell::new(State::new(limits, 77, Random([3, 4]))),
            now: Cell::new(1_000_000_000_000),
            random: Cell::new(0x1234_5678_9abc_def1),
            count: Rc::new(()),
            locks: RefCell::new(Vec::new()),
            listed: RefCell::new(Vec::new()),
            before: RefCell::new(Vec::new()),
            is_list_silent: Cell::new(false),
            is_read_only: Cell::new(false),
            failure: Cell::new(None),
        }
    }

    pub fn add(&self, parent: usize, name: &str, kind: Kind, data: &[u8]) -> usize {
        self.nodes.borrow_mut().push(node(kind, data));
        let node = self.nodes.borrow().len() - 1;
        self.name(parent, name.as_bytes(), node);
        node
    }

    fn name(&self, directory: usize, name: &[u8], node: usize) {
        self.names.borrow_mut().push(Some(Named {
            directory,
            name: name.into(),
            node,
        }));
        self.nodes.borrow_mut()[directory].change += 1;
    }

    /// The place of a name.
    fn place(&self, directory: usize, name: &[u8]) -> Outcome<usize> {
        let names = self.names.borrow();
        let is_it = |one: &Named| one.directory == directory && one.name == name;
        let place = names.iter().position(|one| one.as_ref().is_some_and(is_it));
        place.ok_or(Status::NOENT)
    }

    /// All names of a directory, or of a file, are here.
    fn names(&self, is_it: impl Fn(&Named) -> bool) -> Vec<(usize, Named)> {
        let names = self.names.borrow();
        let all = names.iter().cloned().enumerate();
        let all = all.filter_map(|(place, one)| Some((place, one?)));
        all.filter(|(_, one)| is_it(one)).collect()
    }

    /// The server loses what it knew of its clients, but for their names.
    pub fn restart(&self) {
        let mut state = self.state.borrow_mut();
        *state = State::new(*state.limits(), 78, Random([5, 6]));
        self.locks.borrow_mut().retain(|one| one.owner == 0);
        let mut before = self.before.borrow_mut();
        before.append(&mut self.listed.borrow_mut());
        state.begin_grace(self.now.get(), before.clone()).unwrap();
    }

    /// Has another server go on in the place of this one.
    pub fn go_on(&self) {
        let mut state = self.state.borrow_mut();
        *state = go_on(&state, *state.limits(), self.now.get());
    }

    pub fn wait(&self, time: u64) {
        self.now.set(self.now.get() + time);
    }

    /// How many files are open.
    pub fn open_count(&self) -> usize {
        Rc::strong_count(&self.count) - 1
    }

    /// Whose lock is in the way of this one.
    pub fn against(&self, wanted: &Locked) -> Option<Held> {
        let locks = self.locks.borrow();
        let against = locks.iter().filter(|one| {
            one.owner != wanted.owner && one.overlaps(wanted) && (one.is_write || wanted.is_write)
        });
        against.min_by_key(|one| one.first).map(Locked::held)
    }

    /// Takes these bytes from what their owner has.
    pub fn cut(&self, gone: &Locked) {
        let mut locks = self.locks.borrow_mut();
        for one in std::mem::take(&mut *locks) {
            if one.owner != gone.owner || !one.overlaps(gone) {
                locks.push(one);
                continue;
            }
            if one.first < gone.first {
                let last = gone.first - 1;
                locks.push(Locked { last, ..one });
            }
            if one.last > gone.last {
                let first = gone.last + 1;
                locks.push(Locked { first, ..one });
            }
        }
    }

    fn runs(&self, node: usize, owner: u64) -> u32 {
        let locks = self.locks.borrow();
        let own = locks
            .iter()
            .filter(|one| one.node == node && one.owner == owner);
        own.count() as u32
    }

    pub fn handle_of(&self, node: usize) -> Handle {
        self.handle(&node).unwrap()
    }
}

fn node(kind: Kind, data: &[u8]) -> Node {
    Node {
        kind,
        data: data.into(),
        mode: 0o755,
        times: [Time {
            seconds: 5,
            nanoseconds: 6,
        }; 2],
        owner: 1000,
        change: 100,
    }
}

impl Home for Files {
    type Open = Opened;

    fn with_state<T>(&self, work: impl FnOnce(&mut State<Opened>) -> T) -> T {
        work(&mut self.state.borrow_mut())
    }

    fn unlock_all(&self, file: &Opened, owner: u64) {
        let mut locks = self.locks.borrow_mut();
        locks.retain(|one| (one.node, one.owner) != (file.node, owner));
    }

    fn update_list(&self) {
        write_list(self, self);
    }
}

impl List for Files {
    fn forget(&self, name: &[u8]) -> bool {
        if self.is_list_silent.get() {
            return false;
        }
        self.listed.borrow_mut().retain(|one| one != name);
        true
    }

    fn end_grace(&self) -> bool {
        if self.is_list_silent.get() {
            return false;
        }
        self.before.borrow_mut().clear();
        true
    }
}

impl Host for Files {
    type File = usize;

    fn asked(&self, _: Operation) {}

    fn now(&self) -> u64 {
        self.now.get()
    }

    fn random(&self) -> Random {
        let mut value = self.random.get();
        value ^= value << 13;
        value ^= value >> 7;
        value ^= value << 17;
        self.random.set(value);
        Random([value, !value])
    }

    fn name(&self) -> &[u8] {
        b"server"
    }

    fn root(&self) -> Outcome<usize> {
        Ok(ROOT)
    }

    fn find(&self, handle: &Handle) -> Outcome<usize> {
        let (export, file) = parse(handle)?;
        if export != Fsid::of_number(0) {
            return Err(Status::STALE);
        }
        let node = match file {
            File::Root => ROOT,
            File::Node { kind: 1, name } => {
                let name = name.try_into().map_err(|_| Status::STALE)?;
                u64::from_le_bytes(name) as usize
            }
            File::Node { .. } => return Err(Status::STALE),
        };
        match node < self.nodes.borrow().len() {
            true => Ok(node),
            false => Err(Status::STALE),
        }
    }

    fn handle(&self, file: &usize) -> Outcome<Handle> {
        let name = (*file as u64).to_le_bytes();
        let file = match *file {
            ROOT => File::Root,
            _ => File::Node {
                kind: 1,
                name: &name,
            },
        };
        compose(&Fsid::of_number(0), file).ok_or(Status::SERVERFAULT)
    }

    fn kind(&self, file: &usize) -> Kind {
        self.nodes.borrow()[*file].kind
    }

    fn look_up(&self, directory: &usize, name: &[u8]) -> Outcome<usize> {
        let place = self.place(*directory, name)?;
        let names = self.names.borrow();
        Ok(names[place].as_ref().unwrap().node)
    }

    fn parent(&self, directory: &usize) -> Outcome<usize> {
        match *directory {
            ROOT => Err(Status::NOENT),
            node => {
                let names = self.names(|one| one.node == node);
                Ok(names.first().ok_or(Status::STALE)?.1.directory)
            }
        }
    }

    fn supported(&self) -> Bitmap {
        let known = Attributes::ALL.words();
        let own = Bitmap::of(&[
            nfs::attr::Attribute::FILEHANDLE,
            nfs::attr::Attribute::RDATTR_ERROR,
        ]);
        let words = [Filesystem::LIMITS, Filesystem::ROOM, own].map(Bitmap::words);
        let all = words.into_iter().fold(known, |mut all, words| {
            all.iter_mut().zip(words).for_each(|(all, one)| *all |= one);
            all
        });
        Bitmap::of_words(all)
    }

    fn details(&self, file: &usize, _wanted: Bitmap) -> Outcome<Details> {
        if let Some(status) = self.failure.take() {
            return Err(status);
        }
        let nodes = self.nodes.borrow();
        let node = &nodes[*file];
        Ok(Details {
            file: Attributes {
                has: self.supported(),
                kind: node.kind,
                change: node.change,
                size: node.data.len() as u64,
                fsid: Id { major: 1, minor: 2 },
                handle: self.handle(file)?,
                fileid: *file as u64 + 1,
                mode: node.mode,
                links: self.names(|one| one.node == *file).len() as u32,
                owner: Owner::Number(node.owner),
                group: Owner::Number(0),
                accessed: node.times[0],
                modified: node.times[1],
                ..Attributes::NONE
            },
            filesystem: Filesystem {
                has: self.supported(),
                supported: self.supported(),
                lease: 90,
                most_name: 255,
                ..Filesystem::default()
            },
        })
    }

    fn access(&self, _file: &usize) -> Outcome<u32> {
        Ok(0x23)
    }

    fn read_link(&self, file: &usize) -> Outcome<Vec<u8>> {
        Ok(self.nodes.borrow()[*file].data.clone())
    }

    fn open(&self, file: &usize, access: u32, _is_open: bool) -> Outcome<Opened> {
        Ok(Opened {
            node: *file,
            access,
            _count: self.count.clone(),
        })
    }

    fn read(&self, file: &Opened, offset: u64, count: u32) -> Outcome<(Vec<Bytes>, bool)> {
        assert_ne!(file.access & 1, 0);
        let nodes = self.nodes.borrow();
        let data = &nodes[file.node].data;
        let start = (offset as usize).min(data.len());
        let end = (start + count as usize).min(data.len());
        // In pieces, as pages would be.
        let pieces = data[start..end].chunks(1000).map(Bytes::copy_from);
        Ok((pieces.collect(), end == data.len()))
    }

    fn list(
        &self,
        directory: &usize,
        cookie: u64,
        wanted: Bitmap,
        add: &mut dyn FnMut(&Entry<'_>) -> bool,
    ) -> Outcome<bool> {
        for (at, one) in self.names(|one| one.directory == *directory) {
            let place = at as u64 + 11;
            if place <= cookie {
                continue;
            }
            let entry = Entry {
                cookie: place,
                name: &one.name,
                details: self.details(&one.node, wanted),
            };
            if !add(&entry) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn make(
        &self,
        directory: &usize,
        name: &[u8],
        changes: &Changes,
        access: u32,
    ) -> Outcome<(usize, Opened, Bitmap)> {
        if self.place(*directory, name).is_ok() {
            return Err(Status::EXIST);
        }
        self.nodes.borrow_mut().push(node(Kind::Regular, b""));
        let node = self.nodes.borrow().len() - 1;
        self.set(&node, None, changes)?;
        self.name(*directory, name, node);
        Ok((node, self.open(&node, access, false)?, changes.bitmap()))
    }

    fn write(
        &self,
        _: &usize,
        file: &Opened,
        offset: u64,
        data: View<'_>,
        stable: Stable,
    ) -> Outcome<Written> {
        assert_ne!(file.access & 2, 0);
        let bytes = data.to_vec().unwrap();
        let end = offset as usize + bytes.len();
        if end > 1 << 20 {
            return Err(Status::NOSPC);
        }
        let node = &mut self.nodes.borrow_mut()[file.node];
        if end > node.data.len() {
            node.data.resize(end, 0);
        }
        node.data[offset as usize..end].copy_from_slice(&bytes);
        node.change += 1;
        Ok(Written {
            count: bytes.len() as u32,
            stable,
            verifier: VERIFIER,
        })
    }

    fn commit(&self, _file: &usize, _offset: u64, _count: u32) -> Outcome<Verifier> {
        Ok(VERIFIER)
    }

    fn create(
        &self,
        directory: &usize,
        name: &[u8],
        new: New<'_>,
        changes: &Changes,
    ) -> Outcome<(usize, Bitmap)> {
        if self.place(*directory, name).is_ok() {
            return Err(Status::EXIST);
        }
        let made = match new {
            New::Directory => node(Kind::Directory, b""),
            New::Link(target) => node(Kind::Link, target),
            New::Fifo => node(Kind::Fifo, b""),
            _ => return Err(Status::PERM),
        };
        self.nodes.borrow_mut().push(made);
        let node = self.nodes.borrow().len() - 1;
        self.set(&node, None, changes)?;
        self.name(*directory, name, node);
        Ok((node, changes.bitmap()))
    }

    fn link(&self, file: &usize, directory: &usize, name: &[u8]) -> Outcome<()> {
        if self.place(*directory, name).is_ok() {
            return Err(Status::EXIST);
        }
        self.name(*directory, name, *file);
        Ok(())
    }

    fn remove(&self, directory: &usize, name: &[u8]) -> Outcome<()> {
        let node = self.look_up(directory, name)?;
        if !self.names(|one| one.directory == node).is_empty() {
            return Err(Status::NOTEMPTY);
        }
        let place = self.place(*directory, name)?;
        self.names.borrow_mut()[place] = None;
        self.nodes.borrow_mut()[*directory].change += 1;
        Ok(())
    }

    fn rename(&self, from: (&usize, &[u8]), to: (&usize, &[u8])) -> Outcome<()> {
        let node = self.look_up(from.0, from.1)?;
        if self.place(*to.0, to.1).is_ok() {
            self.remove(to.0, to.1)?;
        }
        self.name(*to.0, to.1, node);
        let place = self.place(*from.0, from.1)?;
        self.names.borrow_mut()[place] = None;
        self.nodes.borrow_mut()[*from.0].change += 1;
        Ok(())
    }

    fn set(&self, file: &usize, open: Option<&Opened>, changes: &Changes) -> Outcome<()> {
        assert!(open.is_none_or(|open| open.access & 2 != 0));
        if open.is_none() && self.is_read_only.get() {
            return Err(Status::ACCESS);
        }
        let mut nodes = self.nodes.borrow_mut();
        let node = &mut nodes[*file];
        if let Some(size) = changes.size {
            if size > 1 << 20 {
                return Err(Status::FBIG);
            }
            node.data.resize(size as usize, 0);
        }
        node.mode = changes.mode.unwrap_or(node.mode);
        node.owner = changes.owner.unwrap_or(node.owner);
        for (time, new) in node
            .times
            .iter_mut()
            .zip([changes.accessed, changes.modified])
        {
            if let Some(NewTime::At(new)) = new {
                *time = new;
            }
        }
        node.change += 1;
        Ok(())
    }

    fn lock(&self, file: &Opened, owner: u64, span: &Span) -> Outcome<Result<u32, Held>> {
        let wanted = Locked::new(file.node, owner, span);
        if let Some(held) = self.against(&wanted) {
            return Ok(Err(held));
        }
        self.cut(&wanted);
        self.locks.borrow_mut().push(wanted);
        Ok(Ok(self.runs(file.node, owner)))
    }

    fn unlock(&self, file: &Opened, owner: u64, range: Range) -> Outcome<u32> {
        let is_write = false;
        self.cut(&Locked::new(file.node, owner, &Span { range, is_write }));
        Ok(self.runs(file.node, owner))
    }

    fn remember(&self, name: &[u8]) -> Outcome<()> {
        self.listed.borrow_mut().push(name.into());
        Ok(())
    }

    fn find_lock(&self, file: &usize, owner: Option<u64>, span: &Span) -> Outcome<Option<Held>> {
        // Nobody has this number.
        let owner = owner.unwrap_or(u64::MAX);
        Ok(self.against(&Locked::new(*file, owner, span)))
    }

    fn takes(&self, _file: &usize, flavor: u32) -> bool {
        flavor == AUTH_SYS
    }
}
