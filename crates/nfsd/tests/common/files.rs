//! A tree of files in memory that is served.

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

use buffer::Bytes;
use nfs::{
    attr::{Attributes, Bitmap, Filesystem, Fsid as Id, Kind, Owner, Time},
    handle::Handle,
    rpc::AUTH_SYS,
};
use nfsd::{
    answer::{Details, Entry},
    handle::{compose, parse, File, Fsid},
    limits::Limits,
    serve::Host,
    state::{Random, State},
    Outcome, Status,
};

pub const ROOT: usize = 0;

pub struct Node {
    pub kind: Kind,
    pub parent: usize,
    pub name: String,
    pub data: Vec<u8>,
}

/// Counts how many are open.
#[derive(Clone)]
pub struct Opened {
    pub node: usize,
    _count: Rc<()>,
}

pub struct Files {
    pub nodes: RefCell<Vec<Node>>,
    pub state: RefCell<State<Opened>>,
    pub now: Cell<u64>,
    random: Cell<u64>,
    count: Rc<()>,
    /// What the next look at a file comes to.
    pub failure: Cell<Option<Status>>,
}

impl Files {
    pub fn new(limits: Limits) -> Files {
        let root = Node {
            kind: Kind::Directory,
            parent: ROOT,
            name: String::new(),
            data: Vec::new(),
        };
        Files {
            nodes: RefCell::new(vec![root]),
            state: RefCell::new(State::new(limits, 77, Random([3, 4]))),
            now: Cell::new(1_000_000_000_000),
            random: Cell::new(0x1234_5678_9abc_def1),
            count: Rc::new(()),
            failure: Cell::new(None),
        }
    }

    pub fn add(&self, parent: usize, name: &str, kind: Kind, data: &[u8]) -> usize {
        let mut nodes = self.nodes.borrow_mut();
        nodes.push(Node {
            kind,
            parent,
            name: name.into(),
            data: data.into(),
        });
        nodes.len() - 1
    }

    pub fn wait(&self, time: u64) {
        self.now.set(self.now.get() + time);
    }

    /// How many files are open.
    pub fn open_count(&self) -> usize {
        Rc::strong_count(&self.count) - 1
    }

    pub fn handle_of(&self, node: usize) -> Handle {
        self.handle(&node).unwrap()
    }
}

impl Host for Files {
    type File = usize;
    type Open = Opened;

    fn with_state<T>(&self, work: impl FnOnce(&mut State<Opened>) -> T) -> T {
        work(&mut self.state.borrow_mut())
    }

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
        let nodes = self.nodes.borrow();
        let is_it = |node: &Node| node.parent == *directory && node.name.as_bytes() == name;
        let found = nodes.iter().skip(1).position(is_it);
        found.map(|at| at + 1).ok_or(Status::NOENT)
    }

    fn parent(&self, directory: &usize) -> Outcome<usize> {
        match *directory {
            ROOT => Err(Status::NOENT),
            node => Ok(self.nodes.borrow()[node].parent),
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
        let time = Time {
            seconds: 5,
            nanoseconds: 6,
        };
        Ok(Details {
            file: Attributes {
                has: self.supported(),
                kind: node.kind,
                change: 100 + *file as u64,
                size: node.data.len() as u64,
                fsid: Id { major: 1, minor: 2 },
                handle: self.handle(file)?,
                fileid: *file as u64 + 1,
                mode: 0o755,
                links: 1,
                owner: Owner::Number(1000),
                group: Owner::Number(0),
                modified: time,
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

    fn open(&self, file: &usize, access: u32) -> Outcome<Opened> {
        match access & 2 {
            0 => Ok(Opened {
                node: *file,
                _count: self.count.clone(),
            }),
            _ => Err(Status::ROFS),
        }
    }

    fn read(&self, file: &Opened, offset: u64, count: u32) -> Outcome<(Vec<Bytes>, bool)> {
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
        let nodes = self.nodes.borrow();
        for (at, node) in nodes.iter().enumerate().skip(1) {
            let place = at as u64 + 10;
            if node.parent != *directory || place <= cookie {
                continue;
            }
            let entry = Entry {
                cookie: place,
                name: node.name.as_bytes(),
                details: self.details(&at, wanted),
            };
            if !add(&entry) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn takes(&self, _file: &usize, flavor: u32) -> bool {
        flavor == AUTH_SYS
    }
}
