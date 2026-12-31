//! A filesystem in memory that a test serves through `/dev/fuse`. It answers
//! as it should until the test says otherwise: each request goes by a hook
//! that may answer it, wrongly if it likes, or leave it without an answer.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Error, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{SystemTime, UNIX_EPOCH};

use fuse::proto::{fattr, *};

use crate::namespaces::{must, umount};
use crate::raw::{at, call, text, Sys};
use crate::raw::{EBUSY, EEXIST, EINVAL, ENODATA, ENOENT, ENOSYS, ENOTDIR, ENOTEMPTY, ERANGE};
use crate::supervise::until;
use crate::sys;

pub const S_IFMT: u32 = 0o170000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFLNK: u32 = 0o120000;

const ENODEV: i32 = 19;
const ECONNABORTED: i32 = 103;
const RENAME_NOREPLACE: u32 = 1;
const RENAME_EXCHANGE: u32 = 2;
const XATTR_CREATE: u32 = 1;
const XATTR_REPLACE: u32 = 2;
const HOLE: u32 = 2;
const KEEP_SIZE: u32 = 1;

/// How the server and its mount are set up.
#[derive(Clone)]
pub struct Setup {
    /// Of `fuse::proto::flags`, those it asks for.
    pub flags: u64,
    pub minor: u32,
    pub max_write: u32,
    /// The mount options after the ones that every mount has.
    pub options: String,
    /// The flags of the mount.
    pub mount_flags: u64,
    /// For how many seconds the kernel may trust names and attributes.
    pub entry_valid: u64,
    pub attr_valid: u64,
    /// Whether it says for how long a name is not there.
    pub knows_absence: bool,
    /// What it says of each file that it opens.
    pub open_flags: u32,
    /// Who the filesystem belongs to.
    pub owner: (u32, u32),
    /// Whether its end may cut off a request that the server is about to read.
    pub may_be_cut_off: bool,
}

impl Default for Setup {
    fn default() -> Setup {
        Setup {
            flags: flags::ASYNC_READ | flags::BIG_WRITES | flags::ATOMIC_O_TRUNC,
            minor: 31,
            max_write: 128 << 10,
            options: String::new(),
            mount_flags: 0,
            entry_valid: 0,
            attr_valid: 0,
            knows_absence: false,
            open_flags: 0,
            owner: (0, 0),
            may_be_cut_off: false,
        }
    }
}

/// A request, as it came.
#[derive(Clone, Debug)]
pub struct Call {
    pub header: InHeader,
    /// What follows the header.
    pub body: Vec<u8>,
}

impl Call {
    pub fn is(&self, op: Opcode) -> bool {
        self.header.opcode == op as u32
    }

    /// The structure that the request starts with.
    pub fn head<T: Wire>(&self) -> T {
        T::read(&self.body).unwrap_or_else(|| crate::fail(format!("a short request: {self:?}")))
    }

    /// The names that follow the first `skip` bytes.
    pub fn names(&self, skip: usize) -> Vec<String> {
        let mut parts: Vec<_> = self.body[skip..].split(|&byte| byte == 0).collect();
        // What follows the last zero is no name.
        parts.pop();
        let own = |name: &&[u8]| String::from_utf8_lossy(name).into_owned();
        parts.iter().map(own).collect()
    }

    pub fn name(&self, skip: usize) -> String {
        self.names(skip).into_iter().next().unwrap_or_default()
    }

    /// The name of a file in a directory that the request is about, if there
    /// is one.
    fn child(&self) -> Option<String> {
        let skip = match self.header.opcode {
            op if op == Opcode::Lookup as u32 => 0,
            op if op == Opcode::Unlink as u32 || op == Opcode::Rmdir as u32 => 0,
            op if op == Opcode::Mknod as u32 => MknodIn::SIZE,
            op if op == Opcode::Mkdir as u32 => MkdirIn::SIZE,
            op if op == Opcode::Create as u32 => CreateIn::SIZE,
            _ => return None,
        };
        Some(self.name(skip))
    }
}

/// What the server does with a request.
#[derive(Clone, Debug)]
pub enum Answer {
    /// It worked, with these bytes.
    Ok(Vec<u8>),
    /// It failed with this error, which is positive.
    Fail(i32),
    /// All that is written, header included, whatever it is.
    Bytes(Vec<u8>),
    /// Nothing: the request needs no answer or gets none for now.
    None,
}

pub fn done(value: &impl Wire) -> Answer {
    Answer::Ok(value.to_bytes())
}

/// Sees each request before the server answers it, and may answer it.
pub type Hook = Box<dyn FnMut(&Call, &mut Tree) -> Option<Answer> + Send>;

/// A hook that leaves everything to the server.
pub fn honest() -> Hook {
    Box::new(|_, _| None)
}

#[derive(Clone, Debug, Default)]
pub struct Node {
    pub mode: u32,
    pub nlink: u32,
    pub owner: (u32, u32),
    pub rdev: u32,
    /// The contents of a file, or where a link leads.
    pub data: Vec<u8>,
    pub names: BTreeMap<String, u64>,
    pub parent: u64,
    pub xattrs: BTreeMap<String, Vec<u8>>,
    /// When it was read, written and changed, in seconds and nanoseconds.
    pub times: [(u64, u32); 3],
    /// The references that the kernel has to it.
    pub lookups: u64,
}

/// The files of the server.
pub struct Tree {
    pub setup: Setup,
    pub nodes: BTreeMap<u64, Node>,
    next: u64,
}

fn now() -> (u64, u32) {
    let now = must(SystemTime::now().duration_since(UNIX_EPOCH), "the time");
    (now.as_secs(), now.subsec_nanos())
}

impl Tree {
    fn new(setup: Setup) -> Tree {
        let mut tree = Tree {
            setup,
            nodes: BTreeMap::new(),
            next: ROOT,
        };
        tree.add(S_IFDIR | 0o755, tree.setup.owner);
        tree
    }

    fn add(&mut self, mode: u32, owner: (u32, u32)) -> u64 {
        let id = self.next;
        self.next += 1;
        let is_dir = mode & S_IFMT == S_IFDIR;
        let node = Node {
            mode,
            owner,
            nlink: if is_dir { 2 } else { 1 },
            times: [now(); 3],
            parent: ROOT,
            ..Node::default()
        };
        self.nodes.insert(id, node);
        id
    }

    /// Puts a file with `data` at `path`, below directories that are there,
    /// and gives its number.
    pub fn put(&mut self, path: &str, mode: u32, data: &[u8]) -> u64 {
        let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
        let dir = self.find(dir);
        let id = self.add(mode, self.setup.owner);
        self.node(id).data = data.to_vec();
        self.link(dir, name, id);
        id
    }

    /// The number of the file at `path`.
    pub fn find(&self, path: &str) -> u64 {
        let step = |at: u64, name: &str| match self.nodes[&at].names.get(name) {
            Some(&id) => id,
            None => crate::fail(format!("the server has no {path}")),
        };
        path.split('/')
            .filter(|name| !name.is_empty())
            .fold(ROOT, step)
    }

    pub fn node(&mut self, id: u64) -> &mut Node {
        let missing = || crate::fail(format!("a request about node {id}, which is gone"));
        self.nodes.get_mut(&id).unwrap_or_else(missing)
    }

    /// The file at `path`.
    pub fn at(&mut self, path: &str) -> &mut Node {
        let id = self.find(path);
        self.node(id)
    }

    fn link(&mut self, dir: u64, name: &str, id: u64) {
        self.node(id).parent = dir;
        let is_dir = self.is_dir(id);
        let parent = self.node(dir);
        parent.names.insert(name.to_string(), id);
        parent.nlink += u32::from(is_dir);
        (parent.times[1], parent.times[2]) = (now(), now());
    }

    fn unlink(&mut self, dir: u64, name: &str) {
        let Some(id) = self.node(dir).names.remove(name) else {
            return;
        };
        let is_dir = self.is_dir(id);
        self.node(dir).nlink -= u32::from(is_dir);
        let node = self.node(id);
        node.nlink -= if is_dir { 2 } else { 1 };
        node.times[2] = now();
        self.collect(id);
    }

    /// Takes a file away that somebody else than the kernel removed.
    pub fn remove(&mut self, path: &str) {
        let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
        let dir = self.find(dir);
        self.unlink(dir, name);
    }

    fn is_dir(&mut self, id: u64) -> bool {
        self.node(id).mode & S_IFMT == S_IFDIR
    }

    /// Lets go of a file without a name that the kernel knows no more.
    fn collect(&mut self, id: u64) {
        if self.nodes[&id].nlink == 0 && self.nodes[&id].lookups == 0 {
            self.nodes.remove(&id);
        }
    }

    pub fn attr(&self, id: u64) -> Attr {
        let node = &self.nodes[&id];
        let [atime, mtime, ctime] = node.times;
        Attr {
            // Unlike the node's number, so that no mix-up goes by unseen.
            ino: id + 1000,
            size: node.data.len() as u64,
            blocks: node.data.len().div_ceil(512) as u64,
            atime: atime.0,
            mtime: mtime.0,
            ctime: ctime.0,
            atime_nsec: atime.1,
            mtime_nsec: mtime.1,
            ctime_nsec: ctime.1,
            mode: node.mode,
            nlink: node.nlink,
            uid: node.owner.0,
            gid: node.owner.1,
            rdev: node.rdev,
            blksize: 4096,
            flags: 0,
        }
    }

    pub fn attributes(&self, id: u64) -> AttrOut {
        AttrOut {
            valid: self.setup.attr_valid,
            attr: self.attr(id),
            ..AttrOut::default()
        }
    }

    /// What a lookup says of a file, which the kernel holds once more.
    pub fn entry(&mut self, id: u64) -> EntryOut {
        self.node(id).lookups += 1;
        EntryOut {
            nodeid: id,
            generation: 1,
            entry_valid: self.setup.entry_valid,
            attr_valid: self.setup.attr_valid,
            attr: self.attr(id),
            ..EntryOut::default()
        }
    }

    fn forget(&mut self, id: u64, count: u64) {
        if id >= self.next {
            // A test made it up.
            return;
        }
        let node = self.node(id);
        match node.lookups.checked_sub(count) {
            Some(left) => node.lookups = left,
            None if id == ROOT => {}
            None => crate::fail(format!("node {id} was forgotten too often")),
        }
        self.collect(id);
    }

    fn answer(&mut self, call: &Call) -> Answer {
        self.try_answer(call).unwrap_or_else(Answer::Fail)
    }

    fn try_answer(&mut self, call: &Call) -> Result<Answer, i32> {
        let id = call.header.nodeid;
        let is = |op| call.is(op);
        let nothing = Ok(Answer::Ok(Vec::new()));
        if is(Opcode::Init) {
            return Ok(self.init());
        }
        // It is about no file.
        if is(Opcode::Destroy) {
            return nothing;
        }
        if is(Opcode::Forget) {
            self.forget(id, call.head::<ForgetIn>().nlookup);
            return Ok(Answer::None);
        }
        if is(Opcode::BatchForget) {
            let mut rest = &call.body[BatchForgetIn::SIZE..];
            while let Some(one) = Forget::take(&mut rest) {
                self.forget(one.nodeid, one.nlookup);
            }
            return Ok(Answer::None);
        }
        if is(Opcode::Interrupt) || is(Opcode::NotifyReply) {
            return Ok(Answer::None);
        }
        if is(Opcode::Lookup) {
            return self.lookup(id, &call.name(0));
        }
        if is(Opcode::Getattr) {
            return Ok(done(&self.attributes(id)));
        }
        if is(Opcode::Setattr) {
            self.set(id, &call.head());
            return Ok(done(&self.attributes(id)));
        }
        if is(Opcode::Readlink) {
            return Ok(Answer::Ok(self.node(id).data.clone()));
        }
        if is(Opcode::Statfs) {
            return Ok(done(&StatfsOut {
                blocks: 1 << 20,
                bfree: 1 << 19,
                bavail: 1 << 18,
                files: 1 << 10,
                ffree: 1 << 9,
                bsize: 4096,
                namelen: 255,
                frsize: 4096,
                ..StatfsOut::default()
            }));
        }
        if let Some(answer) = self.change_names(call)? {
            return Ok(answer);
        }
        if let Some(answer) = self.use_file(call)? {
            return Ok(answer);
        }
        if let Some(answer) = self.use_xattr(call)? {
            return Ok(answer);
        }
        let is_empty = [
            Opcode::Release,
            Opcode::Releasedir,
            Opcode::Flush,
            Opcode::Fsync,
            Opcode::Fsyncdir,
            Opcode::Syncfs,
        ];
        match is_empty.into_iter().any(is) {
            true => nothing,
            false => Err(ENOSYS),
        }
    }

    fn init(&self) -> Answer {
        let setup = &self.setup;
        let all = setup.flags | flags::INIT_EXT | flags::MAX_PAGES;
        done(&InitOut {
            major: MAJOR,
            minor: setup.minor,
            max_readahead: 128 << 10,
            flags: all as u32,
            flags2: (all >> 32) as u32,
            max_background: 12,
            congestion_threshold: 9,
            max_write: setup.max_write,
            max_pages: (setup.max_write / 4096) as u16,
            time_gran: 1,
            ..InitOut::default()
        })
    }

    fn lookup(&mut self, dir: u64, name: &str) -> Result<Answer, i32> {
        if !self.is_dir(dir) {
            return Err(ENOTDIR);
        }
        let known = self.node(dir).names.get(name).copied();
        match known {
            Some(id) => Ok(done(&self.entry(id))),
            None if self.setup.knows_absence => Ok(done(&EntryOut {
                entry_valid: self.setup.entry_valid,
                ..EntryOut::default()
            })),
            None => Err(ENOENT),
        }
    }

    fn set(&mut self, id: u64, change: &SetattrIn) {
        let has = |bit| change.valid & bit != 0;
        let node = self.node(id);
        if has(fattr::MODE) {
            node.mode = node.mode & S_IFMT | change.mode & 0o7777;
        }
        if has(fattr::UID) {
            node.owner.0 = change.uid;
        }
        if has(fattr::GID) {
            node.owner.1 = change.gid;
        }
        if has(fattr::SIZE) {
            node.data.resize(change.size as usize, 0);
            node.times[1] = now();
        }
        for (bit, is_now, at, sec, nsec) in [
            (
                fattr::ATIME,
                fattr::ATIME_NOW,
                0,
                change.atime,
                change.atime_nsec,
            ),
            (
                fattr::MTIME,
                fattr::MTIME_NOW,
                1,
                change.mtime,
                change.mtime_nsec,
            ),
        ] {
            if has(bit) {
                node.times[at] = if has(is_now) { now() } else { (sec, nsec) };
            }
        }
        node.times[2] = match has(fattr::CTIME) {
            true => (change.ctime, change.ctime_nsec),
            false => now(),
        };
    }

    /// A new file at `name` in `dir`, for the caller of the request.
    fn make(&mut self, call: &Call, name: &str, mode: u32, data: Vec<u8>) -> Result<u64, i32> {
        let dir = call.header.nodeid;
        if self.node(dir).names.contains_key(name) {
            return Err(EEXIST);
        }
        let id = self.add(mode, (call.header.uid, call.header.gid));
        self.node(id).data = data;
        self.link(dir, name, id);
        Ok(id)
    }

    fn change_names(&mut self, call: &Call) -> Result<Option<Answer>, i32> {
        let dir = call.header.nodeid;
        let empty = Some(Answer::Ok(Vec::new()));
        let made = if call.is(Opcode::Mknod) {
            let how: MknodIn = call.head();
            let id = self.make(call, &call.name(MknodIn::SIZE), how.mode, Vec::new())?;
            self.node(id).rdev = how.rdev;
            id
        } else if call.is(Opcode::Mkdir) {
            let mode = call.head::<MkdirIn>().mode & 0o7777;
            self.make(call, &call.name(MkdirIn::SIZE), S_IFDIR | mode, Vec::new())?
        } else if call.is(Opcode::Symlink) {
            let names = call.names(0);
            let target = names[1].clone().into_bytes();
            self.make(call, &names[0], S_IFLNK | 0o777, target)?
        } else if call.is(Opcode::Link) {
            let (id, name) = (call.head::<LinkIn>().oldnodeid, call.name(LinkIn::SIZE));
            if self.node(dir).names.contains_key(&name) {
                return Err(EEXIST);
            }
            self.node(id).nlink += 1;
            self.link(dir, &name, id);
            id
        } else if call.is(Opcode::Unlink) || call.is(Opcode::Rmdir) {
            let name = call.name(0);
            let known = self.node(dir).names.get(&name).copied();
            let id = known.ok_or(ENOENT)?;
            if call.is(Opcode::Rmdir) && !self.node(id).names.is_empty() {
                return Err(ENOTEMPTY);
            }
            self.unlink(dir, &name);
            return Ok(empty);
        } else if call.is(Opcode::Rename) {
            let to = call.head::<RenameIn>().newdir;
            self.rename(dir, to, &call.names(RenameIn::SIZE), 0)?;
            return Ok(empty);
        } else if call.is(Opcode::Rename2) {
            let how: Rename2In = call.head();
            self.rename(dir, how.newdir, &call.names(Rename2In::SIZE), how.flags)?;
            return Ok(empty);
        } else {
            return Ok(None);
        };
        Ok(Some(done(&self.entry(made))))
    }

    fn rename(&mut self, dir: u64, to: u64, names: &[String], how: u32) -> Result<(), i32> {
        let (old, new) = (&names[0], &names[1]);
        let known = self.node(dir).names.get(old).copied();
        let id = known.ok_or(ENOENT)?;
        let other = self.node(to).names.get(new).copied();
        match (how, other) {
            (RENAME_NOREPLACE, Some(_)) => return Err(EEXIST),
            (RENAME_EXCHANGE, None) => return Err(ENOENT),
            (RENAME_EXCHANGE, Some(other)) => {
                self.node(dir).names.insert(old.clone(), other);
                self.node(to).names.insert(new.clone(), id);
                self.node(other).parent = dir;
                self.node(id).parent = to;
                return Ok(());
            }
            (0 | RENAME_NOREPLACE, _) => {}
            _ => return Err(EINVAL),
        }
        if other == Some(id) {
            return Ok(());
        }
        self.unlink(to, new);
        // The file keeps its links while it moves.
        let is_dir = self.is_dir(id);
        self.node(dir).names.remove(old);
        self.node(dir).nlink -= u32::from(is_dir);
        self.link(to, new, id);
        Ok(())
    }

    fn use_file(&mut self, call: &Call) -> Result<Option<Answer>, i32> {
        let id = call.header.nodeid;
        let opened = |setup: &Setup, id: u64| OpenOut {
            fh: id << 8,
            open_flags: setup.open_flags,
            backing_id: 0,
        };
        let answer = if call.is(Opcode::Open) || call.is(Opcode::Opendir) {
            const O_TRUNC: u32 = 0o1000;
            if call.head::<OpenIn>().flags & O_TRUNC != 0 {
                self.node(id).data.clear();
            }
            done(&opened(&self.setup, id))
        } else if call.is(Opcode::Create) {
            let how: CreateIn = call.head();
            let id = self.make(call, &call.name(CreateIn::SIZE), how.mode, Vec::new())?;
            let mut out = self.entry(id).to_bytes();
            opened(&self.setup, id).put(&mut out);
            Answer::Ok(out)
        } else if call.is(Opcode::Read) {
            let how: ReadIn = call.head();
            let node = self.node(id);
            let rest = node.data.get(how.offset as usize..).unwrap_or_default();
            Answer::Ok(rest[..rest.len().min(how.size as usize)].to_vec())
        } else if call.is(Opcode::Write) {
            let how: WriteIn = call.head();
            let bytes = &call.body[WriteIn::SIZE..][..how.size as usize];
            let (start, end) = (how.offset as usize, how.offset as usize + bytes.len());
            let node = self.node(id);
            node.data.resize(node.data.len().max(end), 0);
            node.data[start..end].copy_from_slice(bytes);
            (node.times[1], node.times[2]) = (now(), now());
            done(&WriteOut {
                size: how.size,
                padding: 0,
            })
        } else if call.is(Opcode::Readdir) || call.is(Opcode::Readdirplus) {
            self.list(id, &call.head(), call.is(Opcode::Readdirplus))
        } else if call.is(Opcode::Fallocate) {
            let how: FallocateIn = call.head();
            let (start, end) = (how.offset as usize, (how.offset + how.length) as usize);
            let data = &mut self.node(id).data;
            if how.mode & KEEP_SIZE == 0 {
                data.resize(data.len().max(end), 0);
            }
            if how.mode & HOLE != 0 {
                let end = end.min(data.len());
                data[start.min(end)..end].fill(0);
            }
            Answer::Ok(Vec::new())
        } else {
            return Ok(None);
        };
        Ok(Some(answer))
    }

    /// The entries of a directory from the offset on that fit.
    fn list(&mut self, id: u64, how: &ReadIn, is_plus: bool) -> Answer {
        let node = self.node(id);
        let mut all = vec![(".".to_string(), id), ("..".to_string(), node.parent)];
        all.extend(node.names.iter().map(|(name, &id)| (name.clone(), id)));
        let mut out = Vec::new();
        for (at, (name, id)) in all.iter().enumerate().skip(how.offset as usize) {
            let mut one = Vec::new();
            let is_child = at >= 2;
            if is_plus {
                // The kernel holds each child once more, not the directory.
                let entry = match is_child {
                    true => self.entry(*id),
                    false => EntryOut::default(),
                };
                entry.put(&mut one);
            }
            Dirent {
                ino: id + 1000,
                off: at as u64 + 1,
                namelen: name.len() as u32,
                kind: self.nodes[id].mode >> 12,
            }
            .put(&mut one);
            one.extend(name.as_bytes());
            one.resize(one.len().next_multiple_of(8), 0);
            if out.len() + one.len() > how.size as usize {
                if is_plus && is_child {
                    self.node(*id).lookups -= 1;
                }
                break;
            }
            out.extend(one);
        }
        Answer::Ok(out)
    }

    fn use_xattr(&mut self, call: &Call) -> Result<Option<Answer>, i32> {
        let has_ext = self.setup.flags & flags::SETXATTR_EXT != 0;
        let xattrs = &mut self.node(call.header.nodeid).xattrs;
        let sized = |value: Vec<u8>, room: u32| match room {
            0 => Ok(done(&GetxattrOut {
                size: value.len() as u32,
                padding: 0,
            })),
            _ if value.len() > room as usize => Err(ERANGE),
            _ => Ok(Answer::Ok(value)),
        };
        let answer = if call.is(Opcode::Setxattr) {
            let [size, how] = call.head::<[u32; 2]>();
            let skip = if has_ext {
                SetxattrIn::SIZE
            } else {
                OLD_SETXATTR
            };
            let name = call.name(skip);
            match xattrs.contains_key(&name) {
                true if how & XATTR_CREATE != 0 => return Err(EEXIST),
                false if how & XATTR_REPLACE != 0 => return Err(ENODATA),
                _ => {}
            }
            let value = &call.body[skip + name.len() + 1..][..size as usize];
            xattrs.insert(name, value.to_vec());
            Answer::Ok(Vec::new())
        } else if call.is(Opcode::Getxattr) {
            let value = xattrs.get(&call.name(GetxattrIn::SIZE)).ok_or(ENODATA)?;
            sized(value.clone(), call.head::<GetxattrIn>().size)?
        } else if call.is(Opcode::Listxattr) {
            let mut names = Vec::new();
            for name in xattrs.keys() {
                names.extend(name.as_bytes());
                names.push(0);
            }
            sized(names, call.head::<GetxattrIn>().size)?
        } else if call.is(Opcode::Removexattr) {
            xattrs.remove(&call.name(0)).ok_or(ENODATA)?;
            Answer::Ok(Vec::new())
        } else {
            return Ok(None);
        };
        Ok(Some(answer))
    }
}

pub fn open_device() -> File {
    let open = OpenOptions::new().read(true).write(true).open("/dev/fuse");
    must(open, "/dev/fuse")
}

/// Mounts the filesystem of the server that has `device` on `on`.
pub fn mount(device: &File, on: &str, setup: &Setup) -> Result<u64, i32> {
    let options = options(device, setup);
    mount_with(on, "fuse.served", setup.mount_flags, &options)
}

/// The same of one on the block device `disk`.
pub fn mount_disk(device: &File, disk: &str, on: &str, setup: &Setup) -> Result<u64, i32> {
    let options = options(device, setup);
    mount_from(disk, on, "fuseblk.served", setup.mount_flags, &options)
}

fn options(device: &File, setup: &Setup) -> String {
    let (user, group) = setup.owner;
    format!(
        "fd={},rootmode=40000,user_id={user},group_id={group}{}{}",
        device.as_raw_fd(),
        if setup.options.is_empty() { "" } else { "," },
        setup.options,
    )
}

pub fn mount_with(on: &str, kind: &str, flags: u64, options: &str) -> Result<u64, i32> {
    mount_from("served", on, kind, flags, options)
}

fn mount_from(source: &str, on: &str, kind: &str, flags: u64, options: &str) -> Result<u64, i32> {
    let (name, on, kind, options) = (text(source), text(on), text(kind), text(options));
    let args = [at(&name), at(&on), at(&kind), flags, at(&options)];
    call(Sys::mount, args)
}

/// The directory of fusectl for the filesystem on `on`: its name is the minor
/// number of the device that the files are on.
pub fn connection(control: &str, on: &str) -> String {
    let dev = must(std::fs::metadata(on), on).dev();
    format!("{control}/{}", dev & 0xff | dev >> 12 & 0xfff00)
}

/// The next request, or none once the filesystem is gone.
pub fn take(device: &File, room: &mut [u8]) -> Option<Call> {
    take_until(device, room, &[ENODEV])
}

/// The next request, or none once a read fails with one of `ends`.
fn take_until(mut device: &File, room: &mut [u8], ends: &[i32]) -> Option<Call> {
    loop {
        let len = match device.read(room) {
            Ok(len) => len,
            Err(err) if err.raw_os_error().is_some_and(|err| ends.contains(&err)) => return None,
            // The request was interrupted before it was read.
            Err(err) if matches!(err.raw_os_error(), Some(ENOENT | sys::EINTR)) => continue,
            Err(err) => crate::fail(format!("a read of the device failed: {err}")),
        };
        let header = must(InHeader::read(&room[..len]).ok_or("too short"), "a request");
        if header.len as usize != len {
            crate::fail(format!("{header:?} came with {len} bytes"));
        }
        return Some(Call {
            header,
            body: room[InHeader::SIZE..len].to_vec(),
        });
    }
}

/// Writes one message, with a header for `body`.
pub fn send(device: &File, unique: u64, error: i32, body: &[u8]) -> Result<usize, i32> {
    let header = OutHeader {
        len: (OutHeader::SIZE + body.len()) as u32,
        error,
        unique,
    };
    send_bytes(device, &[&header.to_bytes(), body].concat())
}

pub fn send_bytes(mut device: &File, bytes: &[u8]) -> Result<usize, i32> {
    let number = |err: Error| err.raw_os_error().unwrap_or(0);
    device.write(bytes).map_err(number)
}

/// Answers a request. That it has none any more is no failure.
pub fn reply(device: &File, unique: u64, answer: &Answer) -> Result<usize, i32> {
    match answer {
        Answer::Ok(body) => send(device, unique, 0, body),
        Answer::Fail(error) => send(device, unique, -error, &[]),
        Answer::Bytes(bytes) => send_bytes(device, bytes),
        Answer::None => Ok(0),
    }
}

fn room(setup: &Setup) -> Vec<u8> {
    vec![0; setup.max_write as usize + 8192]
}

/// A server on a thread of the test, and its mount.
pub struct Server {
    pub device: Arc<File>,
    pub on: String,
    tree: Arc<Mutex<Tree>>,
    hook: Arc<Mutex<Hook>>,
    calls: Arc<Mutex<Vec<Call>>>,
    thread: Option<JoinHandle<()>>,
}

fn lock<T: ?Sized>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    what.lock().unwrap_or_else(|err| err.into_inner())
}

impl Server {
    /// Mounts a filesystem on the new directory `on`.
    pub fn start(on: &str, setup: Setup, hook: Hook) -> Server {
        must(std::fs::create_dir_all(on), on);
        let device = open_device();
        must(mount(&device, on, &setup), "a mount");
        Server::serve(device, on, setup, hook)
    }

    /// Serves a filesystem that is mounted on `on`, or will be.
    pub fn serve(device: File, on: &str, setup: Setup, hook: Hook) -> Server {
        let mut room = room(&setup);
        let ends = match setup.may_be_cut_off {
            true => &[ENODEV, ECONNABORTED][..],
            false => &[ENODEV],
        };
        let mut server = Server {
            device: Arc::new(device),
            on: on.to_string(),
            tree: Arc::new(Mutex::new(Tree::new(setup))),
            hook: Arc::new(Mutex::new(hook)),
            calls: Arc::default(),
            thread: None,
        };
        let (device, tree) = (server.device.clone(), server.tree.clone());
        let (hook, calls) = (server.hook.clone(), server.calls.clone());
        server.thread = Some(thread::spawn(move || {
            while let Some(call) = take_until(&device, &mut room, ends) {
                let answer = {
                    // Whoever sees the request there and sets another hook then
                    // waits until this one has seen it.
                    let mut hook = lock(&hook);
                    lock(&calls).push(call.clone());
                    let mut tree = lock(&tree);
                    let own = hook(&call, &mut tree);
                    own.unwrap_or_else(|| tree.answer(&call))
                };
                // A wrong answer is refused, which the test looks at with
                // calls of its own.
                let _ = reply(&device, call.header.unique, &answer);
            }
        }));
        server
    }

    /// The path of `name` on the mount.
    pub fn at(&self, name: &str) -> String {
        format!("{}/{name}", self.on)
    }

    pub fn tree(&self) -> MutexGuard<'_, Tree> {
        lock(&self.tree)
    }

    /// Has `hook` see the requests from the next on.
    pub fn set_hook(&self, hook: Hook) {
        *lock(&self.hook) = hook;
    }

    /// The requests of a kind so far.
    pub fn calls(&self, op: Opcode) -> Vec<Call> {
        lock(&self.calls)
            .iter()
            .filter(|call| call.is(op))
            .cloned()
            .collect()
    }

    pub fn count(&self, op: Opcode) -> usize {
        lock(&self.calls).iter().filter(|call| call.is(op)).count()
    }

    /// How many requests of a kind were about the name `name`.
    pub fn count_of(&self, op: Opcode, name: &str) -> usize {
        let calls = lock(&self.calls);
        let is_it = |call: &&Call| call.is(op) && call.child().as_deref() == Some(name);
        calls.iter().filter(is_it).count()
    }

    pub fn forget_calls(&self) {
        lock(&self.calls).clear();
    }

    /// Waits until requests of a kind have come `count` times, and gives the
    /// last.
    pub fn wait_for(&self, op: Opcode, count: usize) -> Call {
        until(&format!("{count} of {op:?}"), || self.count(op) >= count);
        self.calls(op).pop().expect("at least one")
    }

    pub fn reply(&self, call: &Call, answer: &Answer) -> Result<usize, i32> {
        reply(&self.device, call.header.unique, answer)
    }

    /// Answers a request that a hook left, as the server would have.
    pub fn reply_after_all(&self, call: &Call) -> Result<usize, i32> {
        let answer = self.tree().answer(call);
        self.reply(call, &answer)
    }

    /// Sends a notification with this code.
    pub fn notify(&self, code: i32, body: &[u8]) -> Result<usize, i32> {
        send(&self.device, 0, code, body)
    }

    /// Unmounts it and waits for the server to end.
    pub fn end(mut self) {
        must(umount(&self.on, 0), "umount");
        self.join();
    }

    /// As [`Server::end`], but waits as long as something holds a file of it.
    pub fn end_when_free(mut self) {
        until("an unmount", || match umount(&self.on, 0) {
            Err(EBUSY) => false,
            other => must(other, "umount") == 0,
        });
        self.join();
    }

    /// Waits for a server whose filesystem is gone.
    pub fn join(&mut self) {
        if let Some(thread) = self.thread.take() {
            if thread.join().is_err() {
                crate::fail("the server panicked");
            }
        }
    }
}

/// Mounts a filesystem on the new directory `on` whose server is a process of
/// its own, which `fill` puts files in first. Only that process has the
/// device.
pub fn spawn(on: &str, setup: Setup, fill: impl FnOnce(&mut Tree), hook: Hook) -> sys::Pid {
    must(std::fs::create_dir_all(on), on);
    let device = open_device();
    must(mount(&device, on, &setup), "a mount");
    spawn_for(device, setup, fill, hook)
}

/// The server of [`spawn`] for a filesystem that is mounted by now.
pub fn spawn_for(
    device: File,
    setup: Setup,
    fill: impl FnOnce(&mut Tree),
    mut hook: Hook,
) -> sys::Pid {
    sys::spawn(|| {
        crate::supervise::end_with_parent();
        let mut room = room(&setup);
        let mut tree = Tree::new(setup);
        fill(&mut tree);
        while let Some(call) = take(&device, &mut room) {
            let own = hook(&call, &mut tree);
            let answer = own.unwrap_or_else(|| tree.answer(&call));
            let _ = reply(&device, call.header.unique, &answer);
        }
        0
    })
}
