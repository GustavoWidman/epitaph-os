//! The names in the directories of a server, as far as the kernel remembers
//! them.
//!
//! A directory holds the nodes that its names lead to, whether the server
//! let the names be used again or not: the next lookup mostly finds the same
//! node. A server may say anything about which directory is in which, so one
//! has only one place at a time, and none below itself.

use alloc::{
    boxed::Box,
    collections::BTreeMap,
    sync::{Arc, Weak},
};
use core::sync::atomic::{AtomicBool, Ordering};

use ::fuse::{
    answer::{self, Entry, Found},
    dirents::{Entries, Link},
    proto::{flags, CreateIn, Forget, MkdirIn, MknodIn, Opcode, OPEN_KILL_SUIDGID},
    queue::Ticket,
    request::Request,
};
use abi::{Errno, OpenFlags};
use cred::Capability;
use vfs::{Created, Inode, NewNode, NodeKind, RenameMode, S_ISVTX};

use super::{
    connection::{Turn, Turns},
    node::{holds, until, Node},
    open::{open_flags, View},
};
use crate::{process, sched, sync::SpinLock};

type Result<T> = core::result::Result<T, Errno>;

const RENAME_NOREPLACE: u32 = 1;
const RENAME_EXCHANGE: u32 = 2;
const RENAME_WHITEOUT: u32 = 4;

pub type Children = BTreeMap<Box<[u8]>, Child>;

/// What a name leads to.
pub struct Child {
    /// `None` if there is no such file.
    pub node: Option<Arc<Node>>,
    /// How long that holds, see [`holds`].
    until: u64,
}

/// Where a directory is.
struct Place {
    dir: Weak<Node>,
    name: Box<[u8]>,
}

pub struct Names {
    children: SpinLock<Children>,
    /// Where the directory was put last. It may have been forgotten there.
    place: SpinLock<Option<Place>>,
    /// Held while the server is asked about names, so that what it says is
    /// not taken for what holds after a change.
    turns: Turns,
    is_removed: AtomicBool,
    /// Somebody looks the names up that a listing brought, so the next one
    /// had better bring lookups too.
    is_advised: AtomicBool,
    /// A listing brought the lookup of this file, and nobody used it yet.
    is_listed: AtomicBool,
}

impl Names {
    pub fn new() -> Names {
        Names {
            children: SpinLock::new(BTreeMap::new()),
            place: SpinLock::new(None),
            turns: Turns::new(),
            is_removed: AtomicBool::new(false),
            is_advised: AtomicBool::new(false),
            is_listed: AtomicBool::new(false),
        }
    }

    pub fn is_removed(&self) -> bool {
        self.is_removed.load(Ordering::Acquire)
    }

    /// Whether a listing should bring lookups because somebody will want
    /// them. Asked once for each time that somebody did.
    pub fn takes_advice(&self) -> bool {
        self.is_advised.swap(false, Ordering::Relaxed)
    }

    pub fn take_all(&self) -> Children {
        core::mem::take(&mut *self.children.lock())
    }

    /// The directory that this one is in.
    pub fn above(&self) -> Option<Arc<Node>> {
        self.place.lock().as_ref()?.dir.upgrade()
    }

    /// Has the name of the directory looked up before it is used again.
    pub fn expire_own(&self) {
        let place = {
            let place = self.place.lock();
            place.as_ref().map(|at| (at.dir.upgrade(), at.name.clone()))
        };
        if let Some((Some(dir), name)) = place {
            dir.names.expire(&name);
        }
    }

    /// Has `name` looked up before it is used again.
    pub fn expire(&self, name: &[u8]) {
        if let Some(child) = self.children.lock().get_mut(name) {
            child.until = 0;
        }
    }
}

impl Place {
    /// Takes `node` out of here, if it still is. The caller drops what that
    /// leaves without a lock.
    fn let_go(self, node: &Arc<Node>) -> Option<(Arc<Node>, Child)> {
        let dir = self.dir.upgrade()?;
        let child = {
            let mut children = dir.names.children.lock();
            let is_here = children.get(&self.name).is_some_and(|child| child.is(node));
            is_here.then(|| children.remove(&self.name)).flatten()
        };
        Some((dir, child?))
    }
}

impl Child {
    fn is(&self, node: &Arc<Node>) -> bool {
        self.node.as_ref().is_some_and(|own| Arc::ptr_eq(own, node))
    }
}

/// The umask of the caller.
fn umask() -> u32 {
    let task = sched::current();
    let fs = task.user().and_then(|thread| thread.live_fs());
    fs.map_or(0, |fs| fs.umask())
}

/// What `mode` has in the requests that make a file like `node`.
fn mode_of(node: &NewNode<'_>) -> u32 {
    let perm = match node.kind {
        NodeKind::Directory => node.perm & (0o777 | S_ISVTX),
        _ => node.perm,
    };
    node.kind.file_type().mode_bits() | perm
}

impl Node {
    /// `ENOTDIR` for what is no directory, and `EIO` for one that serves
    /// nothing any more.
    fn check_dir(&self) -> Result<()> {
        match self.is_dir() {
            true => self.check(),
            false => Err(Errno::ENOTDIR),
        }
    }

    /// The turn to ask about names: one alone, unless the server takes more.
    pub fn look(&self) -> Result<Turn<'_>> {
        match self.connection.has(flags::PARALLEL_DIROPS) {
            true => self.names.turns.look(),
            false => self.names.turns.change(),
        }
    }

    /// What is remembered of `name` and still holds.
    fn remembered(&self, name: &[u8]) -> Option<Option<Arc<Node>>> {
        let node = {
            let children = self.names.children.lock();
            let child = children.get(name)?;
            if !holds(child.until) || child.node.as_ref().is_some_and(|node| node.is_bad()) {
                return None;
            }
            child.node.clone()
        };
        if let Some(node) = &node {
            if node.names.is_listed.swap(false, Ordering::Relaxed) {
                self.names.is_advised.store(true, Ordering::Relaxed);
            }
        }
        Some(node)
    }

    /// The node that `name` leads to.
    pub fn find(&self, name: &[u8]) -> Result<Arc<Node>> {
        self.check_dir()?;
        if let Some(found) = self.remembered(name) {
            return found.ok_or(Errno::ENOENT);
        }
        let _turn = self.look()?;
        // Somebody else may have asked meanwhile.
        if let Some(found) = self.remembered(name) {
            return found.ok_or(Errno::ENOENT);
        }
        let connection = &self.connection;
        let request = Request::lookup(connection.session()?, self.id, name)?;
        let asked_at = connection.last_change();
        match connection.ask_for(request, answer::found) {
            Ok(Found::Node(entry)) => {
                let node = connection.node(&entry, asked_at);
                self.set_child(name, node.clone(), until(entry.entry_valid))?;
                self.names.is_advised.store(true, Ordering::Relaxed);
                Ok(node)
            }
            Ok(Found::Nothing(valid)) => {
                self.set_absent(name, until(valid));
                Err(Errno::ENOENT)
            }
            Err(err @ (Errno::EINTR | Errno::EAGAIN | Errno::ENOMEM)) => Err(err),
            Err(err) => {
                self.forget_name(name);
                Err(err)
            }
        }
    }

    /// Whether this directory is entry `name` of `dir`.
    fn is_entry(self: &Arc<Self>, dir: &Node, name: &[u8]) -> bool {
        let is_put = {
            let place = self.names.place.lock();
            let is_it = |place: &Place| place.dir.as_ptr() == dir && *place.name == *name;
            place.as_ref().is_some_and(is_it)
        };
        let children = dir.names.children.lock();
        is_put && children.get(name).is_some_and(|child| child.is(self))
    }

    /// Whether `node` is this directory or one above it. A walk up is only for
    /// a directory that has names, as nothing is below another.
    fn is_within(&self, node: &Arc<Node>) -> bool {
        if core::ptr::eq(self, &**node) {
            return true;
        }
        if node.names.children.lock().is_empty() {
            return false;
        }
        let mut at = self.arc().ok();
        while let Some(dir) = at {
            if Arc::ptr_eq(&dir, node) {
                return true;
            }
            at = dir.held_by();
        }
        false
    }

    /// The directory that has this one among its names.
    fn held_by(self: &Arc<Self>) -> Option<Arc<Node>> {
        let place = self.names.place.lock();
        let place = place.as_ref()?;
        let dir = place.dir.upgrade()?;
        let is_there = {
            let children = dir.names.children.lock();
            children
                .get(&place.name)
                .is_some_and(|child| child.is(self))
        };
        is_there.then_some(dir)
    }

    /// Remembers that `name` leads to `node`, as long as `until` says. A
    /// directory leaves the place it had: `ELOOP` for one that this one is in.
    fn set_child(&self, name: &[u8], node: Arc<Node>, until: u64) -> Result<()> {
        let key: Box<[u8]> = name.into();
        let names = &self.names;
        let child = Child {
            node: Some(node.clone()),
            until,
        };
        if !node.is_dir() {
            let replaced = names.children.lock().insert(key, child);
            drop(replaced);
            return Ok(());
        }
        let place = Place {
            dir: Arc::downgrade(&self.arc()?),
            name: key.clone(),
        };
        // Nodes go away only once the lock is free.
        let _left = {
            let _tree = self.connection.tree.lock();
            if !node.is_entry(self, name) && self.is_within(&node) {
                return Err(Errno::ELOOP);
            }
            let old = node.names.place.lock().replace(place);
            let moved = old.and_then(|old| old.let_go(&node));
            (moved, names.children.lock().insert(key, child))
        };
        Ok(())
    }

    /// Remembers that there is nothing at `name`, as long as `until` says.
    fn set_absent(&self, name: &[u8], until: u64) {
        if !holds(until) {
            return self.forget_name(name);
        }
        let child = Child { node: None, until };
        let replaced = self.names.children.lock().insert(name.into(), child);
        drop(replaced);
    }

    /// Forgets what `name` leads to.
    pub fn forget_name(&self, name: &[u8]) {
        let child = self.names.children.lock().remove(name);
        drop(child);
    }

    fn take_child(&self, name: &[u8]) -> Option<Child> {
        self.names.children.lock().remove(name)
    }

    /// Remembers what the names of a listing lead to. With `plus` a lookup
    /// comes with each, which counts whether somebody wants the name or not.
    pub fn take_listed(&self, listing: &[u8], plus: bool, asked_at: u64) {
        if !plus {
            return;
        }
        for record in Entries::new(listing, plus).map_while(|record| record.ok()) {
            match record.link {
                Link::None => {}
                Link::Node(entry) => self.take_record(record.name, &entry, asked_at),
                Link::Bad(nodeid) => {
                    let nlookup = 1;
                    let forget = Forget { nodeid, nlookup };
                    self.connection.forget(Ticket::default(), forget);
                }
            }
        }
    }

    fn take_record(&self, name: &[u8], entry: &Entry, asked_at: u64) {
        let node = self.connection.node(entry, asked_at);
        if self.connection.has(flags::READDIRPLUS_AUTO) {
            node.names.is_listed.store(true, Ordering::Relaxed);
        }
        // One that would make a loop is found out by whoever looks it up.
        let _ = self.set_child(name, node, until(entry.entry_valid));
    }

    /// The group of the directory, if the caller has it only among others:
    /// the server is told, as it sees no others.
    fn group_to_tell(&self) -> Option<u32> {
        let (cred, gid) = (process::cred(), self.metadata().gid);
        let tells = gid != u32::MAX && gid != cred.fsgid && cred.in_group(gid);
        tells
            .then(|| self.connection.owner.local_gid(gid))
            .flatten()
    }

    /// Takes the file of `entry` in, which was made as `name`.
    fn take_made(&self, name: &[u8], entry: &Entry) -> Result<Arc<Node>> {
        let node = self.connection.node(entry, 0);
        self.entries_changed();
        self.set_child(name, node.clone(), until(entry.entry_valid))?;
        Ok(node)
    }

    /// Makes `request`, which makes `name` or takes it away. If it fails in a
    /// way that casts doubt on what is remembered of the name, that goes.
    fn ask_change<T>(
        &self,
        name: &[u8],
        request: Request,
        read: impl FnOnce(&[u8]) -> Result<T>,
    ) -> Result<T> {
        self.connection.ask_for(request, read).inspect_err(|err| {
            if matches!(err, Errno::EEXIST | Errno::EINTR | Errno::ENOENT) {
                self.forget_name(name);
            }
        })
    }

    pub fn make(&self, name: &[u8], node: &NewNode<'_>) -> Result<Arc<Node>> {
        self.check_dir()?;
        let _turn = self.names.turns.change()?;
        self.make_in_turn(name, node)
    }

    fn make_in_turn(&self, name: &[u8], node: &NewNode<'_>) -> Result<Arc<Node>> {
        let session = self.connection.session()?;
        let (mode, umask, group) = (mode_of(node), umask(), self.group_to_tell());
        let request = match node.kind {
            NodeKind::Directory => {
                let make = MkdirIn {
                    mode: mode & 0o7777,
                    umask,
                };
                Request::mkdir(session, self.id, name, make, group)?
            }
            NodeKind::Symlink { target } => {
                Request::symlink(session, self.id, name, target, group)?
            }
            _ => {
                let rdev = match node.kind {
                    NodeKind::CharDevice(dev) | NodeKind::BlockDevice(dev) => dev.encode() as u32,
                    _ => 0,
                };
                let make = MknodIn {
                    mode,
                    rdev,
                    umask,
                    padding: 0,
                };
                Request::mknod(session, self.id, name, make, group)?
            }
        };
        let entry = self.ask_change(name, request, |answer| answer::made(answer, mode))?;
        self.take_made(name, &entry)
    }

    fn create_in(&self, node: &NewNode<'_>, flags: OpenFlags) -> CreateIn {
        let sheds = self.connection.has(flags::HANDLE_KILLPRIV_V2)
            && flags.contains(OpenFlags::O_TRUNC)
            && !flags.contains(OpenFlags::O_EXCL)
            && !process::cred().capable(Capability::Fsetid);
        CreateIn {
            flags: open_flags(flags & !OpenFlags::O_NOCTTY),
            mode: mode_of(node),
            umask: umask(),
            open_flags: if sheds { OPEN_KILL_SUIDGID } else { 0 },
        }
    }

    /// Makes a regular file and opens it, both in one step if the server can.
    pub fn make_open(&self, name: &[u8], node: &NewNode<'_>, flags: OpenFlags) -> Result<Created> {
        self.check_dir()?;
        let _turn = self.names.turns.change()?;
        if !self.connection.lacks(Opcode::Create) {
            let session = self.connection.session()?;
            let create = self.create_in(node, flags);
            let group = self.group_to_tell();
            let request = Request::create(session, self.id, name, create, group)?;
            let minor = session.minor;
            match self.ask_change(name, request, |answer| answer::created(answer, minor)) {
                Err(Errno::ENOSYS) => {}
                made => {
                    let (entry, opened) = made?;
                    let node = self.take_made(name, &entry)?;
                    return Ok(View::of_made(node, opened, flags));
                }
            }
        }
        let inode = self.make_in_turn(name, node)?;
        Ok(Created { inode, view: None })
    }

    /// Makes a regular file without a name and opens it.
    pub fn make_unnamed(&self, node: &NewNode<'_>, flags: OpenFlags) -> Result<Created> {
        self.check_dir()?;
        let session = self.connection.session()?;
        let create = self.create_in(node, flags);
        let group = self.group_to_tell();
        // The name that Linux sends, which no file has.
        let request = Request::tmpfile(session, self.id, b"/", create, group)?;
        let minor = session.minor;
        let made = |answer: &[u8]| answer::created(answer, minor);
        let (entry, opened) = self.connection.ask_for(request, made)?;
        Ok(View::of_made(
            self.connection.node(&entry, 0),
            opened,
            flags,
        ))
    }

    /// Gives `node` the name `name` in this directory as well.
    pub fn add_link(&self, name: &[u8], node: &Node) -> Result<()> {
        self.check_dir()?;
        let _turn = self.names.turns.change()?;
        let request = Request::link(self.connection.session()?, node.id, self.id, name)?;
        let mode = node.file_type.mode_bits();
        let entry = self
            .ask_change(name, request, |answer| answer::made(answer, mode))
            .inspect_err(|&err| {
                if err == Errno::EINTR {
                    node.entries_changed();
                }
            })?;
        self.take_made(name, &entry)?;
        node.status_changed();
        Ok(())
    }

    pub fn remove(&self, name: &[u8], is_dir: bool) -> Result<()> {
        self.check_dir()?;
        let _turn = self.names.turns.change()?;
        let session = self.connection.session()?;
        let request = match is_dir {
            true => Request::rmdir(session, self.id, name)?,
            false => Request::unlink(session, self.id, name)?,
        };
        self.ask_change(name, request, |_| Ok(()))?;
        self.entries_changed();
        self.name_is_gone(name);
        Ok(())
    }

    /// The file that `name` leads to is not there any more.
    fn name_is_gone(&self, name: &[u8]) {
        let Some(node) = self.take_child(name).and_then(|child| child.node) else {
            return;
        };
        node.lost_name();
        node.names
            .is_removed
            .store(node.is_dir(), Ordering::Release);
    }

    pub fn move_name(
        &self,
        old: &[u8],
        new_dir: &Node,
        new: &[u8],
        mode: RenameMode,
    ) -> Result<()> {
        self.check_dir()?;
        new_dir.check_dir()?;
        let flags = match mode {
            RenameMode::Replace => 0,
            RenameMode::NoReplace => RENAME_NOREPLACE,
            RenameMode::Exchange => RENAME_EXCHANGE,
            RenameMode::Whiteout { replace: true, .. } => RENAME_WHITEOUT,
            RenameMode::Whiteout { .. } => RENAME_WHITEOUT | RENAME_NOREPLACE,
        };
        let session = self.connection.session()?;
        let request = Request::rename(session, (self.id, old), (new_dir.id, new), flags)?;
        // Always in the same order, so that two do not wait for each other.
        let stays = core::ptr::eq(self, new_dir);
        let mut dirs = [self, new_dir];
        dirs.sort_by_key(|dir| core::ptr::from_ref(*dir).addr());
        let _first = dirs[0].names.turns.change()?;
        let _second = match stays {
            true => None,
            false => Some(dirs[1].names.turns.change()?),
        };
        self.connection.ask(request).inspect_err(|err| {
            if matches!(err, Errno::EINTR | Errno::ENOENT) {
                self.forget_name(old);
                new_dir.forget_name(new);
            }
        })?;
        self.entries_changed();
        new_dir.entries_changed();
        let moved = self.take_child(old);
        if mode == RenameMode::Exchange {
            self.put(old, new_dir.take_child(new));
        } else {
            new_dir.name_is_gone(new);
        }
        new_dir.put(new, moved);
        Ok(())
    }

    /// Has `name` lead to what another did until it was moved here.
    fn put(&self, name: &[u8], moved: Option<Child>) {
        let Some(Child { node, until }) = moved else {
            return self.forget_name(name);
        };
        if let Some(node) = node {
            node.status_changed();
            // The caller has ruled out that a directory goes below itself,
            // and otherwise a lookup finds out.
            let _ = self.set_child(name, node, until);
        }
    }
}
