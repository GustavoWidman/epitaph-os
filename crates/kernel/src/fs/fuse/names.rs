//! The names in the directories of a server, as far as the kernel remembers
//! them.
//!
//! A directory holds the nodes that its names lead to, whether the server
//! let the names be used again or not: the next lookup mostly finds the same
//! node. A server may say anything about which directory is in which, so one
//! has only one place at a time, and none below itself.

use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Weak},
};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use ::fuse::{
    answer::{self, Entry, Found},
    dirents::{Entries, Link},
    proto::{flags, CreateIn, Forget, MkdirIn, MknodIn, Opcode, OPEN_KILL_SUIDGID},
    queue::Ticket,
    request::Request,
};
use abi::{Errno, OpenFlags};
use cred::Capability;
use vfs::{notify, Created, Inode, NewNode, NodeKind, RenameMode, S_ISVTX};

use super::{
    node::{holds, until, Node},
    open::{open_flags, View},
};
use crate::{
    fs::served::turns::{Turn, Turns},
    process, sched,
    sync::SpinLock,
};

type Result<T> = core::result::Result<T, Errno>;

const RENAME_NOREPLACE: u32 = 1;
const RENAME_EXCHANGE: u32 = 2;
const RENAME_WHITEOUT: u32 = 4;

/// How many directories a walk up passes before others get the CPU: a server
/// makes them as deep as it likes.
const STRIDE: usize = 256;

pub type Children = BTreeMap<Box<[u8]>, Child>;

/// What a name leads to.
pub struct Child {
    /// `None` if there is no such file.
    pub node: Option<Arc<Node>>,
    /// How long that holds, see [`holds`].
    until: u64,
    /// The epoch of the connection that it was found in.
    epoch: u64,
}

/// When a server was asked about names, to tell whether it took something back
/// meanwhile.
#[derive(Clone, Copy)]
pub struct Era {
    epoch: u64,
    recalls: u64,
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
    /// How often the server has said that a name does not hold any more.
    recalls: AtomicU64,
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
            recalls: AtomicU64::new(0),
            is_removed: AtomicBool::new(false),
            is_advised: AtomicBool::new(false),
            is_listed: AtomicBool::new(false),
        }
    }

    pub fn is_removed(&self) -> bool {
        self.is_removed.load(Ordering::Acquire)
    }

    /// The directory lost its name.
    pub fn was_removed(&self) {
        self.is_removed.store(true, Ordering::Release);
    }

    /// Calls `visit` with each file behind a name that serves nothing any more.
    pub fn each_bad(&self, visit: &mut dyn FnMut(&Arc<Node>)) {
        let children = self.children.lock();
        let nodes = children.values().filter_map(|child| child.node.as_ref());
        nodes.filter(|node| node.is_bad()).for_each(visit);
    }

    /// Has `name` lead to `node`, wherever that is already.
    #[cfg(feature = "ktest")]
    pub fn lead_to(&self, name: &[u8], node: &Arc<Node>) {
        let child = Child {
            node: Some(node.clone()),
            until: 0,
            epoch: 0,
        };
        self.children.lock().insert(name.into(), child);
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
            let is_old = !holds(child.until) || child.epoch != self.connection.epoch();
            if is_old || child.node.as_ref().is_some_and(|node| node.is_bad()) {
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

    pub fn era(&self) -> Era {
        Era {
            epoch: self.connection.epoch(),
            recalls: self.names.recalls.load(Ordering::Acquire),
        }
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
        let (asked_at, era) = (connection.last_change(), self.era());
        match connection.ask_for(request, answer::found) {
            Ok(Found::Node(entry)) => {
                let node = connection.node(&entry, asked_at);
                self.set_child(name, node.clone(), until(entry.entry_valid), era)?;
                self.names.is_advised.store(true, Ordering::Relaxed);
                Ok(node)
            }
            Ok(Found::Nothing(valid)) => {
                self.set_absent(name, until(valid), era);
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
        let mut depth = 0;
        while let Some(dir) = at {
            if Arc::ptr_eq(&dir, node) {
                return true;
            }
            depth += 1;
            if depth % STRIDE == 0 {
                sched::yield_now();
            }
            at = dir.held_by();
        }
        false
    }

    /// The directory that has this one among its names. The caller holds the
    /// lock of the tree, so that it stays that one.
    fn held_by(self: &Arc<Self>) -> Option<Arc<Node>> {
        // May be the last to have it, and lets go of it with nothing locked
        // but the tree.
        let dir = self.names.above()?;
        let is_there = {
            let place = self.names.place.lock();
            let children = dir.names.children.lock();
            let child = place.as_ref().and_then(|place| children.get(&place.name));
            child.is_some_and(|child| child.is(self))
        };
        is_there.then_some(dir)
    }

    /// What to remember of a name that led to `node` when the server was asked
    /// in `era`. The children are locked.
    fn child(&self, node: Option<Arc<Node>>, until: u64, era: Era) -> Child {
        let is_recalled = self.names.recalls.load(Ordering::Acquire) != era.recalls;
        Child {
            node,
            until: if is_recalled { 0 } else { until },
            epoch: era.epoch,
        }
    }

    /// Remembers that `name` led to `node` in `era`, as long as `until` says.
    /// A directory leaves the place it had: `ELOOP` for one that this one is
    /// in.
    fn set_child(&self, name: &[u8], node: Arc<Node>, until: u64, era: Era) -> Result<()> {
        let key: Box<[u8]> = name.into();
        let names = &self.names;
        let insert = |key| {
            let mut children = names.children.lock();
            let child = self.child(Some(node.clone()), until, era);
            children.insert(key, child)
        };
        if !node.is_dir() {
            drop(insert(key));
            return Ok(());
        }
        let place = Place {
            dir: Arc::downgrade(&self.arc()?),
            name: key.clone(),
        };
        // What had the places before goes away only once the lock is free.
        let _left = {
            let _tree = self.connection.tree.lock();
            if !node.is_entry(self, name) && self.is_within(&node) {
                return Err(Errno::ELOOP);
            }
            let old = node.names.place.lock().replace(place);
            let moved = old.and_then(|old| old.let_go(&node));
            (moved, insert(key))
        };
        Ok(())
    }

    /// Remembers that there was nothing at `name` in `era`, as long as `until`
    /// says.
    fn set_absent(&self, name: &[u8], until: u64, era: Era) {
        if !holds(until) {
            return self.forget_name(name);
        }
        let replaced = {
            let mut children = self.names.children.lock();
            children.insert(name.into(), self.child(None, until, era))
        };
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
    pub fn take_listed(&self, listing: &[u8], plus: bool, asked_at: u64, era: Era) {
        if !plus {
            return;
        }
        for record in Entries::new(listing, plus).map_while(|record| record.ok()) {
            match record.link {
                Link::None => {}
                Link::Node(entry) => self.take_record(record.name, &entry, asked_at, era),
                Link::Bad(nodeid) => {
                    let nlookup = 1;
                    let forget = Forget { nodeid, nlookup };
                    self.connection.forget(Ticket::default(), forget);
                }
            }
        }
    }

    fn take_record(&self, name: &[u8], entry: &Entry, asked_at: u64, era: Era) {
        let node = self.connection.node(entry, asked_at);
        if self.connection.has(flags::READDIRPLUS_AUTO) {
            node.names.is_listed.store(true, Ordering::Relaxed);
        }
        // One that would make a loop is found out by whoever looks it up.
        let _ = self.set_child(name, node, until(entry.entry_valid), era);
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

    /// Takes the file of `entry` in, which was made as `name` in `era`.
    fn take_made(&self, name: &[u8], entry: &Entry, era: Era) -> Result<Arc<Node>> {
        let node = self.connection.node(entry, 0);
        self.entries_changed();
        self.set_child(name, node.clone(), until(entry.entry_valid), era)?;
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
        let (mode, umask, group) = (mode_of(node), process::umask(), self.group_to_tell());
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
        let era = self.era();
        let entry = self.ask_change(name, request, |answer| answer::made(answer, mode))?;
        self.take_made(name, &entry, era)
    }

    fn create_in(&self, node: &NewNode<'_>, flags: OpenFlags) -> CreateIn {
        let sheds = self.connection.has(flags::HANDLE_KILLPRIV_V2)
            && flags.contains(OpenFlags::O_TRUNC)
            && !flags.contains(OpenFlags::O_EXCL)
            && !process::cred().capable(Capability::Fsetid);
        CreateIn {
            flags: open_flags(flags & !OpenFlags::O_NOCTTY),
            mode: mode_of(node),
            umask: process::umask(),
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
            let (minor, era) = (session.minor, self.era());
            match self.ask_change(name, request, |answer| answer::created(answer, minor)) {
                Err(Errno::ENOSYS) => {}
                made => {
                    let (entry, opened) = made?;
                    let node = self.take_made(name, &entry, era)?;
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
        let (mode, era) = (node.file_type.mode_bits(), self.era());
        let entry = self
            .ask_change(name, request, |answer| answer::made(answer, mode))
            .inspect_err(|&err| {
                if err == Errno::EINTR {
                    node.entries_changed();
                }
            })?;
        self.take_made(name, &entry, era)?;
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
        let Some(Child { node, until, epoch }) = moved else {
            return self.forget_name(name);
        };
        let era = Era {
            epoch,
            ..self.era()
        };
        if let Some(node) = node {
            node.status_changed();
            // The caller has ruled out that a directory goes below itself,
            // and otherwise a lookup finds out.
            let _ = self.set_child(name, node, until, era);
        }
    }

    /// The server says that `name` may lead elsewhere by now: `ENOENT` if the
    /// kernel does not remember it. One that only `expires` is looked up again;
    /// another is forgotten with all that is below it.
    pub fn name_is_stale(&self, name: &[u8], expires: bool) -> Result<()> {
        let gone = {
            let mut children = self.names.children.lock();
            // Also for what is just being looked up.
            self.names.recalls.fetch_add(1, Ordering::AcqRel);
            let child = children.get_mut(name).ok_or(Errno::ENOENT)?;
            child.until = 0;
            match expires {
                true => None,
                false => children.remove(name),
            }
        };
        self.entries_changed();
        if let Some(node) = gone.and_then(|child| child.node) {
            node.forget_names();
        }
        Ok(())
    }

    /// The server says that `name`, which led to the node `id`, is gone.
    pub fn name_was_removed(&self, name: &[u8], id: u64) -> Result<()> {
        let node = {
            let mut children = self.names.children.lock();
            self.names.recalls.fetch_add(1, Ordering::AcqRel);
            let child = children.get_mut(name).ok_or(Errno::ENOENT)?;
            child.until = 0;
            child.node.clone()
        };
        self.entries_changed();
        let Some(node) = node else {
            self.forget_name(name);
            return Ok(());
        };
        if node.id != id {
            return Err(Errno::ENOENT);
        }
        if node.is_dir() && node.has_used_names() {
            return Err(Errno::ENOTEMPTY);
        }
        node.forget_names();
        self.name_is_gone(name);
        if node.metadata().nlink == 0 {
            notify::forgotten(node);
        }
        Ok(())
    }

    /// Whether somebody uses a file in the directory or below it.
    fn has_used_names(&self) -> bool {
        let children = self.names.children.lock();
        let mut nodes = children.values().filter_map(|child| child.node.as_ref());
        nodes.any(|node| Arc::strong_count(node) > 1)
    }

    /// Forgets the names of the nodes `ids` that only names keep.
    pub fn prune(&self, ids: &BTreeSet<u64>) {
        let is_unused = |node: &Arc<Node>| ids.contains(&node.id) && Arc::strong_count(node) == 1;
        let pruned: Children = {
            let mut children = self.names.children.lock();
            let is_meant = |child: &Child| child.node.as_ref().is_some_and(is_unused);
            children
                .extract_if(.., |_, child| is_meant(child))
                .collect()
        };
        Node::bury(pruned);
    }
}
