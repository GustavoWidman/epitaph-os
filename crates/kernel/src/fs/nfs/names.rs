//! The names in the directories of a server: what the kernel remembers of them,
//! and how they change.
//!
//! What a directory has holds as long as the number of its last change is the
//! same. A change that the kernel asked for moves that number on, and the names
//! stay if the server says that nobody else came in between.

use alloc::{boxed::Box, collections::BTreeMap, format, sync::Arc, vec::Vec};
use core::{
    mem, ptr,
    sync::atomic::{AtomicU64, Ordering},
};

use abi::Errno;
use nfs::{
    answer::{Answer, Answers, Change},
    attr::{Attribute, Attributes, Bitmap, Changes},
    ops::{Compound, New, Operation},
    status::{Failure, Status},
};
use vfs::{NewNode, NodeKind, RenameMode};

use super::{
    mount::{read_found, Found},
    node::{read_granted, Node, ASKED},
};
use crate::{process, sync::SpinLock};

type Result<T> = core::result::Result<T, Errno>;

/// How often another name is tried for a file that stays open without one.
const ATTEMPTS: usize = 100;

/// Tells the names apart that open files get when they lose theirs.
static HIDDEN: AtomicU64 = AtomicU64::new(0);

/// The number in the next one of these names, for the next kernel, which must
/// not take one that is in use.
pub fn next_hidden() -> u64 {
    HIDDEN.load(Ordering::Relaxed)
}

/// Takes no number for these names that is less than `next`.
pub fn go_on_hiding(next: u64) {
    HIDDEN.fetch_max(next, Ordering::Relaxed);
}

pub type Children = BTreeMap<Box<[u8]>, Child>;

/// What a name leads to.
pub struct Child {
    /// `None` if there is no such file.
    pub node: Option<Arc<Node>>,
    /// The era of the directory that it was found in.
    era: u64,
}

#[derive(Default)]
struct Known {
    children: Children,
    /// The number of the change that they hold for.
    change: u64,
    /// Another one after each change that is not known name by name.
    era: u64,
}

/// What is remembered of the names in a directory.
pub struct Names {
    known: SpinLock<Known>,
}

/// The name that an open file has at the server after it lost its own.
pub struct Hidden {
    pub dir: Arc<Node>,
    pub name: Box<[u8]>,
}

impl Known {
    fn is_at(&mut self, change: u64) {
        if self.change != change {
            self.change = change;
            self.era += 1;
        }
    }

    fn put(&mut self, name: &[u8], node: Option<Arc<Node>>) -> Option<Child> {
        let era = self.era;
        self.children.insert(name.into(), Child { node, era })
    }
}

impl Names {
    pub fn new() -> Names {
        Names {
            known: SpinLock::new(Known::default()),
        }
    }

    /// The server says that `change` was the last one.
    pub fn saw(&self, change: u64) {
        self.known.lock().is_at(change);
    }

    pub fn take_all(&self) -> Children {
        mem::take(&mut self.known.lock().children)
    }

    /// What is remembered of `name` and still holds.
    fn get(&self, name: &[u8]) -> Option<Option<Arc<Node>>> {
        let known = self.known.lock();
        let child = known.children.get(name)?;
        let is_gone = child.node.as_ref().is_some_and(|node| node.is_gone());
        (child.era == known.era && !is_gone).then(|| child.node.clone())
    }

    /// Whether `name` is remembered as one of `node`.
    pub fn lead_to(&self, name: &[u8], node: &Node) -> bool {
        let known = self.known.lock();
        let child = known
            .children
            .get(name)
            .and_then(|child| child.node.as_ref());
        child.is_some_and(|child| ptr::eq(&**child, node))
    }

    /// What `name` led to last, whether it still does or not.
    fn last(&self, name: &[u8]) -> Option<Arc<Node>> {
        self.known.lock().children.get(name)?.node.clone()
    }

    /// Remembers what `name` led to at `change`. Returns whether that was the
    /// last change so far.
    fn learn(&self, change: u64, name: &[u8], node: Option<Arc<Node>>) -> bool {
        // What had the name goes away only once the lock is free.
        let (_old, is_same) = {
            let mut known = self.known.lock();
            let is_same = known.change == change;
            known.is_at(change);
            (known.put(name, node), is_same)
        };
        is_same
    }

    /// The kernel had the server make `change`, and `name` leads to `node` for
    /// it.
    fn changed(&self, change: &Change, name: &[u8], node: Option<Arc<Node>>) {
        let _old = {
            let mut known = self.known.lock();
            match change.is_atomic && change.before == known.change {
                true => known.change = change.after,
                false => known.is_at(change.after),
            }
            known.put(name, node)
        };
    }

    /// Has `name` looked up before it is used again.
    pub fn doubt(&self, name: &[u8]) {
        let mut known = self.known.lock();
        let era = known.era;
        if let Some(child) = known.children.get_mut(name) {
            child.era = era.wrapping_sub(1);
        }
    }

    pub fn forget(&self, name: &[u8]) {
        let _old = self.known.lock().children.remove(name);
    }
}

/// What a request that changes a directory asks of it at the end.
fn directory_attributes(compound: &mut Compound) {
    compound.attributes(Attributes::ALL);
}

/// What the server says at the end of a request that it carried out up to
/// there: `None` if it could not say.
fn at_end<T>(answer: Answer<T>) -> Answer<Option<T>> {
    match answer {
        Ok(value) => Ok(Some(value)),
        Err(Failure::Status(_)) => Ok(None),
        Err(error) => Err(error),
    }
}

/// The attributes of the file that the request goes to next, if it is there.
pub fn next_attributes(answers: &mut Answers<'_>, by: Operation) -> Answer<Option<Attributes>> {
    let there = answers.done(by);
    at_end(there.and_then(|()| answers.attributes()))
}

fn device(dev: vfs::Dev) -> (u32, u32) {
    (dev.major, dev.minor)
}

impl Node {
    pub fn check_dir(&self) -> Result<()> {
        match self.is_dir() {
            true => Ok(()),
            false => Err(Errno::ENOTDIR),
        }
    }

    pub fn find(&self, name: &[u8]) -> Result<Arc<Node>> {
        self.check_dir()?;
        self.freshen()?;
        match self.names.get(name) {
            Some(found) => found.ok_or(Errno::ENOENT),
            None => self.ask_for(name),
        }
    }

    /// [`Node::find`] for a name that is not known. Never inlined, as what the
    /// server says of the file takes much of the stack, which is not there
    /// while the directory is asked about.
    #[inline(never)]
    fn ask_for(&self, name: &[u8]) -> Result<Arc<Node>> {
        // The change comes first: what is found is at least as new.
        let change = Bitmap::of(&[Attribute::CHANGE]);
        let asked = self.export.next_ask();
        let cred = process::cred();
        // Written in place, as each function on the way back would have a copy
        // on the stack.
        let (mut new_change, mut found) = (0, None);
        let answer = self.export.ask(
            &cred,
            |compound| {
                compound.put(&self.handle);
                compound.attributes(change);
                compound.look_up(name);
                compound.handle();
                compound.attributes(Attributes::ALL);
                compound.access(ASKED);
            },
            |answers| {
                answers.done(Operation::PUTFH)?;
                new_change = answers.attributes()?.change;
                found = match answers.done(Operation::LOOKUP) {
                    Err(Failure::Status(Status::NOENT)) => None,
                    outcome => {
                        outcome?;
                        Some((read_found(answers)?, read_granted(answers)?))
                    }
                };
                Ok(())
            },
        );
        self.heard(answer)?;
        let node = match found {
            None => None,
            Some((found, granted)) => {
                let node = self.export.node(&found, asked)?;
                if let Some(granted) = granted {
                    node.keep_rights(&cred, granted, &found.1);
                }
                Some(node)
            }
        };
        if !self.names.learn(new_change, name, node.clone()) {
            self.expire();
        }
        node.ok_or(Errno::ENOENT)
    }

    /// The server made `change` of the directory for the kernel, and has these
    /// attributes for it since.
    fn took(
        &self,
        change: &Change,
        attributes: Option<Attributes>,
        name: &[u8],
        node: Option<Arc<Node>>,
    ) {
        self.names.changed(change, name, node);
        match attributes {
            Some(attributes) => self.take_after(change, &attributes),
            None => self.expire(),
        }
    }

    /// Nobody knows what became of `name`.
    pub fn doubt_name(&self, name: &[u8]) {
        self.names.forget(name);
        self.expire();
    }

    /// Whether the server takes the umask, and heeds a default access list
    /// instead if the directory has one.
    pub fn takes_umask(&self) -> bool {
        self.export.limits.supported.has(Attribute::MODE_UMASK)
    }

    /// The permissions that a new file is asked for with.
    pub fn changes_for(&self, perm: u32) -> Changes {
        match self.takes_umask() {
            true => Changes {
                mode_and_umask: Some((perm, process::umask())),
                ..Changes::default()
            },
            false => Changes {
                mode: Some(perm),
                ..Changes::default()
            },
        }
    }

    /// What is left of the permissions `perm` for a server that does not take the
    /// umask off itself.
    pub fn masked(&self, perm: u32) -> u32 {
        match self.takes_umask() {
            true => perm & !process::umask(),
            // Whoever asked for the file saw to that.
            false => perm,
        }
    }

    /// Takes the file in that the server just made as `name`, which it was asked
    /// for at `asked`.
    pub fn take_made(
        &self,
        name: &[u8],
        change: &Change,
        attributes: Option<Attributes>,
        found: &Found,
        asked: u64,
    ) -> Result<Arc<Node>> {
        let node = self.export.node(found, asked)?;
        self.took(change, attributes, name, Some(node.clone()));
        Ok(node)
    }

    pub fn make(&self, name: &[u8], node: &NewNode<'_>) -> Result<Arc<Node>> {
        self.check_dir()?;
        let new = match node.kind {
            NodeKind::Regular => return Err(Errno::EINVAL),
            NodeKind::Directory => New::Directory,
            NodeKind::Symlink { target } => New::Link(target),
            NodeKind::CharDevice(dev) => {
                let (major, minor) = device(dev);
                New::CharacterDevice(major, minor)
            }
            NodeKind::BlockDevice(dev) => {
                let (major, minor) = device(dev);
                New::BlockDevice(major, minor)
            }
            NodeKind::Fifo => New::Fifo,
            NodeKind::Socket => New::Socket,
        };
        // A link has no permissions of its own.
        let changes = match node.kind {
            NodeKind::Symlink { .. } => Changes::default(),
            _ => self.changes_for(node.perm),
        };
        let asked = self.export.next_ask();
        let made = self.export.ask(
            &process::cred(),
            |compound| {
                compound.put(&self.handle);
                compound.save();
                compound.create(new, name, &changes);
                compound.handle();
                compound.attributes(Attributes::ALL);
                compound.restore();
                directory_attributes(compound);
            },
            |answers| {
                answers.done(Operation::PUTFH)?;
                answers.done(Operation::SAVEFH)?;
                let (change, _) = answers.create()?;
                let found = read_found(answers)?;
                let own = next_attributes(answers, Operation::RESTOREFH)?;
                Ok((change, found, own))
            },
        );
        let (change, found, own) = self.heard(made).inspect_err(|_| self.doubt_name(name))?;
        self.take_made(name, &change, own, &found, asked)
    }

    pub fn add_link(&self, name: &[u8], node: &Arc<Node>) -> Result<()> {
        self.check_dir()?;
        let made = self.export.ask(
            &process::cred(),
            |compound| {
                compound.put(&node.handle);
                compound.save();
                compound.put(&self.handle);
                compound.link(name);
                directory_attributes(compound);
                compound.restore();
                compound.attributes(Attributes::ALL);
            },
            |answers| {
                answers.done(Operation::PUTFH)?;
                answers.done(Operation::SAVEFH)?;
                answers.done(Operation::PUTFH)?;
                let change = answers.link()?;
                let own = at_end(answers.attributes())?;
                let linked = next_attributes(answers, Operation::RESTOREFH)?;
                Ok((change, own, linked))
            },
        );
        let (change, own, linked) = self.heard(made).inspect_err(|_| self.doubt_name(name))?;
        self.took(&change, own, name, Some(node.clone()));
        match linked {
            Some(attributes) => node.take_own(&attributes),
            None => node.expire(),
        }
        Ok(())
    }

    /// Has `name` go. Returns whether what had it has a name less, as a file
    /// that is open gets another one.
    pub fn remove(&self, name: &[u8]) -> Result<bool> {
        self.check_dir()?;
        let node = self.names.last(name);
        if let Some(node) = &node {
            if self.hide(name, node)? {
                return Ok(false);
            }
        }
        self.remove_at_server(name, node).map(|()| true)
    }

    fn remove_at_server(&self, name: &[u8], node: Option<Arc<Node>>) -> Result<()> {
        let removed = self.export.ask(
            &process::cred(),
            |compound| {
                compound.put(&self.handle);
                compound.remove(name);
                directory_attributes(compound);
                if let Some(node) = &node {
                    compound.put(&node.handle);
                    compound.attributes(Attributes::ALL);
                }
            },
            |answers| {
                answers.done(Operation::PUTFH)?;
                let change = answers.remove()?;
                let own = at_end(answers.attributes())?;
                let left = match (&own, &node) {
                    (Some(_), Some(_)) => next_attributes(answers, Operation::PUTFH)?,
                    _ => None,
                };
                Ok((change, own, left))
            },
        );
        let (change, own, left) = self.heard(removed).inspect_err(|_| self.doubt_name(name))?;
        self.took(&change, own, name, None);
        if let Some(node) = node {
            node.counts_links(left);
        }
        Ok(())
    }

    /// Gives a file that is open another name in the place of `name`, which is
    /// to go, as the server would take the file away with its last name. It
    /// goes with the last opening. Returns whether that was needed.
    fn hide(&self, name: &[u8], node: &Arc<Node>) -> Result<bool> {
        if !node.is_open() || node.is_dir() {
            return Ok(false);
        }
        if let Some(hidden) = &*node.hidden.lock() {
            // It has the other name already, which goes by itself.
            let is_it = ptr::eq(&*hidden.dir, self) && *hidden.name == *name;
            return if is_it { Err(Errno::EBUSY) } else { Ok(false) };
        }
        let hidden = self.free_name(node)?;
        self.rename_at_server(name, self, &hidden)?;
        let old = node.hidden.lock().replace(Hidden {
            dir: self.arc()?,
            name: hidden,
        });
        drop(old);
        // It may have been closed meanwhile.
        if !node.is_open() {
            node.end_hidden();
        }
        Ok(true)
    }

    fn free_name(&self, node: &Node) -> Result<Box<[u8]>> {
        for _ in 0..ATTEMPTS {
            let number = HIDDEN.fetch_add(1, Ordering::Relaxed);
            let name = format!(".nfs{:016x}{number:08x}", node.number());
            match self.find(name.as_bytes()) {
                Err(Errno::ENOENT) => return Ok(Vec::from(name).into_boxed_slice()),
                Err(error) => return Err(error),
                Ok(_) => {}
            }
        }
        Err(Errno::EBUSY)
    }

    /// Has the name go that an open file had after it lost its own. Waits for
    /// nothing.
    pub fn end_hidden(&self) {
        let hidden = self.hidden.lock().take();
        let Some(Hidden { dir, name }) = hidden else {
            return;
        };
        dir.doubt_name(&name);
        let owner = &dir.export.owner;
        let add = |compound: &mut Compound| {
            compound.put(&dir.handle);
            compound.remove(&name);
        };
        // Without memory the name stays behind.
        dir.export.start(owner, add, Box::new(|_| {}));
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
        if mode != RenameMode::Replace {
            // The protocol has no such thing.
            return Err(Errno::EINVAL);
        }
        let target = new_dir.names.last(new);
        let moved = self.names.last(old);
        let is_same = match (&moved, &target) {
            (Some(moved), Some(target)) => Arc::ptr_eq(moved, target),
            _ => false,
        };
        let target = target.filter(|_| !is_same);
        let is_hidden = match &target {
            Some(target) => new_dir.hide(new, target)?,
            None => false,
        };
        self.rename_at_server(old, new_dir, new)?;
        match target {
            // It has as many names as before.
            Some(target) if is_hidden => target.expire(),
            Some(target) => target.counts_links(None),
            None => {}
        }
        Ok(())
    }

    fn rename_at_server(&self, old: &[u8], new_dir: &Node, new: &[u8]) -> Result<()> {
        let stays = ptr::eq(self, new_dir);
        let moved = self.names.last(old);
        let renamed = self.export.ask(
            &process::cred(),
            |compound| {
                compound.put(&self.handle);
                compound.save();
                compound.put(&new_dir.handle);
                compound.rename(old, new);
                directory_attributes(compound);
                if !stays {
                    compound.restore();
                    directory_attributes(compound);
                }
            },
            |answers| {
                answers.done(Operation::PUTFH)?;
                answers.done(Operation::SAVEFH)?;
                answers.done(Operation::PUTFH)?;
                let (from, to) = answers.rename()?;
                let of_new = at_end(answers.attributes())?;
                let of_old = match (stays, &of_new) {
                    (false, Some(_)) => next_attributes(answers, Operation::RESTOREFH)?,
                    _ => None,
                };
                Ok((from, to, of_old, of_new))
            },
        );
        let (from, to, of_old, of_new) = self.heard(renamed).inspect_err(|_| {
            self.doubt_name(old);
            new_dir.doubt_name(new);
        })?;
        match stays {
            // Both numbers are of the one directory.
            true => self.names.changed(&from, old, None),
            false => self.took(&from, of_old, old, None),
        }
        match moved {
            Some(node) => {
                node.expire();
                new_dir.names.changed(&to, new, Some(node));
            }
            None => new_dir.names.forget(new),
        }
        match of_new {
            Some(attributes) => new_dir.take_after(&to, &attributes),
            None => new_dir.expire(),
        }
        Ok(())
    }
}
