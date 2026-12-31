//! The control group hierarchy: which groups there are, what each one may
//! host, how many processes and threads are in it, and what its files say
//! and take, with the rules of Linux's cgroup v2.
//!
//! [`Tree`] knows groups by number and their members only by count. Its
//! caller keeps which process is where, and gives every group a handle,
//! which the tree hands back with the files whose contents changed for
//! those who wait on them. Nothing is counted for the root, which holds
//! whatever is nowhere else.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

mod control;
pub mod cpu;
pub mod cpuset;
pub mod devices;
mod file;
pub mod io;
pub mod kept;
pub mod memory;
pub mod number;
#[cfg(test)]
mod tests;

use alloc::{collections::BTreeMap, vec::Vec};

use abi::Errno;

pub use self::control::Controllers;
pub use self::file::{member, Effect, File};

pub type Result<T> = core::result::Result<T, Errno>;

/// A group's number, which is never used again.
pub type Id = u64;

pub const ROOT: Id = 1;

/// The limit that is no limit for `pids.max`, one past the highest number
/// of processes and threads there can be.
const PIDS_MAX: i64 = (1 << 22) + 1;

/// How many groups may be below each other under the root. The kernel goes
/// through a line of groups at a switch between tasks and at a fork, with
/// interrupts masked, so the time that takes grows with the depth.
const MAX_LEVELS: i64 = 1024;

/// Members of a group: processes that have a thread, their threads, and
/// those of the threads that rest because a freeze or a stop holds them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Members {
    pub processes: u32,
    pub threads: u32,
    pub resting: u32,
}

/// What the `pids` controller counts.
#[derive(Debug)]
struct Pids {
    /// The processes and threads in the group and below it, with the
    /// processes that ended and nobody reaped.
    current: u64,
    peak: u64,
    max: i64,
    /// How often a fork failed for the limit of the group or of one below
    /// it, and for its own.
    events: u64,
    local_events: u64,
}

impl Pids {
    fn new(current: u64) -> Pids {
        Pids {
            current,
            peak: current,
            max: PIDS_MAX,
            events: 0,
            local_events: 0,
        }
    }
}

/// A fork that puts its child in a group.
#[derive(Debug, PartialEq, Eq)]
pub struct Start {
    id: Id,
    kills: u64,
}

impl Start {
    pub fn group(&self) -> Id {
        self.id
    }
}

struct Group<T> {
    handle: T,
    /// `None` only for the root.
    parent: Option<Id>,
    name: Vec<u8>,
    children: BTreeMap<Vec<u8>, Id>,
    /// The controllers the group gives its children.
    subtree_control: Controllers,
    /// Nothing names the group any more; it stays while an unreaped process
    /// is counted in it, or such a group is below it.
    removed: bool,
    /// Live groups below, and removed ones that are still there.
    descendants: u32,
    removed_descendants: u32,
    max_depth: i32,
    max_descendants: i32,
    members: Members,
    /// Forks that made sure they may put their child here.
    starting: u32,
    /// Who names other groups from this one, live or not.
    viewpoints: u32,
    /// How often `cgroup.kill` ended everything here.
    kills: u64,
    populated_children: u32,
    /// What `cgroup.freeze` says.
    freeze: bool,
    /// Whether the group or one above it says so.
    freezing: bool,
    /// Every thread in the group and below rests.
    frozen: bool,
    /// Children whose `frozen` does not hold.
    thawed_children: u32,
    cpu: cpu::Settings,
    cpuset: cpuset::Cpuset,
    memory: memory::Memory,
    io: io::Weights,
    pids: Pids,
    filters: [devices::Filters; devices::HOOKS],
}

impl<T> Group<T> {
    fn populated(&self) -> bool {
        self.members.processes > 0 || self.populated_children > 0
    }
}

pub struct Tree<T> {
    groups: BTreeMap<Id, Group<T>>,
    next: Id,
    available: Controllers,
    changed: Vec<(T, File)>,
}

impl<T: Clone> Tree<T> {
    /// A hierarchy of the root alone, with the controllers `available`.
    pub fn new(root: T, available: Controllers) -> Tree<T> {
        let mut tree = Tree {
            groups: BTreeMap::new(),
            next: ROOT,
            available,
            changed: Vec::new(),
        };
        tree.insert(root, None, Vec::new(), false);
        tree
    }

    fn insert(&mut self, handle: T, parent: Option<Id>, name: Vec<u8>, freezing: bool) -> Id {
        let id = self.next;
        self.next += 1;
        let cpus = parent.map_or(1, |parent| self.cpus(parent));
        let group = Group {
            handle,
            parent,
            name,
            children: BTreeMap::new(),
            subtree_control: Controllers::NONE,
            removed: false,
            descendants: 0,
            removed_descendants: 0,
            max_depth: i32::MAX,
            max_descendants: i32::MAX,
            members: Members::default(),
            starting: 0,
            viewpoints: 0,
            kills: 0,
            populated_children: 0,
            freeze: false,
            freezing,
            frozen: freezing,
            thawed_children: 0,
            cpu: cpu::Settings::DEFAULT,
            cpuset: cpuset::Cpuset::with(cpus),
            memory: memory::Memory::new(),
            io: io::Weights::NEW,
            pids: Pids::new(0),
            filters: Default::default(),
        };
        self.groups.insert(id, group);
        id
    }

    fn group(&self, id: Id) -> &Group<T> {
        self.groups.get(&id).expect("a group in use is in the tree")
    }

    fn group_mut(&mut self, id: Id) -> &mut Group<T> {
        self.groups
            .get_mut(&id)
            .expect("a group in use is in the tree")
    }

    /// The group, unless it has been removed: `ENODEV`.
    fn live(&self, id: Id) -> Result<&Group<T>> {
        self.groups
            .get(&id)
            .filter(|group| !group.removed)
            .ok_or(Errno::ENODEV)
    }

    /// `id` and every group above it, the root last.
    fn upward(&self, id: Id) -> impl Iterator<Item = Id> + '_ {
        core::iter::successors(Some(id), |id| self.groups.get(id)?.parent)
    }

    /// Has `change` change `id` and every group above it.
    fn change_upward(&mut self, id: Id, mut change: impl FnMut(&mut Group<T>)) {
        let mut at = Some(id);
        while let Some(id) = at {
            let group = self.group_mut(id);
            change(group);
            at = group.parent;
        }
    }

    /// `id` and every live group below it, parents first.
    fn downward(&self, id: Id) -> Vec<Id> {
        let mut found = alloc::vec![id];
        let mut next = 0;
        while next < found.len() {
            found.extend(self.group(found[next]).children.values());
            next += 1;
        }
        found
    }

    /// The files whose contents changed since the last call, each with the
    /// handle of its group.
    pub fn take_changed(&mut self) -> Vec<(T, File)> {
        core::mem::take(&mut self.changed)
    }

    fn change(&mut self, id: Id, file: File) {
        let handle = self.group(id).handle.clone();
        self.changed.push((handle, file));
    }

    pub fn handle(&self, id: Id) -> T {
        self.group(id).handle.clone()
    }

    pub fn is_removed(&self, id: Id) -> bool {
        self.live(id).is_err()
    }

    /// Whether group `id` is there, or was removed and somebody still counts
    /// in it.
    pub fn has_group(&self, id: Id) -> bool {
        self.groups.contains_key(&id)
    }

    /// The handle of group `id`, unless it is gone.
    pub fn find(&self, id: Id) -> Option<T> {
        Some(self.live(id).ok()?.handle.clone())
    }

    /// The group above `id`, which is itself for the root, unless `id` is
    /// gone.
    pub fn above(&self, id: Id) -> Option<Id> {
        Some(self.live(id).ok()?.parent.unwrap_or(id))
    }

    pub fn child(&self, id: Id, name: &[u8]) -> Option<T> {
        let child = *self.live(id).ok()?.children.get(name)?;
        Some(self.handle(child))
    }

    /// The names and handles of the groups directly below `id`.
    pub fn children(&self, id: Id) -> Vec<(Vec<u8>, T)> {
        let Ok(group) = self.live(id) else {
            return Vec::new();
        };
        let named = |(name, &child): (&Vec<u8>, &Id)| (name.clone(), self.handle(child));
        group.children.iter().map(named).collect()
    }

    /// The handles of `id` and of every group below it.
    pub fn within(&self, id: Id) -> Vec<T> {
        let below = self.downward(id);
        below.into_iter().map(|id| self.handle(id)).collect()
    }

    /// Keeps group `id`, to name others from it, until as many calls of
    /// [`Tree::let_go`].
    pub fn hold(&mut self, id: Id) {
        self.group_mut(id).viewpoints += 1;
    }

    pub fn let_go(&mut self, id: Id) {
        self.group_mut(id).viewpoints -= 1;
        self.collect(id);
    }

    /// The path of group `id` from group `from`, as `/proc/<pid>/cgroup` has
    /// it: one that is not below that starts with a `..` for each step up.
    /// `None` once the group is forgotten.
    pub fn path(&self, id: Id, from: Id) -> Option<Vec<u8>> {
        let group = self.groups.get(&id)?;
        if id == from {
            return Some(b"/".to_vec());
        }
        let above = self.common(id, from);
        let until = |start| self.upward(start).take_while(move |&id| id != above);
        let mut path = b"/..".repeat(until(from).count());
        let mut names: Vec<&[u8]> = until(id).map(|id| &self.group(id).name[..]).collect();
        names.reverse();
        for name in names {
            path.push(b'/');
            path.extend_from_slice(name);
        }
        if group.removed {
            path.extend_from_slice(b" (deleted)");
        }
        Some(path)
    }

    /// Whether `id` is `above` or a group below it.
    pub fn is_within(&self, id: Id, above: Id) -> bool {
        self.upward(id).any(|id| id == above)
    }

    /// The nearest group that holds both `a` and `b`.
    pub fn common(&self, a: Id, b: Id) -> Id {
        let depth = |id| self.upward(id).count();
        let (mut a, mut b) = ((a, depth(a)), (b, depth(b)));
        while a.0 != b.0 {
            let deeper = if a.1 >= b.1 { &mut a } else { &mut b };
            *deeper = (self.group(deeper.0).parent.unwrap_or(ROOT), deeper.1 - 1);
        }
        a.0
    }

    /// Makes group `name` in `parent`. `make` gives its handle, from its
    /// number. `EAGAIN` when a group above allows no more groups, or none
    /// as deep, and below [`MAX_LEVELS`] groups.
    pub fn create(&mut self, parent: Id, name: &[u8], make: impl FnOnce(Id) -> T) -> Result<T> {
        let group = self.live(parent)?;
        if name.contains(&b'\n') {
            return Err(Errno::EINVAL);
        }
        if group.children.contains_key(name) {
            return Err(Errno::EEXIST);
        }
        let freezing = group.freezing;
        for (depth, above) in (1i64..).zip(self.upward(parent)) {
            let above = self.group(above);
            let full = i64::from(above.descendants) >= i64::from(above.max_descendants);
            if full || depth > i64::from(above.max_depth).min(MAX_LEVELS) {
                return Err(Errno::EAGAIN);
            }
        }
        let handle = make(self.next);
        let id = self.insert(handle.clone(), Some(parent), name.to_vec(), freezing);
        self.group_mut(parent).children.insert(name.to_vec(), id);
        self.change_upward(parent, |above| above.descendants += 1);
        if !freezing {
            self.group_mut(parent).thawed_children += 1;
            self.settle(parent);
        }
        Ok(handle)
    }

    /// Removes group `name` of `parent`. `EBUSY` while it has a process or
    /// a group in it.
    pub fn remove(&mut self, parent: Id, name: &[u8]) -> Result<()> {
        let id = *self.live(parent)?.children.get(name).ok_or(Errno::ENOENT)?;
        let group = self.group(id);
        if group.populated() || !group.children.is_empty() || group.starting > 0 {
            return Err(Errno::EBUSY);
        }
        let thawed = !group.frozen;
        self.group_mut(id).removed = true;
        self.group_mut(parent).children.remove(name);
        self.change_upward(parent, |above| {
            above.descendants -= 1;
            above.removed_descendants += 1;
        });
        if thawed {
            self.group_mut(parent).thawed_children -= 1;
            self.settle(parent);
        }
        self.collect(id);
        Ok(())
    }

    /// Forgets removed group `id` once nothing is counted in it, and then
    /// the removed ones above it that waited for that.
    fn collect(&mut self, id: Id) {
        let mut at = id;
        let mut forgotten = 0;
        let mut goes = true;
        loop {
            let group = self.group_mut(at);
            group.removed_descendants -= forgotten;
            let held =
                group.pids.current > 0 || group.removed_descendants > 0 || group.viewpoints > 0;
            goes &= group.removed && !held;
            let Some(parent) = group.parent else {
                return;
            };
            if goes {
                self.groups.remove(&at);
                forgotten += 1;
            } else if forgotten == 0 {
                return;
            }
            at = parent;
        }
    }

    /// Counts `members` into group `id`.
    pub fn join(&mut self, id: Id, members: Members) {
        if id == ROOT {
            return;
        }
        let group = self.group_mut(id);
        let was = group.populated();
        group.members.processes += members.processes;
        group.members.threads += members.threads;
        group.members.resting += members.resting;
        self.settle(id);
        self.populate(id, was);
    }

    /// Takes `members` out of the count of group `id`.
    pub fn leave(&mut self, id: Id, members: Members) {
        if id == ROOT {
            return;
        }
        let group = self.group_mut(id);
        let was = group.populated();
        group.members.processes -= members.processes;
        group.members.threads -= members.threads;
        group.members.resting -= members.resting;
        self.settle(id);
        self.populate(id, was);
    }

    /// One thread of group `id` came to rest, or woke.
    pub fn rest(&mut self, id: Id, resting: bool) {
        if id == ROOT {
            return;
        }
        let members = &mut self.group_mut(id).members;
        if resting {
            members.resting += 1;
        } else {
            members.resting -= 1;
        }
        self.settle(id);
    }

    /// Tells the groups above `id` whether it is populated, when that is
    /// not what it `was`.
    fn populate(&mut self, mut id: Id, mut was: bool) {
        while self.group(id).populated() != was {
            if id != ROOT {
                self.change(id, File::Events);
            }
            let populated = !was;
            let Some(parent) = self.group(id).parent else {
                return;
            };
            let above = self.group_mut(parent);
            was = above.populated();
            if populated {
                above.populated_children += 1;
            } else {
                above.populated_children -= 1;
            }
            id = parent;
        }
    }

    /// Works out whether group `id` is frozen, and then the ones above it
    /// that this changes.
    fn settle(&mut self, mut id: Id) {
        loop {
            let group = self.group_mut(id);
            let frozen = group.freezing
                && group.members.resting == group.members.threads
                && group.thawed_children == 0;
            if frozen == group.frozen {
                return;
            }
            group.frozen = frozen;
            let Some(parent) = group.parent else {
                return;
            };
            self.change(id, File::Events);
            let above = self.group_mut(parent);
            if frozen {
                above.thawed_children -= 1;
            } else {
                above.thawed_children += 1;
            }
            id = parent;
        }
    }

    /// Whether the threads of group `id` must rest.
    pub fn freezing(&self, id: Id) -> bool {
        self.group(id).freezing
    }

    fn set_freeze(&mut self, id: Id, freeze: bool) {
        self.group_mut(id).freeze = freeze;
        let below = self.downward(id);
        for &id in &below {
            let above = self.group(id).parent;
            let inherited = above.is_some_and(|above| self.group(above).freezing);
            let group = self.group_mut(id);
            group.freezing = group.freeze || inherited;
        }
        for &id in below.iter().rev() {
            self.settle(id);
        }
    }

    /// Counts one more process or thread in group `id` and above, for a
    /// fork. `EAGAIN` when one of them has as many as its `pids.max` lets
    /// it.
    pub fn charge(&mut self, id: Id) -> Result<()> {
        let mut full = None;
        let mut at = id;
        while let Some(above) = self.group(at).parent {
            let pids = &mut self.group_mut(at).pids;
            if pids.current as i64 >= pids.max {
                full = Some(at);
                break;
            }
            pids.current += 1;
            pids.peak = pids.peak.max(pids.current);
            at = above;
        }
        let Some(full) = full else {
            return Ok(());
        };
        let mut at = id;
        while at != full {
            self.group_mut(at).pids.current -= 1;
            at = self.group(at).parent.unwrap_or(ROOT);
        }
        self.group_mut(full).pids.local_events += 1;
        self.change(full, File::PidsEventsLocal);
        let mut at = full;
        while let Some(above) = self.group(at).parent {
            self.group_mut(at).pids.events += 1;
            self.change(at, File::PidsEvents);
            at = above;
        }
        Err(Errno::EAGAIN)
    }

    /// Counts `count` processes and threads in group `id` and above that
    /// moved there, which no limit stops.
    pub fn charge_moved(&mut self, id: Id, count: u64) {
        let mut at = id;
        while let Some(above) = self.group(at).parent {
            let pids = &mut self.group_mut(at).pids;
            pids.current += count;
            pids.peak = pids.peak.max(pids.current);
            at = above;
        }
    }

    /// Takes back `count` charges of group `id`.
    pub fn uncharge(&mut self, id: Id, count: u64) {
        let mut at = id;
        while let Some(above) = self.group(at).parent {
            let pids = &mut self.group_mut(at).pids;
            let Some(left) = pids.current.checked_sub(count) else {
                panic!("{count} leave group {at}, which counts {}", pids.current);
            };
            pids.current = left;
            at = above;
        }
        if count > 0 {
            self.collect(id);
        }
    }

    /// Keeps group `id` from being removed while a fork that puts its child
    /// there goes on, until [`Tree::started`]. `ENODEV` if it is gone.
    pub fn start(&mut self, id: Id) -> Result<Start> {
        let kills = self.live(id)?.kills;
        self.group_mut(id).starting += 1;
        Ok(Start { id, kills })
    }

    /// Whether a `cgroup.kill` came since, which must reach the child too.
    pub fn started(&mut self, start: Start) -> bool {
        let group = self.group_mut(start.id);
        group.starting -= 1;
        group.kills != start.kills
    }

    /// How many groups there are, the root among them.
    pub fn count(&self) -> usize {
        self.groups.len()
    }
}
