//! Which mounts hear of each other's changes: the shared, slave, private
//! and unbindable mounts of `mount_namespaces(7)`.
//!
//! What is mounted on one mount of a [`Group`] is mounted on the others and
//! on their slaves as well, and what goes from one goes from all. Everything
//! here runs under [`TREE`](crate::mount::TREE).

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use spin::Mutex;

use crate::dentry::Dentry;
use crate::hold::Hold;
use crate::mount::Mount;
use crate::{Errno, Path, Result};

/// How a mount takes part, as `MS_SHARED` and the others set it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Propagation {
    /// Tells its group of changes and hears of theirs.
    Shared,
    /// Hears of the changes of the group it was in, and tells nobody.
    Slave,
    Private,
    /// Private, and not to be bound elsewhere.
    Unbindable,
}

/// What a mount shares, and with whom.
#[derive(Default)]
pub(crate) struct Sharing {
    pub(crate) peers: Option<Arc<Group>>,
    /// The group whose changes it hears of without telling its own.
    pub(crate) master: Option<Arc<Group>>,
    pub(crate) unbindable: bool,
}

/// Mounts that hear of each other's changes.
pub(crate) struct Group {
    pub(crate) id: u32,
    members: Mutex<Vec<Weak<Mount>>>,
    /// The mounts that have it as master.
    slaves: Mutex<Vec<Weak<Mount>>>,
}

/// How a copy of a mount takes part in what the mount does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Copied {
    /// As the mount itself: in the same group, with the same master.
    Alike,
    /// With the same propagation, leaving the new mount without an ID map.
    Unmapped,
    /// As a slave of a shared mount's group.
    Slave,
    /// The same, at the head of a group of its own.
    SharedSlave,
}

static NEXT_GROUP: AtomicU32 = AtomicU32::new(1);

impl Group {
    fn new() -> Arc<Group> {
        Arc::new(Group {
            id: NEXT_GROUP.fetch_add(1, Ordering::Relaxed),
            members: Mutex::default(),
            slaves: Mutex::default(),
        })
    }

    pub(crate) fn members(&self) -> Vec<Arc<Mount>> {
        self.members
            .lock()
            .iter()
            .filter_map(Weak::upgrade)
            .collect()
    }

    fn slaves(&self) -> Vec<Arc<Mount>> {
        self.slaves
            .lock()
            .iter()
            .filter_map(Weak::upgrade)
            .collect()
    }
}

fn remove(list: &Mutex<Vec<Weak<Mount>>>, mount: &Arc<Mount>) {
    list.lock()
        .retain(|one| !core::ptr::eq(one.as_ptr(), Arc::as_ptr(mount)));
}

fn set_peers(mount: &Arc<Mount>, group: Arc<Group>) {
    group.members.lock().push(Arc::downgrade(mount));
    mount.sharing.lock().peers = Some(group);
}

fn set_master(mount: &Arc<Mount>, master: Option<Arc<Group>>) {
    if let Some(master) = &master {
        master.slaves.lock().push(Arc::downgrade(mount));
    }
    let old = core::mem::replace(&mut mount.sharing.lock().master, master);
    if let Some(old) = old {
        remove(&old.slaves, mount);
    }
}

pub(crate) fn peers(mount: &Mount) -> Option<Arc<Group>> {
    mount.sharing.lock().peers.clone()
}

fn master(mount: &Mount) -> Option<Arc<Group>> {
    mount.sharing.lock().master.clone()
}

pub(crate) fn is_shared(mount: &Mount) -> bool {
    mount.sharing.lock().peers.is_some()
}

pub(crate) fn is_unbindable(mount: &Mount) -> bool {
    mount.sharing.lock().unbindable
}

/// The number of the nearest group that `mount` hears from which has a
/// member that `seen` takes.
pub(crate) fn nearest_master(mount: &Mount, seen: impl Fn(&Arc<Mount>) -> bool) -> Option<u32> {
    let mut above = master(mount);
    while let Some(group) = above {
        let members = group.members();
        if members.iter().any(&seen) {
            return Some(group.id);
        }
        above = members.first().and_then(|member| master(member));
    }
    None
}

/// Makes `copy`, a new mount, take part in what `of` does the way `how`
/// says.
pub(crate) fn relate(of: &Arc<Mount>, copy: &Arc<Mount>, how: Copied) {
    let (group, above) = (peers(of), master(of));
    if matches!(how, Copied::Alike | Copied::Unmapped) {
        copy.sharing.lock().unbindable = is_unbindable(of);
        set_master(copy, above);
        if let Some(group) = group {
            set_peers(copy, group);
        }
        return;
    }
    set_master(copy, group.or(above));
    if how == Copied::SharedSlave {
        make_shared(copy);
    }
}

pub(crate) fn make_shared(mount: &Arc<Mount>) {
    if !is_shared(mount) {
        set_peers(mount, Group::new());
    }
    mount.sharing.lock().unbindable = false;
}

/// Takes `mount` out of its group, which becomes its master. The last to
/// leave hears of what the group heard of, and so do the group's slaves.
fn make_slave(mount: &Arc<Mount>) {
    let Some(group) = mount.sharing.lock().peers.take() else {
        return;
    };
    remove(&group.members, mount);
    if !group.members().is_empty() {
        set_master(mount, Some(group));
        return;
    }
    let above = master(mount);
    for slave in group.slaves() {
        set_master(&slave, above.clone());
    }
}

pub(crate) fn change(mount: &Arc<Mount>, to: Propagation) {
    match to {
        Propagation::Shared => make_shared(mount),
        Propagation::Slave => make_slave(mount),
        Propagation::Private | Propagation::Unbindable => {
            make_slave(mount);
            set_master(mount, None);
            mount.sharing.lock().unbindable = to == Propagation::Unbindable;
        }
    }
}

/// Whether `to` hears of what happens on `from`.
pub(crate) fn reaches(from: &Mount, to: &Mount) -> bool {
    let Some(group) = peers(from) else {
        return false;
    };
    let mut heard = peers(to).or_else(|| master(to));
    while let Some(one) = heard {
        if Arc::ptr_eq(&one, &group) {
            return true;
        }
        heard = one.members().first().and_then(|member| master(member));
    }
    false
}

/// The mounts other than `except` that hear of what happens on a mount of
/// `group`: first its members, then the slaves and those that hear from
/// them.
fn hearers(group: &Arc<Group>, except: &Arc<Mount>) -> Vec<Arc<Mount>> {
    let mut all = Vec::new();
    let mut groups = alloc::vec![group.clone()];
    while let Some(group) = groups.pop() {
        all.extend(
            group
                .members()
                .into_iter()
                .filter(|it| !Arc::ptr_eq(it, except)),
        );
        for slave in group.slaves() {
            match peers(&slave) {
                None => all.push(slave),
                Some(own) if groups.iter().any(|known| Arc::ptr_eq(known, &own)) => {}
                Some(own) => groups.push(own),
            }
        }
    }
    all
}

/// The mounts of a tree, each after the one it is on, for as long as no
/// namespace holds them.
pub(crate) type Tree = Vec<Arc<Mount>>;

/// A copy of a tree for another mount that hears of it, with the place it
/// goes to.
pub(crate) struct Echo {
    pub(crate) tree: Tree,
    pub(crate) at: Path,
}

/// The copies of the tree on `source`, whose mounts are all shared, that go
/// on `dentry` of the mounts that hear of it when `source` goes on `dentry`
/// of `on`, a member of `group`. A mount that does not show `dentry` gets
/// none, and neither does one in no namespace, such as those on `source`,
/// or in a tree that only a descriptor holds.
pub(crate) fn echoes(
    source: &Arc<Mount>,
    on: &Arc<Mount>,
    group: &Arc<Group>,
    dentry: &Arc<Dentry>,
) -> Vec<Echo> {
    let mut all = Vec::new();
    // Groups hear from each other in lines as long as anyone likes, so
    // nothing recurses.
    let mut left = alloc::vec![(source.clone(), Some(on), group.clone())];
    while let Some((source, on, group)) = left.pop() {
        let (source, groups) = echoes_in(&source, on, &group, dentry, &mut all);
        let groups = groups.into_iter().rev();
        left.extend(groups.map(|group| (source.clone(), None, group)));
    }
    all
}

/// The echoes on the members of `group` and on those of its slaves that tell
/// nobody. Returns the groups of the other slaves, and which copy theirs
/// hear from.
fn echoes_in(
    source: &Arc<Mount>,
    on: Option<&Arc<Mount>>,
    group: &Arc<Group>,
    dentry: &Arc<Dentry>,
    all: &mut Vec<Echo>,
) -> (Arc<Mount>, Vec<Arc<Group>>) {
    let mut echo = |source: &Arc<Mount>, mount: Arc<Mount>, how| {
        let attached = mount.ns().is_some_and(|ns| !ns.anonymous);
        if !attached || !dentry.is_within(&mount.root) {
            return None;
        }
        let copy = copy_tree(source, &source.root, how, Unbindable::Skip);
        let root = copy[0].clone();
        all.push(Echo {
            tree: copy,
            at: Path {
                mount: Hold::from(&mount),
                dentry: dentry.clone(),
            },
        });
        Some(root)
    };
    // With `on` the members are peers of the one the source is on. Without,
    // `group` has the group of `source` as master in what `source` is on.
    let mut first = on.map(|_| source.clone());
    for member in group.members() {
        if on.is_some_and(|on| Arc::ptr_eq(on, &member)) {
            continue;
        }
        match &first {
            Some(first) => {
                echo(first, member, Copied::Alike);
            }
            None => first = echo(source, member, Copied::SharedSlave),
        }
    }
    let source = first.as_ref().unwrap_or(source);
    let mut groups: Vec<Arc<Group>> = Vec::new();
    for slave in group.slaves() {
        match peers(&slave) {
            None => {
                echo(source, slave, Copied::Slave);
            }
            Some(own) if groups.iter().any(|known| Arc::ptr_eq(known, &own)) => {}
            Some(own) => groups.push(own),
        }
    }
    (source.clone(), groups)
}

/// What a copy of a tree does with the unbindable mounts in it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unbindable {
    Copy,
    Skip,
}

/// A copy of the part of `mount` under `root`, with the mounts in there.
/// Leaves out mounts of namespaces' files, which would keep the namespaces.
pub(crate) fn copy_tree(
    mount: &Arc<Mount>,
    root: &Arc<Dentry>,
    how: Copied,
    unbindable: Unbindable,
) -> Tree {
    let mut copies = alloc::vec![mount.copy(root, how)];
    let mut originals = alloc::vec![mount.clone()];
    let mut next = 0;
    while let Some(of) = originals.get(next).cloned() {
        let below = copies[next].clone();
        next += 1;
        for child in of.children() {
            let Some(at) = child.mountpoint() else {
                continue;
            };
            if Arc::ptr_eq(&of, mount) && !at.dentry.is_within(root)
                || unbindable == Unbindable::Skip && is_unbindable(&child)
                || child.root.inode().pins_mounts().is_some()
            {
                continue;
            }
            let child_copy = child.copy(&child.root, how);
            child_copy.put(Path {
                mount: Hold::from(&below),
                dentry: at.dentry,
            });
            originals.push(child);
            copies.push(child_copy);
        }
    }
    copies
}

/// `EPERM` if a copy of the part of `mount` under `root` that skips the
/// unbindable mounts would show what one of them covers and must go on
/// covering.
pub(crate) fn may_skip_unbindable(mount: &Arc<Mount>, root: &Arc<Dentry>) -> Result<()> {
    let mut left = alloc::vec![mount.clone()];
    while let Some(of) = left.pop() {
        for child in of.children() {
            let at = child.mountpoint().expect("a child has a place");
            if Arc::ptr_eq(&of, mount) && !at.dentry.is_within(root) {
                continue;
            }
            match is_unbindable(&child) {
                true if child.is_locked() => return Err(Errno::EPERM),
                true => {}
                false => left.push(child),
            }
        }
    }
    Ok(())
}

/// The mounts that go with `doomed`, the tree an unmount takes away: what
/// sits at the same places on the mounts that hear of it. One with another
/// mount on it stays, unless that goes too or covers it whole, and so does
/// a locked one that would show what it covers.
pub(crate) fn echoes_of_unmount(doomed: &[Arc<Mount>]) -> Vec<Arc<Mount>> {
    let mut found: Vec<Arc<Mount>> = Vec::new();
    for mount in doomed {
        for child in echoes_at(mount) {
            if !holds(doomed, &child) && !holds(&found, &child) {
                found.push(child);
            }
        }
    }
    loop {
        let stays = found.iter().position(|mount| {
            let goes = |it: &Arc<Mount>| holds(doomed, it) || holds(&found, it);
            let below = mount.mountpoint().expect("an echo has a place").mount;
            let shows = mount.is_locked() && !goes(&below);
            shows
                || mount.children().iter().any(|child| {
                    let at = child.mountpoint().expect("a child has a place");
                    let stays = !goes(child) || cover_left(child, &goes).is_some();
                    stays && !Arc::ptr_eq(&at.dentry, &mount.root)
                })
        });
        match stays {
            Some(index) => drop(found.swap_remove(index)),
            None => return found,
        }
    }
}

/// The mounts at the place `mount` is at on those that hear of its going.
pub(crate) fn echoes_at(mount: &Arc<Mount>) -> Vec<Arc<Mount>> {
    let Some(at) = mount.mountpoint() else {
        return Vec::new();
    };
    let Some(group) = peers(&at.mount) else {
        return Vec::new();
    };
    hearers(&group, &at.mount)
        .iter()
        .filter_map(|hearer| hearer.on(&at.dentry))
        .collect()
}

fn holds(list: &[Arc<Mount>], mount: &Arc<Mount>) -> bool {
    list.iter().any(|one| Arc::ptr_eq(one, mount))
}

/// What covers `mount` whole and does not go with it.
pub(crate) fn cover_left(
    mount: &Arc<Mount>,
    goes: &impl Fn(&Arc<Mount>) -> bool,
) -> Option<Arc<Mount>> {
    let mut cover = mount.on(&mount.root)?;
    while goes(&cover) {
        cover = cover.on(&cover.root)?;
    }
    Some(cover)
}
