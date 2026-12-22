//! Which mounts hear of each other's changes: the shared, slave, private
//! and unbindable mounts of `mount_namespaces(7)`.
//!
//! What is mounted on one mount of a [`Group`] is mounted on the others and
//! on their slaves as well, and what goes from one goes from all. Everything
//! here runs under [`TREE`](crate::mount::TREE).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use spin::Mutex;

use crate::dentry::Dentry;
use crate::hold::{Hold, Listed};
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
    members: Mutex<ById<Member>>,
    /// The mounts that have it as master.
    slaves: Mutex<ById<Weak<Mount>>>,
}

/// Mounts by their ids: a group may have a hundred thousand, which leave it
/// one by one.
type ById<T> = BTreeMap<u64, T>;

struct Member {
    mount: Weak<Mount>,
    listed: Arc<Listed>,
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
        let members = self.members.lock();
        let mounts = members.values().map(|member| &member.mount);
        mounts.filter_map(Weak::upgrade).collect()
    }

    /// Those that are in a namespace, for a look that keeps none busy.
    fn listed(&self) -> Vec<Hold> {
        let members = self.members.lock();
        let listed = members.values().map(|member| &member.listed);
        listed.filter_map(|listed| listed.hold()).collect()
    }

    /// One of the members.
    fn member(&self) -> Option<Arc<Mount>> {
        let mut members = self.members.lock();
        while let Some(first) = members.first_entry() {
            if let Some(member) = first.get().mount.upgrade() {
                return Some(member);
            }
            first.remove();
        }
        None
    }

    fn slaves(&self) -> Vec<Arc<Mount>> {
        let slaves = self.slaves.lock();
        slaves.values().filter_map(Weak::upgrade).collect()
    }
}

fn set_peers(mount: &Arc<Mount>, group: Arc<Group>) {
    let member = Member {
        mount: Arc::downgrade(mount),
        listed: mount.listed.clone(),
    };
    group.members.lock().insert(mount.id, member);
    mount.sharing.lock().peers = Some(group);
}

fn set_master(mount: &Arc<Mount>, master: Option<Arc<Group>>) {
    let old = core::mem::replace(&mut mount.sharing.lock().master, master.clone());
    if let Some(old) = old {
        old.slaves.lock().remove(&mount.id);
    }
    if let Some(master) = master {
        master.slaves.lock().insert(mount.id, Arc::downgrade(mount));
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
pub(crate) fn nearest_master(mount: &Mount, seen: impl Fn(&Hold) -> bool) -> Option<u32> {
    let mut above = master(mount);
    while let Some(group) = above {
        let members = group.listed();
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
    group.members.lock().remove(&mount.id);
    if group.member().is_some() {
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

/// Makes `mounts`, which go away together, private. A group comes before
/// those that hear from it, which have greater numbers. So when it ends, its
/// slaves go to a group that stays, and each of them moves once.
pub(crate) fn end(mounts: &[Arc<Mount>]) {
    let mut order: Vec<_> = mounts.iter().collect();
    order.sort_by_key(|mount| peers(mount).map(|group| group.id));
    for mount in order {
        change(mount, Propagation::Private);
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
        heard = one.member().and_then(|member| master(&member));
    }
    false
}

/// The mounts other than `except` that hear of what happens on a mount of
/// `group`: first its members, then the slaves and those that hear from
/// them.
fn hearers(group: &Arc<Group>, except: &Arc<Mount>) -> Vec<Arc<Mount>> {
    let mut all = Vec::new();
    let mut groups = alloc::vec![group.clone()];
    let mut known = BTreeSet::new();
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
                Some(own) if known.insert(own.id) => groups.push(own),
                Some(_) => {}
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
/// or in a tree that only a descriptor holds. `may` is asked before each
/// copy whether the mount may get one, and with its error come the copies
/// made until then.
pub(crate) fn echoes(
    source: &Arc<Mount>,
    on: &Arc<Mount>,
    group: &Arc<Group>,
    dentry: &Arc<Dentry>,
    may: &mut dyn FnMut(&Arc<Mount>) -> Result<()>,
) -> (Vec<Echo>, Result<()>) {
    let mut spread = Spread {
        dentry,
        may,
        all: Vec::new(),
    };
    let done = spread.from(source, on, group);
    (spread.all, done)
}

/// The echoes of one mount in the making.
struct Spread<'a> {
    dentry: &'a Arc<Dentry>,
    may: &'a mut dyn FnMut(&Arc<Mount>) -> Result<()>,
    all: Vec<Echo>,
}

impl Spread<'_> {
    fn from(&mut self, source: &Arc<Mount>, on: &Arc<Mount>, group: &Arc<Group>) -> Result<()> {
        // Groups hear from each other in lines as long as anyone likes, so
        // nothing recurses.
        let mut left = alloc::vec![(source.clone(), Some(on), group.clone())];
        while let Some((source, on, group)) = left.pop() {
            let (source, groups) = self.within(&source, on, &group)?;
            let groups = groups.into_iter().rev();
            left.extend(groups.map(|group| (source.clone(), None, group)));
        }
        Ok(())
    }

    /// Makes the echoes on the members of `group` and on those of its slaves
    /// that tell nobody. Returns the groups of the other slaves, and which
    /// copy theirs hear from.
    fn within(
        &mut self,
        source: &Arc<Mount>,
        on: Option<&Arc<Mount>>,
        group: &Arc<Group>,
    ) -> Result<(Arc<Mount>, Vec<Arc<Group>>)> {
        // With `on` the members are peers of the one the source is on.
        // Without, `group` has the group of `source` as master in what
        // `source` is on.
        let mut first = on.map(|_| source.clone());
        for member in group.members() {
            if on.is_some_and(|on| Arc::ptr_eq(on, &member)) {
                continue;
            }
            match &first {
                Some(first) => {
                    self.echo(first, member, Copied::Alike)?;
                }
                None => first = self.echo(source, member, Copied::SharedSlave)?,
            }
        }
        let source = first.as_ref().unwrap_or(source);
        let mut groups: Vec<Arc<Group>> = Vec::new();
        let mut known = BTreeSet::new();
        for slave in group.slaves() {
            match peers(&slave) {
                None => {
                    self.echo(source, slave, Copied::Slave)?;
                }
                Some(own) if known.insert(own.id) => groups.push(own),
                Some(_) => {}
            }
        }
        Ok((source.clone(), groups))
    }

    /// The copy of `source` that goes on `mount`, if one does.
    fn echo(
        &mut self,
        source: &Arc<Mount>,
        mount: Arc<Mount>,
        how: Copied,
    ) -> Result<Option<Arc<Mount>>> {
        let attached = mount.ns().is_some_and(|ns| !ns.anonymous);
        if !attached || !self.dentry.is_within(&mount.root) {
            return Ok(None);
        }
        (self.may)(&mount)?;
        let tree = copy_tree(source, &source.root, how, Unbindable::Skip);
        let root = tree[0].clone();
        let at = Path {
            mount: Hold::from(&mount),
            dentry: self.dentry.clone(),
        };
        self.all.push(Echo { tree, at });
        Ok(Some(root))
    }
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

/// The ids of `mounts`, to look many up in.
pub(crate) fn ids(mounts: &[Arc<Mount>]) -> BTreeSet<u64> {
    mounts.iter().map(|mount| mount.id).collect()
}

/// The mounts that go with `doomed`, the tree an unmount takes away: what
/// sits at the same places on the mounts that hear of it. One with another
/// mount on it stays, unless that goes too or covers it whole, and so does
/// a locked one that would show what it covers.
pub(crate) fn echoes_of_unmount(doomed: &[Arc<Mount>]) -> Vec<Arc<Mount>> {
    let mut leaving = Leaving {
        doomed: ids(doomed),
        found: BTreeMap::new(),
        staying: Vec::new(),
    };
    for echo in doomed.iter().flat_map(echoes_at) {
        if !leaving.doomed.contains(&echo.id) {
            leaving.found.insert(echo.id, echo);
        }
    }
    leaving.settle();
    leaving.found.into_values().collect()
}

/// Which mounts an unmount takes along, while that is worked out.
struct Leaving {
    doomed: BTreeSet<u64>,
    /// The echoes that nothing keeps as far as is known.
    found: BTreeMap<u64, Arc<Mount>>,
    /// Those that stay, and may keep others.
    staying: Vec<Arc<Mount>>,
}

impl Leaving {
    fn goes(&self, mount: &Arc<Mount>) -> bool {
        self.doomed.contains(&mount.id) || self.found.contains_key(&mount.id)
    }

    fn keep(&mut self, mount: &Arc<Mount>) {
        self.staying.extend(self.found.remove(&mount.id));
    }

    /// Looks at each mount once and then only at those next to one that
    /// stays.
    fn settle(&mut self) {
        let kept = self.found.values().filter(|mount| self.is_kept(mount));
        let kept: Vec<Arc<Mount>> = kept.cloned().collect();
        kept.iter().for_each(|mount| self.keep(mount));
        let mut under_cover = BTreeSet::new();
        while let Some(mount) = self.staying.pop() {
            self.keep_below(&mount, &mut under_cover);
            for child in mount.children() {
                if child.is_locked() {
                    self.keep(&child);
                }
            }
        }
    }

    /// Whether `mount` stays because of one that does not go.
    fn is_kept(&self, mount: &Arc<Mount>) -> bool {
        let goes = |it: &Arc<Mount>| self.goes(it);
        let below = mount.mountpoint().expect("an echo has a place").mount;
        mount.is_locked() && !goes(&below)
            || mount.children().iter().any(|child| {
                let at = child.mountpoint().expect("a child has a place");
                !Arc::ptr_eq(&at.dentry, &mount.root)
                    && (!goes(child) || cover_left(child, &goes).is_some())
            })
    }

    /// Keeps the mount that has `mount`, which stays, at a place in it,
    /// itself or on top of others that go. `under_cover` has those of them
    /// that this was found out from before.
    fn keep_below(&mut self, mount: &Arc<Mount>, under_cover: &mut BTreeSet<u64>) {
        let mut at = mount.mountpoint();
        while let Some(Path { mount, dentry }) = at {
            if !Arc::ptr_eq(&dentry, &mount.root) {
                return self.keep(&mount);
            }
            if !self.goes(&mount) || !under_cover.insert(mount.id) {
                return;
            }
            at = mount.mountpoint();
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
