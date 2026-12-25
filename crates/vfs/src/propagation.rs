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

use lock::Mutex;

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

/// The number of the next group.
pub(crate) static NEXT_GROUP: AtomicU32 = AtomicU32::new(1);

impl Group {
    fn new() -> Arc<Group> {
        Group::numbered(NEXT_GROUP.fetch_add(1, Ordering::Relaxed))
    }

    pub(crate) fn numbered(id: u32) -> Arc<Group> {
        Arc::new(Group {
            id,
            members: Mutex::default(),
            slaves: Mutex::default(),
        })
    }

    /// `ENOMEM` if there is no memory for a list of so many.
    fn members(&self) -> Result<Vec<Arc<Mount>>> {
        // Nobody else changes it, as the caller has the tree.
        let count = self.members.lock().len();
        let mut all = crate::room(count)?;
        let members = self.members.lock();
        let mounts = members.values().map(|member| &member.mount);
        all.extend(mounts.filter_map(Weak::upgrade));
        Ok(all)
    }

    /// Whether `seen` takes one of those that are in a namespace, or else what
    /// the first of these has as master. Looks at one at a time, since who
    /// unmounts it waits for that, and keeps none busy.
    fn listed(&self, seen: impl Fn(&Hold) -> bool) -> (bool, Option<Arc<Group>>) {
        let (mut next, mut above) = (0, None);
        loop {
            let member = {
                let members = self.members.lock();
                let Some((id, member)) = members.range(next..).next() else {
                    return (false, above.flatten());
                };
                next = id + 1;
                member.listed.clone()
            };
            let Some(member) = member.hold() else {
                continue;
            };
            if seen(&member) {
                return (true, None);
            }
            above = above.or_else(|| Some(master(&member)));
        }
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

    /// The mounts that have it as master. `ENOMEM` if there is no memory for a
    /// list of so many.
    fn slaves(&self) -> Result<Vec<Arc<Mount>>> {
        let count = self.slaves.lock().len();
        let mut all = crate::room(count)?;
        let slaves = self.slaves.lock();
        all.extend(slaves.values().filter_map(Weak::upgrade));
        Ok(all)
    }

    /// Takes one of the mounts that have it as master off its list.
    fn take_slave(&self) -> Option<Arc<Mount>> {
        loop {
            let (_, slave) = self.slaves.lock().pop_first()?;
            if let Some(slave) = slave.upgrade() {
                return Some(slave);
            }
        }
    }
}

pub(crate) fn set_peers(mount: &Arc<Mount>, group: Arc<Group>) {
    let member = Member {
        mount: Arc::downgrade(mount),
        listed: mount.listed.clone(),
    };
    group.members.lock().insert(mount.id, member);
    mount.sharing.lock().peers = Some(group);
}

pub(crate) fn set_master(mount: &Arc<Mount>, master: Option<Arc<Group>>) {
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
        let (found, next) = group.listed(&seen);
        if found {
            return Some(group.id);
        }
        above = next;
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

/// Makes all of `mounts` shared, or none if `stock` has no memory for that,
/// which is `ENOMEM`. Returns the lowest number that a group made for one of
/// them has.
pub(crate) fn share(mounts: &[Arc<Mount>], stock: &mut Stock) -> Result<u32> {
    let since = NEXT_GROUP.load(Ordering::Relaxed);
    for mount in mounts.iter().filter(|mount| !is_shared(mount)) {
        if let Err(err) = stock.take() {
            unshare(mounts, since);
            return Err(err);
        }
        set_peers(mount, Group::new());
    }
    for mount in mounts {
        mount.sharing.lock().unbindable = false;
    }
    Ok(since)
}

/// Takes back what [`share`] did when it returned `since`. Nobody else is in
/// the groups that it made.
pub(crate) fn unshare(mounts: &[Arc<Mount>], since: u32) {
    for mount in mounts {
        let mut sharing = mount.sharing.lock();
        let group = sharing.peers.take_if(|group| group.id >= since);
        drop(sharing);
        if let Some(group) = group {
            group.members.lock().remove(&mount.id);
        }
    }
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
    while let Some(slave) = group.take_slave() {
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
/// slaves go to a group that stays, and each of them moves once. Leaves them
/// in that order.
pub(crate) fn end(mounts: &mut [Arc<Mount>]) {
    mounts.sort_unstable_by_key(|mount| peers(mount).map(|group| group.id));
    for mount in mounts {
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
/// them. `ENOMEM` if there is no memory for a list of so many.
fn hearers(group: &Arc<Group>, except: &Arc<Mount>, stock: &mut Stock) -> Result<Vec<Arc<Mount>>> {
    let mut all = Vec::new();
    let mut groups = alloc::vec![group.clone()];
    let mut known = BTreeSet::new();
    while let Some(group) = groups.pop() {
        for member in group.members()? {
            if !Arc::ptr_eq(&member, except) {
                push(&mut all, member)?;
            }
        }
        for slave in group.slaves()? {
            match peers(&slave) {
                None => push(&mut all, slave)?,
                Some(own) => {
                    stock.take()?;
                    if known.insert(own.id) {
                        push(&mut groups, own)?;
                    }
                }
            }
        }
    }
    Ok(all)
}

/// The mounts of a tree, each after the one it is on, for as long as no
/// namespace holds them.
pub(crate) type Tree = Vec<Arc<Mount>>;

/// Memory for what a change makes for each of many mounts, of which one call
/// may copy a hundred thousand before others can settle for what they take. It
/// is asked for the next few at a time. The first few are as what any call
/// allocates. The locks of a namespace and of its groups spin, so the task keeps
/// its CPU, and the memory set aside on it, from one [`Stock::take`] to the next.
pub(crate) struct Stock {
    left: usize,
    /// The mounts of a copy that failed, for the caller to drop once it let go
    /// of [`TREE`](crate::mount::TREE).
    spoiled: Tree,
}

impl Default for Stock {
    fn default() -> Stock {
        Stock {
            left: Stock::FEW,
            spoiled: Tree::new(),
        }
    }
}

impl Stock {
    const FEW: usize = 16;
    /// For how many mounts it asks.
    const COUNT: usize = 64;
    /// More than one of the steps for a mount takes: a copy with its place on
    /// another, a group, or an entry in the list of a namespace.
    const EACH: usize = 1536;

    /// Takes the memory for a step of one mount. `ENOMEM` if there is none.
    pub(crate) fn take(&mut self) -> Result<()> {
        if self.left == 0 {
            crate::room_for(Stock::COUNT * Stock::EACH)?;
            self.left = Stock::COUNT;
        }
        self.left -= 1;
        Ok(())
    }
}

const _: () = assert!(4 * size_of::<Mount>() <= Stock::EACH);

/// Makes room for one more at the end of `list`, or fails with `ENOMEM`.
fn grow<T>(list: &mut Vec<T>) -> Result<()> {
    if list.len() == list.capacity() {
        let mut longer = crate::room((2 * list.len()).max(4))?;
        longer.append(list);
        *list = longer;
    }
    Ok(())
}

/// Adds `value` at the end of `list`, or fails with `ENOMEM`.
pub(crate) fn push<T>(list: &mut Vec<T>, value: T) -> Result<()> {
    grow(list)?;
    list.push(value);
    Ok(())
}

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
/// copy whether the mount may get one. With its error, or `ENOMEM`, come the
/// copies made until then.
pub(crate) fn echoes(
    source: &Arc<Mount>,
    on: &Arc<Mount>,
    group: &Arc<Group>,
    dentry: &Arc<Dentry>,
    may: &mut dyn FnMut(&Arc<Mount>) -> Result<()>,
    stock: &mut Stock,
) -> (Vec<Echo>, Result<()>) {
    let mut spread = Spread {
        dentry,
        may,
        stock,
        all: Vec::new(),
    };
    let done = spread.from(source, on, group);
    (spread.all, done)
}

/// The echoes of one mount in the making.
struct Spread<'a> {
    dentry: &'a Arc<Dentry>,
    may: &'a mut dyn FnMut(&Arc<Mount>) -> Result<()>,
    stock: &'a mut Stock,
    all: Vec<Echo>,
}

impl Spread<'_> {
    fn from(&mut self, source: &Arc<Mount>, on: &Arc<Mount>, group: &Arc<Group>) -> Result<()> {
        // Groups hear from each other in lines as long as anyone likes, so
        // nothing recurses.
        let mut left = alloc::vec![(source.clone(), Some(on), group.clone())];
        while let Some((source, on, group)) = left.pop() {
            let (source, groups) = self.within(&source, on, &group)?;
            for group in groups.into_iter().rev() {
                push(&mut left, (source.clone(), None, group))?;
            }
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
        for member in group.members()? {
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
        for slave in group.slaves()? {
            match peers(&slave) {
                None => {
                    self.echo(source, slave, Copied::Slave)?;
                }
                Some(own) => {
                    self.stock.take()?;
                    if known.insert(own.id) {
                        push(&mut groups, own)?;
                    }
                }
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
        grow(&mut self.all)?;
        let tree = copy_tree(source, &source.root, how, Unbindable::Skip, self.stock)?.new;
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

/// The mounts of a tree that were copied, and the copy of each.
pub(crate) struct Copies {
    pub(crate) old: Tree,
    pub(crate) new: Tree,
}

/// A copy of the part of `mount` under `root`, with the mounts in there.
/// Leaves out mounts of namespaces' files, which would keep the namespaces.
/// `ENOMEM` if `stock` has no more memory.
pub(crate) fn copy_tree(
    mount: &Arc<Mount>,
    root: &Arc<Dentry>,
    how: Copied,
    unbindable: Unbindable,
    stock: &mut Stock,
) -> Result<Copies> {
    stock.take()?;
    let mut copies = Copies {
        old: alloc::vec![mount.clone()],
        new: alloc::vec![mount.copy(root, how)],
    };
    let done = copy_above(&mut copies, root, how, unbindable, stock);
    match done {
        Ok(()) => Ok(copies),
        Err(err) => {
            end(&mut copies.new);
            stock.spoiled = copies.new;
            Err(err)
        }
    }
}

/// Adds the mounts that sit on the only one in `copies`, or on each other, to
/// them.
fn copy_above(
    copies: &mut Copies,
    root: &Arc<Dentry>,
    how: Copied,
    unbindable: Unbindable,
    stock: &mut Stock,
) -> Result<()> {
    let mut next = 0;
    while let Some(of) = copies.old.get(next).cloned() {
        let below = copies.new[next].clone();
        next += 1;
        for child in of.children()? {
            let Some(at) = child.mountpoint() else {
                continue;
            };
            if next == 1 && !at.dentry.is_within(root)
                || unbindable == Unbindable::Skip && is_unbindable(&child)
                || child.root.inode().pins_mounts().is_some()
            {
                continue;
            }
            stock.take()?;
            grow(&mut copies.old)?;
            grow(&mut copies.new)?;
            let child_copy = child.copy(&child.root, how);
            child_copy.put(Path {
                mount: Hold::from(&below),
                dentry: at.dentry,
            });
            copies.old.push(child);
            copies.new.push(child_copy);
        }
    }
    Ok(())
}

/// `EPERM` if a copy of the part of `mount` under `root` that skips the
/// unbindable mounts would show what one of them covers and must go on
/// covering.
pub(crate) fn may_skip_unbindable(mount: &Arc<Mount>, root: &Arc<Dentry>) -> Result<()> {
    let mut left = alloc::vec![mount.clone()];
    while let Some(of) = left.pop() {
        for child in of.children()? {
            let at = child.mountpoint().expect("a child has a place");
            if Arc::ptr_eq(&of, mount) && !at.dentry.is_within(root) {
                continue;
            }
            match is_unbindable(&child) {
                true if child.is_locked() => return Err(Errno::EPERM),
                true => {}
                false => push(&mut left, child)?,
            }
        }
    }
    Ok(())
}

/// The ids of some mounts, to look many up in.
pub(crate) struct Ids(Vec<u64>);

impl Ids {
    /// `ENOMEM` if there is no memory for a list of so many.
    pub(crate) fn of(mounts: &[Arc<Mount>]) -> Result<Ids> {
        let ids = crate::room(mounts.len())?;
        Ok(Ids::in_list(ids, mounts))
    }

    /// The same for who has to have it.
    pub(crate) fn of_all(mounts: &[Arc<Mount>]) -> Ids {
        Ids::in_list(Vec::with_capacity(mounts.len()), mounts)
    }

    fn in_list(mut ids: Vec<u64>, mounts: &[Arc<Mount>]) -> Ids {
        ids.extend(mounts.iter().map(|mount| mount.id));
        ids.sort_unstable();
        Ids(ids)
    }

    pub(crate) fn has(&self, mount: &Mount) -> bool {
        self.0.binary_search(&mount.id).is_ok()
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &u64> {
        self.0.iter()
    }
}

/// The mounts that go with `doomed`, the tree an unmount takes away: what
/// sits at the same places on the mounts that hear of it. One with another
/// mount on it stays, unless that goes too or covers it whole, and so does
/// a locked one that would show what it covers. `ENOMEM` if there is no memory
/// for a list of so many.
pub(crate) fn echoes_of_unmount(
    doomed: &[Arc<Mount>],
    stock: &mut Stock,
) -> Result<Vec<Arc<Mount>>> {
    let mut leaving = Leaving {
        doomed: Ids::of(doomed)?,
        found: BTreeMap::new(),
        staying: Vec::new(),
    };
    for mount in doomed {
        for echo in echoes_at(mount, stock)? {
            if !leaving.doomed.has(&echo) {
                stock.take()?;
                leaving.found.insert(echo.id, echo);
            }
        }
    }
    leaving.settle(stock)?;
    let mut echoes = crate::room(leaving.found.len())?;
    echoes.extend(leaving.found.into_values());
    Ok(echoes)
}

/// Which mounts an unmount takes along, while that is worked out.
struct Leaving {
    doomed: Ids,
    /// The echoes that nothing keeps as far as is known.
    found: BTreeMap<u64, Arc<Mount>>,
    /// Those that stay, and may keep others.
    staying: Vec<Arc<Mount>>,
}

impl Leaving {
    fn goes(&self, mount: &Arc<Mount>) -> bool {
        self.doomed.has(mount) || self.found.contains_key(&mount.id)
    }

    fn keep(&mut self, mount: &Arc<Mount>) {
        self.staying.extend(self.found.remove(&mount.id));
    }

    /// Looks at each mount once and then only at those next to one that
    /// stays.
    fn settle(&mut self, stock: &mut Stock) -> Result<()> {
        self.staying = crate::room(self.found.len())?;
        let mut kept = Vec::new();
        for mount in self.found.values() {
            if self.is_kept(mount)? {
                push(&mut kept, mount.clone())?;
            }
        }
        kept.iter().for_each(|mount| self.keep(mount));
        let mut under_cover = BTreeSet::new();
        while let Some(mount) = self.staying.pop() {
            self.keep_below(&mount, &mut under_cover, stock)?;
            for child in mount.children()? {
                if child.is_locked() {
                    self.keep(&child);
                }
            }
        }
        Ok(())
    }

    /// Whether `mount` stays because of one that does not go.
    fn is_kept(&self, mount: &Arc<Mount>) -> Result<bool> {
        let goes = |it: &Arc<Mount>| self.goes(it);
        let below = mount.mountpoint().expect("an echo has a place").mount;
        if mount.is_locked() && !goes(&below) {
            return Ok(true);
        }
        Ok(mount.children()?.iter().any(|child| {
            let at = child.mountpoint().expect("a child has a place");
            !Arc::ptr_eq(&at.dentry, &mount.root)
                && (!goes(child) || cover_left(child, &goes).is_some())
        }))
    }

    /// Keeps the mount that has `mount`, which stays, at a place in it,
    /// itself or on top of others that go. `under_cover` has those of them
    /// that this was found out from before.
    fn keep_below(
        &mut self,
        mount: &Arc<Mount>,
        under_cover: &mut BTreeSet<u64>,
        stock: &mut Stock,
    ) -> Result<()> {
        let mut at = mount.mountpoint();
        while let Some(Path { mount, dentry }) = at {
            if !Arc::ptr_eq(&dentry, &mount.root) {
                self.keep(&mount);
                break;
            }
            stock.take()?;
            if !self.goes(&mount) || !under_cover.insert(mount.id) {
                break;
            }
            at = mount.mountpoint();
        }
        Ok(())
    }
}

/// The mounts at the place `mount` is at on those that hear of its going.
/// `ENOMEM` if there is no memory for a list of so many.
pub(crate) fn echoes_at(mount: &Arc<Mount>, stock: &mut Stock) -> Result<Vec<Arc<Mount>>> {
    let Some(at) = mount.mountpoint() else {
        return Ok(Vec::new());
    };
    let Some(group) = peers(&at.mount) else {
        return Ok(Vec::new());
    };
    let hearers = hearers(&group, &at.mount, stock)?;
    let mut there = crate::room(hearers.len())?;
    there.extend(
        hearers
            .iter()
            .filter_map(|hearer| hearer.on_in_tree(&at.dentry)),
    );
    Ok(there)
}

/// What covers `mount` whole and does not go with it.
pub(crate) fn cover_left(
    mount: &Arc<Mount>,
    goes: &impl Fn(&Arc<Mount>) -> bool,
) -> Option<Arc<Mount>> {
    let mut cover = mount.on_in_tree(&mount.root)?;
    while goes(&cover) {
        cover = cover.on_in_tree(&cover.root)?;
    }
    Some(cover)
}
