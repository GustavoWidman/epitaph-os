//! Nexthop objects: ways out that have an id of their own, for routes to
//! name in place of a gateway and an interface. One is a single way, a
//! black hole, or a group that spreads what it gets over others by their
//! weights. When one changes, so does every route that names it, and when
//! one goes, they go with it.
//!
//! [`Nexthops`] keeps them by id with the rules of Linux's `nexthop.c`. What
//! the routes make of a change is up to its caller, who gets the ids that
//! changed or went. Like the routes, they are in a trie whose nodes copies
//! share, and each knows its groups, so a change costs what it touches
//! however many there are.

use alloc::{collections::BTreeSet, sync::Arc, vec::Vec};

use crate::route::{
    trie::{Key, Trie},
    Hop,
};

/// What a nexthop does with a packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Way {
    /// Sends it on. The hop's weight is one.
    Hop(Hop),
    /// Drops it.
    Blackhole,
    /// Picks one of these, by id and weight. None is a group itself.
    Group(Arc<[Member]>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Member {
    pub id: u32,
    /// Its share of the packets, one at least.
    pub weight: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nexthop {
    pub id: u32,
    /// Whether it is one of IPv6. A group is of neither family.
    pub v6: bool,
    /// Who added it, as for a route.
    pub protocol: u8,
    pub way: Way,
}

impl Nexthop {
    pub fn is_group(&self) -> bool {
        matches!(self.way, Way::Group(_))
    }

    fn members(&self) -> &[Member] {
        match &self.way {
            Way::Group(members) => members,
            _ => &[],
        }
    }

    /// The interface it leaves by.
    pub fn oif(&self) -> Option<u32> {
        match self.way {
            Way::Hop(hop) => Some(hop.oif),
            _ => None,
        }
    }
}

/// Why a nexthop is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// `EEXIST`: the id is taken, and nothing says to replace it.
    Exists,
    /// `ENOENT`: there is none to replace, and nothing says to create it.
    NotFound,
    /// A group names a nexthop that is not there.
    NoMember,
    /// A group in a group.
    Nested,
    /// A black hole beside others in a group.
    Blackhole,
    /// A black hole in the place of a member of a group of several.
    BecomesBlackhole,
    /// A group in the place of a nexthop.
    BecomesGroup,
    /// A nexthop in the place of a group.
    BecomesSingle,
}

/// What a route that names a nexthop does with its packets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Leads {
    /// The routes that name it share them.
    Hops(Arc<[Hop]>),
    Blackhole,
}

/// What went, and what changed for it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Removed {
    /// The nexthops that went, those asked for first, then the groups that
    /// have no member left.
    pub gone: Vec<Nexthop>,
    /// The groups that lost a member and have others.
    pub changed: Vec<u32>,
}

/// A nexthop with what follows from it and the others.
#[derive(Clone, Debug)]
struct Held {
    nexthop: Nexthop,
    leads: Leads,
    /// Whether IPv6 routes may name it.
    suits_v6: bool,
    /// The groups it is in.
    groups: Trie<u32>,
}

/// The nexthops of a network.
#[derive(Clone, Debug, Default)]
pub struct Nexthops {
    list: Trie<Arc<Held>>,
    /// The id last given to one that named none.
    last: u32,
}

/// Where a trie has `id`. The two zeros before it put sixteen ids in a row
/// into one node.
fn key(id: u32) -> Key {
    Key {
        bits: u128::from(id) << 94,
        len: 34,
    }
}

impl Nexthops {
    /// Those that `wanted` picks, by id.
    pub fn list(&self, wanted: impl Fn(&Nexthop) -> bool) -> Vec<&Nexthop> {
        let mut list = Vec::new();
        self.each(0, |nexthop| {
            list.extend(Some(nexthop).filter(|nexthop| wanted(nexthop)));
            true
        });
        list
    }

    /// Offers `visit` those whose id is `from` or above, by id, until it
    /// returns `false`. Returns whether that was all.
    pub fn each<'a>(&'a self, from: u32, mut visit: impl FnMut(&'a Nexthop) -> bool) -> bool {
        (self.list).walk(key(from).bits, |_, held| visit(&held.nexthop))
    }

    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    /// The id last given to one that named none.
    pub fn last_id(&self) -> u32 {
        self.last
    }

    /// `list`, in any order, with the id last given to one that named none.
    pub fn from_list(list: &[Nexthop], last: u32) -> Result<Nexthops, Error> {
        let mut nexthops = Nexthops {
            last,
            ..Nexthops::default()
        };
        // A group is of others.
        for are_groups in [false, true] {
            for nexthop in list.iter().filter(|it| it.is_group() == are_groups) {
                nexthops.insert(nexthop.clone(), true, false)?;
            }
        }
        Ok(nexthops)
    }

    fn held(&self, id: u32) -> Option<&Held> {
        self.list.get(key(id)).map(|held| &**held)
    }

    pub fn get(&self, id: u32) -> Option<&Nexthop> {
        self.held(id).map(|held| &held.nexthop)
    }

    /// An id for a nexthop that names none.
    pub fn take_id(&mut self) -> u32 {
        loop {
            self.last = self.last.wrapping_add(1);
            if self.last != 0 && self.get(self.last).is_none() {
                return self.last;
            }
        }
    }

    /// Whether a group of `members` may be.
    fn check_group(&self, members: &[Member]) -> Result<(), Error> {
        for member in members {
            match &self.get(member.id).ok_or(Error::NoMember)?.way {
                Way::Group(_) => return Err(Error::Nested),
                Way::Blackhole if members.len() > 1 => return Err(Error::Blackhole),
                _ => {}
            }
        }
        Ok(())
    }

    /// Adds `nexthop`, or puts it in the place of the one with its id if
    /// `replace` says so. One that is not there is added unless `replace`
    /// comes without `create`.
    pub fn insert(&mut self, nexthop: Nexthop, create: bool, replace: bool) -> Result<(), Error> {
        self.check_group(nexthop.members())?;
        let id = nexthop.id;
        if let Some(old) = self.held(id) {
            match (old.nexthop.is_group(), nexthop.is_group()) {
                _ if !replace => return Err(Error::Exists),
                (true, false) => return Err(Error::BecomesSingle),
                (false, true) => return Err(Error::BecomesGroup),
                _ => {}
            }
            let shared = |&group: &u32| self.get(group).is_some_and(|g| g.members().len() > 1);
            if nexthop.way == Way::Blackhole && self.groups_of(id).iter().any(shared) {
                return Err(Error::BecomesBlackhole);
            }
        } else if replace && !create {
            return Err(Error::NotFound);
        }
        self.leave(id);
        self.put(nexthop);
        for group in self.groups_of(id) {
            if let Some(group) = self.get(group).cloned() {
                self.put(group);
            }
        }
        Ok(())
    }

    /// Keeps `nexthop`, whose members are there, with what follows from it
    /// and them.
    fn put(&mut self, nexthop: Nexthop) {
        let id = nexthop.id;
        let (leads, suits_v6) = match &nexthop.way {
            Way::Hop(hop) => (Leads::Hops([*hop].into()), nexthop.v6),
            Way::Blackhole => (Leads::Blackhole, nexthop.v6),
            Way::Group(members) => self.spread(members),
        };
        for member in nexthop.members() {
            if self
                .held(member.id)
                .is_some_and(|held| held.groups.get(key(id)).is_none())
            {
                self.edit(member.id, |held| {
                    held.groups.entry(key(id), || id);
                });
            }
        }
        let groups = self.held(id).map(|held| held.groups.clone());
        self.hold(Held {
            nexthop,
            leads,
            suits_v6,
            groups: groups.unwrap_or_default(),
        });
    }

    fn hold(&mut self, held: Held) {
        let key = key(held.nexthop.id);
        let held = Arc::new(held);
        let made = held.clone();
        *self.list.entry(key, || made) = held;
    }

    /// Where a group of `members` leads, and whether for IPv6 too.
    fn spread(&self, members: &[Member]) -> (Leads, bool) {
        let mut hops = Vec::with_capacity(members.len());
        let mut suits_v6 = true;
        for member in members {
            let Some(nexthop) = self.get(member.id) else {
                continue;
            };
            suits_v6 &= nexthop.v6;
            match nexthop.way {
                Way::Hop(hop) => hops.push(Hop {
                    weight: member.weight,
                    ..hop
                }),
                _ => return (Leads::Blackhole, suits_v6),
            }
        }
        (Leads::Hops(hops.into()), suits_v6)
    }

    fn edit(&mut self, id: u32, change: impl FnOnce(&mut Held)) {
        if let Some(mut held) = self.held(id).cloned() {
            change(&mut held);
            self.hold(held);
        }
    }

    /// Has the members of `id`, if it is a group, forget it.
    fn leave(&mut self, id: u32) {
        let Some(Way::Group(members)) = self.get(id).map(|group| group.way.clone()) else {
            return;
        };
        for member in &*members {
            self.edit(member.id, |held| held.groups.remove(key(id)));
        }
    }

    /// The groups that nexthop `id` is in, by id.
    pub fn groups_of(&self, id: u32) -> Vec<u32> {
        let mut groups = Vec::new();
        if let Some(held) = self.held(id) {
            held.groups.walk(0, |_, &group| {
                groups.push(group);
                true
            });
        }
        groups
    }

    /// Removes the nexthops `ids`, also from their groups; a group that has
    /// no other member goes too.
    pub fn remove(&mut self, ids: &[u32]) -> Removed {
        let mut removed = Removed::default();
        let mut groups = BTreeSet::new();
        for &id in ids {
            let Some(nexthop) = self.get(id).cloned() else {
                continue;
            };
            groups.extend(self.groups_of(id));
            self.leave(id);
            self.list.remove(key(id));
            removed.gone.push(nexthop);
        }
        for id in groups {
            let Some(group) = self.get(id).cloned() else {
                continue;
            };
            let there = |member: &&Member| self.get(member.id).is_some();
            let left: Arc<[Member]> = group.members().iter().filter(there).copied().collect();
            if left.is_empty() {
                self.list.remove(key(id));
                removed.gone.push(group);
                continue;
            }
            self.put(Nexthop {
                way: Way::Group(left),
                ..group
            });
            removed.changed.push(id);
        }
        removed
    }

    /// Where a route that names `id` leads.
    pub fn leads(&self, id: u32) -> Option<&Leads> {
        self.held(id).map(|held| &held.leads)
    }

    /// Whether an IPv6 route may name `id`: Linux has IPv4 ones for IPv4
    /// alone.
    pub fn suits_v6(&self, id: u32) -> bool {
        self.held(id).is_some_and(|held| held.suits_v6)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn hop(oif: u32) -> Hop {
        Hop {
            gateway: None,
            oif,
            onlink: false,
            weight: 1,
        }
    }

    fn single(id: u32, oif: u32) -> Nexthop {
        Nexthop {
            id,
            v6: false,
            protocol: 4,
            way: Way::Hop(hop(oif)),
        }
    }

    fn blackhole(id: u32) -> Nexthop {
        Nexthop {
            way: Way::Blackhole,
            ..single(id, 1)
        }
    }

    fn group(id: u32, members: &[(u32, u16)]) -> Nexthop {
        let member = |&(id, weight)| Member { id, weight };
        Nexthop {
            way: Way::Group(members.iter().map(member).collect()),
            ..single(id, 0)
        }
    }

    fn table(nexthops: &[Nexthop]) -> Nexthops {
        let mut table = Nexthops::default();
        for nexthop in nexthops {
            table.insert(nexthop.clone(), true, false).unwrap();
        }
        table
    }

    fn ids(table: &Nexthops) -> Vec<u32> {
        let all = table.list(|_| true);
        all.iter().map(|nexthop| nexthop.id).collect()
    }

    #[test]
    fn inserts_as_the_flags_say() {
        let mut table = table(&[single(5, 1), single(2, 1)]);
        assert_eq!(ids(&table), [2, 5]);
        let again = single(5, 2);
        assert_eq!(table.insert(again.clone(), true, false), Err(Error::Exists));
        assert_eq!(table.insert(again.clone(), false, true), Ok(()));
        assert_eq!(table.get(5), Some(&again));
        assert_eq!(
            table.insert(single(6, 1), false, true),
            Err(Error::NotFound)
        );
        assert_eq!(table.insert(single(6, 1), true, true), Ok(()));
        // Without a word on creating it, one is created all the same.
        assert_eq!(table.insert(single(7, 1), false, false), Ok(()));
    }

    #[test]
    fn gives_ids() {
        let mut table = table(&[single(1, 1), single(2, 1), single(4, 1)]);
        assert_eq!(table.take_id(), 3);
        assert_eq!(table.take_id(), 5);
        table.last = u32::MAX - 1;
        assert_eq!(table.take_id(), u32::MAX);
        assert_eq!(table.take_id(), 3);
    }

    #[test]
    fn a_list_is_as_it_was() {
        let of = [group(1, &[(3, 2), (2, 1)]), single(2, 1), single(3, 2)];
        let mut again = Nexthops::from_list(&of, 1).unwrap();
        assert_eq!(again.list(|_| true), of.iter().collect::<Vec<_>>());
        assert_eq!(again.groups_of(3), [1]);
        assert_eq!((again.last_id(), again.take_id()), (1, 4));
        assert_eq!(
            Nexthops::from_list(&of[..2], 0).err(),
            Some(Error::NoMember)
        );
    }

    #[test]
    fn groups_take_what_fits() {
        let mut table = table(&[single(1, 1), blackhole(2), group(3, &[(1, 1)])]);
        let mut add = |members: &[(u32, u16)]| table.insert(group(9, members), true, true);
        assert_eq!(add(&[(1, 1), (7, 1)]), Err(Error::NoMember));
        assert_eq!(add(&[(3, 1)]), Err(Error::Nested));
        assert_eq!(add(&[(1, 1), (2, 1)]), Err(Error::Blackhole));
        assert_eq!(add(&[(2, 1)]), Ok(()));
        assert_eq!(table.leads(9), Some(&Leads::Blackhole));
    }

    #[test]
    fn a_replacement_is_of_the_same_sort() {
        let nexthops = [single(1, 1), single(2, 2), group(3, &[(1, 1), (2, 3)])];
        let mut table = table(&nexthops);
        let mut replace = |nexthop: Nexthop| table.insert(nexthop, true, true);
        assert_eq!(replace(group(1, &[(2, 1)])), Err(Error::BecomesGroup));
        assert_eq!(replace(single(3, 1)), Err(Error::BecomesSingle));
        assert_eq!(replace(blackhole(1)), Err(Error::BecomesBlackhole));
        assert_eq!(replace(single(1, 7)), Ok(()));
        let hops = [
            hop(7),
            Hop {
                weight: 3,
                ..hop(2)
            },
        ];
        assert_eq!(table.leads(3), Some(&Leads::Hops(hops.into())));
    }

    #[test]
    fn what_goes_leaves_its_groups() {
        let both = group(3, &[(1, 1), (2, 1)]);
        let mut table = table(&[single(1, 1), single(2, 2), both, group(4, &[(1, 1)])]);
        let removed = table.remove(&[1]);
        assert_eq!(removed.gone, [single(1, 1), group(4, &[(1, 1)])]);
        assert_eq!(removed.changed, [3]);
        assert_eq!(table.get(3), Some(&group(3, &[(2, 1)])));
        assert_eq!(table.leads(3), Some(&Leads::Hops([hop(2)].into())));
        assert_eq!(table.remove(&[1]), Removed::default());
        assert_eq!(table.remove(&[2]).gone.len(), 2);
        assert!(table.is_empty());
    }

    #[test]
    fn many_go_at_once() {
        let nexthops: Vec<Nexthop> = (1..=40).map(|id| single(id, id % 2)).collect();
        let mut table = table(&nexthops);
        let all: Vec<(u32, u16)> = (1..=40).map(|id| (id, 1)).collect();
        for (id, members) in [(50, &all[..]), (51, &[(1, 1), (3, 1)]), (52, &[(2, 1)])] {
            table.insert(group(id, members), true, false).unwrap();
        }
        let before = table.clone();
        let odd: Vec<u32> = (1..=40).step_by(2).collect();
        let removed = table.remove(&[&odd[..], &[52]].concat());
        assert_eq!(removed.gone.len(), 22);
        assert_eq!(removed.changed, [50]);
        let even: Vec<u32> = (2..=40).step_by(2).collect();
        assert_eq!(ids(&table), [&even[..], &[50]].concat());
        assert_eq!(table.groups_of(2), [50], "a group that went is forgotten");
        assert_eq!(ids(&before).len(), 43, "a copy keeps what it had");
        assert_eq!(before.groups_of(1), [50, 51]);
    }

    #[test]
    fn a_group_that_changes_has_other_members() {
        let mut table = table(&[single(1, 1), single(2, 2), group(3, &[(1, 1)])]);
        table.insert(group(3, &[(2, 1)]), true, true).unwrap();
        assert_eq!((table.groups_of(1), table.groups_of(2)), (vec![], vec![3]));
        table.remove(&[1]);
        assert!(table.get(3).is_some());
    }

    #[test]
    fn families() {
        let six = |id| Nexthop {
            v6: true,
            ..single(id, 1)
        };
        let mixed = group(4, &[(1, 1), (2, 1)]);
        let table = table(&[
            single(1, 1),
            six(2),
            six(3),
            mixed,
            group(5, &[(2, 1), (3, 1)]),
        ]);
        let fits: Vec<bool> = (1..=6).map(|id| table.suits_v6(id)).collect();
        assert_eq!(fits, [false, true, true, false, true, false]);
    }
}
