//! User namespaces on their way to another kernel, each after the one around it.

use alloc::sync::Arc;
use alloc::vec::Vec;

use abi::Errno;
use handover::{
    parts::{self, UserNamespace, INITIAL},
    Why,
};
use lock::Mutex;
use spin::Once;

use crate::quota::Quotas;
use crate::user_ns::Nested;
use crate::{Extent, IdMap, NsKind, Result, UserNs};

const _: () = assert!(parts::KINDS == NsKind::ALL.len());
const _: () = assert!(parts::MOST_EXTENTS == crate::idmap::MAX_EXTENTS);
const _: () = assert!(parts::DEEPEST == crate::user_ns::MAX_LEVEL as usize);

/// The user namespaces that leave, but for the initial one. Each gets its number
/// as somebody asks for it, after the one around it.
#[derive(Default)]
pub struct Leaving {
    all: Vec<UserNs>,
    /// The number of each by its inode, in the order of those.
    numbers: Vec<(u64, u32)>,
}

impl Leaving {
    /// The number that stands for `ns` in the record.
    pub fn number_of(&mut self, ns: &UserNs) -> Result<u32> {
        loop {
            // The outermost one that has none yet.
            let mut missing = None;
            for ns in core::iter::successors(Some(ns), |ns| ns.parent()) {
                match self.known(ns) {
                    Some(number) if missing.is_none() => return Ok(number),
                    Some(_) => break,
                    None => missing = Some(ns),
                }
            }
            if let Some(ns) = missing {
                self.add(ns)?;
            }
        }
    }

    fn known(&self, ns: &UserNs) -> Option<u32> {
        if ns.is_initial() {
            return Some(INITIAL);
        }
        let place = self.place_of(ns).ok()?;
        Some(self.numbers[place].1)
    }

    fn place_of(&self, ns: &UserNs) -> core::result::Result<usize, usize> {
        let inode = ns.inode();
        self.numbers
            .binary_search_by_key(&inode, |(inode, _)| *inode)
    }

    fn add(&mut self, ns: &UserNs) -> Result<()> {
        let Err(place) = self.place_of(ns) else {
            return Ok(());
        };
        self.all.try_reserve(1).map_err(|_| Errno::ENOMEM)?;
        self.numbers.try_reserve(1).map_err(|_| Errno::ENOMEM)?;
        self.all.push(ns.clone());
        self.numbers
            .insert(place, (ns.inode(), self.all.len() as u32));
        Ok(())
    }

    pub fn record(&self) -> Result<Vec<UserNamespace>> {
        let mut all = Vec::new();
        let len = self.all.len();
        all.try_reserve_exact(len).map_err(|_| Errno::ENOMEM)?;
        for (number, ns) in (1..).zip(&self.all) {
            let nested = ns.0.as_ref().ok_or(Errno::EINVAL)?;
            all.push(self.recorded(number, nested)?);
        }
        Ok(all)
    }

    fn recorded(&self, number: u32, nested: &Nested) -> Result<UserNamespace> {
        // Without `..`, as whoever adds a field has to see to it here.
        let Nested {
            inode,
            parent,
            level: _,
            owner,
            group,
            maker_set_fcaps,
            uids,
            gids,
            setgroups,
            quotas,
            _counted: _,
        } = nested;
        Ok(UserNamespace {
            number,
            inode: *inode,
            parent: self.known(parent).ok_or(Errno::EINVAL)?,
            owner: *owner,
            group: *group,
            maker_set_fcaps: *maker_set_fcaps,
            allows_setgroups: *setgroups.lock(),
            users: uids.get().map(extents).transpose()?,
            groups: gids.get().map(extents).transpose()?,
            limits: NsKind::ALL.map(|kind| quotas.limit(kind)),
        })
    }
}

fn extents(map: &IdMap) -> Result<Vec<parts::Extent>> {
    let mut all = Vec::new();
    let len = map.extents().len();
    all.try_reserve_exact(len).map_err(|_| Errno::ENOMEM)?;
    all.extend(map.extents().iter().map(|extent| parts::Extent {
        inside: extent.inside,
        outside: extent.outside,
        count: extent.count,
    }));
    Ok(all)
}

/// The user namespaces that are there again, by their numbers.
#[derive(Default)]
pub struct Arrived(Vec<(u32, UserNs)>);

impl Arrived {
    /// Makes those of a record that has been checked. They count for who made
    /// them, also where that is more than a limit allows by now, as a limit
    /// takes nobody's namespace away.
    pub fn of(left: &[UserNamespace]) -> core::result::Result<Self, Why> {
        let mut made = Self::default();
        let len = left.len();
        made.0.try_reserve_exact(len).map_err(|_| Why::NoMemory)?;
        for left in left {
            let ns = made.make(left)?;
            made.0.push((left.number, ns));
        }
        Ok(made)
    }

    pub fn get(&self, number: u32) -> core::result::Result<UserNs, Why> {
        if number == INITIAL {
            return Ok(UserNs::INITIAL);
        }
        let place = self.0.binary_search_by_key(&number, |(number, _)| *number);
        let place = place.map_err(|_| Why::Value("no such user namespace"))?;
        Ok(self.0[place].1.clone())
    }

    fn make(&self, left: &UserNamespace) -> core::result::Result<UserNs, Why> {
        // Without `..`, as whoever adds a field has to see to it here.
        let UserNamespace {
            number: _,
            inode,
            parent,
            owner,
            group,
            maker_set_fcaps,
            allows_setgroups,
            users,
            groups,
            limits,
        } = left;
        let parent = self.get(*parent)?;
        let quotas = Quotas::new();
        for (kind, limit) in NsKind::ALL.into_iter().zip(limits) {
            quotas.set_limit(kind, *limit);
        }
        Ok(UserNs(Some(Arc::new(Nested {
            inode: *inode,
            level: parent.level() + 1,
            owner: *owner,
            group: *group,
            maker_set_fcaps: *maker_set_fcaps,
            uids: map(users)?,
            gids: map(groups)?,
            setgroups: Mutex::new(*allows_setgroups),
            quotas,
            _counted: parent.count_on(NsKind::User, *owner).named(*inode),
            parent,
        }))))
    }
}

fn map(left: &Option<Vec<parts::Extent>>) -> core::result::Result<Once<IdMap>, Why> {
    let Some(left) = left else {
        return Ok(Once::new());
    };
    let mut extents = Vec::new();
    let len = left.len();
    extents.try_reserve_exact(len).map_err(|_| Why::NoMemory)?;
    extents.extend(left.iter().map(|extent| Extent {
        inside: extent.inside,
        outside: extent.outside,
        count: extent.count,
    }));
    Ok(Once::initialized(IdMap(extents)))
}
