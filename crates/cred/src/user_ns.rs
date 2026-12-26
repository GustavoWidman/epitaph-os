//! User namespaces: whose ids mean what, and over what a capability holds.
//!
//! The kernel keeps every id as the initial namespace has it. A system call
//! that takes or shows one translates it with the maps of the caller's
//! namespace, where an id without a mapping cannot be named and shows as
//! [`OVERFLOW_ID`].

use alloc::sync::{Arc, Weak};

use abi::Errno;
use lock::Mutex;
use spin::Once;

use crate::{quota::Quotas, Capability, Cred, Extent, IdMap, NsKind, Result};

/// How an id without a mapping shows, `/proc/sys/kernel/overflowuid`.
pub const OVERFLOW_ID: u32 = 65534;
/// How deep user namespaces nest below the initial one.
pub(crate) const MAX_LEVEL: u32 = 33;
/// `PROC_USER_INIT_INO`, which names the initial namespace.
const INITIAL_INODE: u64 = 0xefff_fffd;

/// A user namespace. The initial one, which all the others descend from, is
/// no allocation and costs nothing to compare with.
#[derive(Clone, Default)]
pub struct UserNs(pub(crate) Option<Arc<Nested>>);

pub(crate) struct Nested {
    pub(crate) inode: u64,
    pub(crate) parent: UserNs,
    pub(crate) level: u32,
    /// The effective ids of who made it.
    pub(crate) owner: u32,
    pub(crate) group: u32,
    /// Who made it could give files capabilities, so that it may map the
    /// parent's root, whose file capabilities its own would pass for.
    pub(crate) maker_set_fcaps: bool,
    pub(crate) uids: Once<IdMap>,
    pub(crate) gids: Once<IdMap>,
    /// Whether its members may call `setgroups`. Locked while `gids` is set.
    pub(crate) setgroups: Mutex<bool>,
    pub(crate) quotas: Quotas,
    pub(crate) _counted: NsCount,
}

static INITIAL_QUOTAS: Quotas = Quotas::new();

/// Which of the two maps of a namespace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdKind {
    User,
    Group,
}

/// The ID of a namespace file. Linux reserves 1 through 8 for the initial
/// namespaces, in descending order of inode number. Other inodes increase
/// in creation order across all kinds.
pub fn namespace_id(inode: u64) -> u64 {
    match inode {
        0xefff_fff8..=0xefff_ffff => 0xf000_0000 - inode,
        _ => inode,
    }
}

/// One namespace in the count of who made it, until it is dropped.
pub struct NsCount {
    id: Option<u64>,
    kind: NsKind,
    uid: u32,
    ns: UserNs,
}

impl NsCount {
    /// Runs a kernel test with the lock that returning a namespace takes.
    #[cfg(feature = "ktest")]
    pub fn with_quotas_locked<T>(f: impl FnOnce() -> T) -> T {
        INITIAL_QUOTAS.while_locked(f)
    }

    /// Associates this charge with its nsfs inode for the life of the namespace.
    pub fn named(mut self, inode: u64) -> Self {
        let id = namespace_id(inode);
        INITIAL_QUOTAS.record(id, self.kind, namespace_id(self.ns.inode()));
        self.id = Some(id);
        self
    }

    /// The user that it counts for.
    pub fn uid(&self) -> u32 {
        self.uid
    }

    /// The first namespace created after `after`, with its kind and owner.
    /// The initial user namespace has no parent.
    pub fn next_after(after: u64) -> Option<(u64, NsKind, u64)> {
        use NsKind::*;
        let initial = [Ipc, Uts, User, Pid, Cgroup, Time, Net, Mount];
        if let Some(&kind) = initial.get(after as usize) {
            return Some((after + 1, kind, if kind == User { 0 } else { 3 }));
        }
        INITIAL_QUOTAS.next(after)
    }
}

impl Drop for NsCount {
    fn drop(&mut self) {
        if let Some(id) = self.id {
            INITIAL_QUOTAS.forget(id);
        }
        give_back(&self.ns, self.kind, self.uid, None);
    }
}

/// Takes one `kind` of `uid` in `ns` out of the counts, and of the owners
/// above it up to, and without, the namespace `until`.
fn give_back(ns: &UserNs, kind: NsKind, mut uid: u32, until: Option<&UserNs>) {
    let mut at = ns;
    while until != Some(at) {
        at.quotas().give_back(kind, uid);
        let Some(nested) = &at.0 else { return };
        uid = nested.owner;
        at = &nested.parent;
    }
}

/// A user namespace that something has to do with and does not keep.
#[derive(Clone)]
pub struct WeakUserNs(Option<Weak<Nested>>);

impl WeakUserNs {
    /// One that nothing keeps any more.
    pub const GONE: WeakUserNs = WeakUserNs(Some(Weak::new()));

    /// Whether it is `ns`.
    pub fn is(&self, ns: &UserNs) -> bool {
        match (&self.0, &ns.0) {
            (None, None) => true,
            (Some(a), Some(b)) => core::ptr::eq(a.as_ptr(), Arc::as_ptr(b)),
            _ => false,
        }
    }

    /// It, if anything keeps it.
    pub fn upgrade(&self) -> Option<UserNs> {
        match &self.0 {
            None => Some(UserNs::INITIAL),
            Some(nested) => nested.upgrade().map(|nested| UserNs(Some(nested))),
        }
    }

    /// Whether anything keeps it.
    pub fn is_alive(&self) -> bool {
        let kept = self.0.as_ref().map(|nested| nested.strong_count() != 0);
        kept.unwrap_or(true)
    }
}

impl PartialEq for UserNs {
    fn eq(&self, other: &UserNs) -> bool {
        match (&self.0, &other.0) {
            (None, None) => true,
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

impl Eq for UserNs {}

impl core::fmt::Debug for UserNs {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "UserNs({})", self.inode())
    }
}

impl UserNs {
    pub const INITIAL: UserNs = UserNs(None);

    #[inline]
    pub fn is_initial(&self) -> bool {
        self.0.is_none()
    }

    pub fn downgrade(&self) -> WeakUserNs {
        WeakUserNs(self.0.as_ref().map(Arc::downgrade))
    }

    pub fn parent(&self) -> Option<&UserNs> {
        self.0.as_ref().map(|nested| &nested.parent)
    }

    pub(crate) fn level(&self) -> u32 {
        self.0.as_ref().map_or(0, |nested| nested.level)
    }

    /// The number that names it, as its file in `/proc/<pid>/ns` shows.
    pub fn inode(&self) -> u64 {
        self.0.as_ref().map_or(INITIAL_INODE, |nested| nested.inode)
    }

    /// The effective user id of who made it, as the initial namespace has
    /// it.
    pub fn owner(&self) -> u32 {
        self.0.as_ref().map_or(0, |nested| nested.owner)
    }

    /// Whether it is `other` or lies below it.
    pub fn is_within(&self, other: &UserNs) -> bool {
        let mut at = Some(self);
        while let Some(ns) = at {
            if ns == other {
                return true;
            }
            at = ns.parent();
        }
        false
    }

    fn quotas(&self) -> &Quotas {
        self.0.as_ref().map_or(&INITIAL_QUOTAS, |it| &it.quotas)
    }

    /// How many namespaces of `kind` each user of this one may have.
    pub fn limit(&self, kind: NsKind) -> u32 {
        self.quotas().limit(kind)
    }

    pub fn set_limit(&self, kind: NsKind, limit: u32) {
        self.quotas().set_limit(kind, limit);
    }

    /// Who answers for user `uid` of this namespace in the initial one: the
    /// same user there, or the owner of the outermost of the others.
    pub fn answers_for(&self, uid: u32) -> u32 {
        let (mut at, mut of) = (self, uid);
        while let Some(nested) = &at.0 {
            of = nested.owner;
            at = &nested.parent;
        }
        of
    }

    /// Counts a namespace of `kind` that user `uid` makes here, for that
    /// user and for the owner of each user namespace up to the initial one.
    /// `ENOSPC` when one of them has too many.
    pub fn count(&self, kind: NsKind, uid: u32) -> Result<NsCount> {
        let (mut at, mut of) = (self, uid);
        loop {
            if !at.quotas().take(kind, of) {
                give_back(self, kind, uid, Some(at));
                return Err(Errno::ENOSPC);
            }
            let Some(nested) = &at.0 else { break };
            of = nested.owner;
            at = &nested.parent;
        }
        let ns = self.clone();
        Ok(NsCount {
            kind,
            uid,
            ns,
            id: None,
        })
    }

    /// Counts a namespace as [`UserNs::count`] does, for a user who has it
    /// already and keeps it whatever the limits are.
    pub fn count_on(&self, kind: NsKind, uid: u32) -> NsCount {
        let (mut at, mut of) = (self, uid);
        loop {
            at.quotas().add(kind, of);
            let Some(nested) = &at.0 else { break };
            of = nested.owner;
            at = &nested.parent;
        }
        NsCount {
            kind,
            uid,
            ns: self.clone(),
            id: None,
        }
    }

    fn map(nested: &Nested, kind: IdKind) -> &Once<IdMap> {
        match kind {
            IdKind::User => &nested.uids,
            IdKind::Group => &nested.gids,
        }
    }

    /// Whether it has a map of users and one of groups.
    pub fn is_mapped(&self) -> bool {
        self.0.as_ref().is_none_or(|nested| {
            let maps = [IdKind::User, IdKind::Group].map(|kind| UserNs::map(nested, kind));
            maps.iter().all(|map| map.is_completed())
        })
    }

    /// What the initial namespace calls the `count` ids from `id` on, if
    /// they are one range there too.
    fn outward(&self, kind: IdKind, id: u32, count: u32) -> Option<u32> {
        match &self.0 {
            None => (id != u32::MAX).then_some(id),
            Some(nested) => UserNs::map(nested, kind).get()?.outward(id, count),
        }
    }

    /// The id of the initial namespace that `id` stands for here. `None` for
    /// one without a mapping, and for -1.
    #[inline]
    pub fn global(&self, kind: IdKind, id: u32) -> Option<u32> {
        self.outward(kind, id, 1)
    }

    pub fn global_uid(&self, uid: u32) -> Option<u32> {
        self.global(IdKind::User, uid)
    }

    pub fn global_gid(&self, gid: u32) -> Option<u32> {
        self.global(IdKind::Group, gid)
    }

    /// What the id `id` of the initial namespace is here. `u32::MAX` is
    /// nobody's id and has no name anywhere.
    #[inline]
    pub fn local(&self, kind: IdKind, id: u32) -> Option<u32> {
        match &self.0 {
            None => (id != u32::MAX).then_some(id),
            Some(nested) => UserNs::map(nested, kind).get()?.inward(id),
        }
    }

    pub fn local_uid(&self, uid: u32) -> Option<u32> {
        self.local(IdKind::User, uid)
    }

    pub fn local_gid(&self, gid: u32) -> Option<u32> {
        self.local(IdKind::Group, gid)
    }

    /// Whether the user `uid` and the group `gid` both have a name here.
    #[inline]
    pub fn names(&self, uid: u32, gid: u32) -> bool {
        self.local_uid(uid).is_some() && self.local_gid(gid).is_some()
    }

    /// How the id `id` of the initial namespace shows here.
    #[inline]
    pub fn shown(&self, kind: IdKind, id: u32) -> u32 {
        self.local(kind, id).unwrap_or(OVERFLOW_ID)
    }

    #[inline]
    pub fn shown_uid(&self, uid: u32) -> u32 {
        self.shown(IdKind::User, uid)
    }

    #[inline]
    pub fn shown_gid(&self, gid: u32) -> u32 {
        self.shown(IdKind::Group, gid)
    }

    /// The extents of a map as a reader in `reader` sees them: what they map
    /// to is named by the reader's namespace, or by the parent if the
    /// reader is in this one. An id without a name there is -1.
    pub fn shown_map(&self, kind: IdKind, reader: &UserNs) -> alloc::vec::Vec<Extent> {
        let Some(nested) = &self.0 else {
            return alloc::vec![Extent::ALL];
        };
        let names = if reader == self {
            &nested.parent
        } else {
            reader
        };
        let extents = UserNs::map(nested, kind).get().map(IdMap::extents);
        extents
            .unwrap_or_default()
            .iter()
            .map(|extent| Extent {
                outside: names.local(kind, extent.outside).unwrap_or(u32::MAX),
                ..*extent
            })
            .collect()
    }

    /// Writes `uid_map` or `gid_map`, once. `opener` are the credentials the
    /// file was opened with and `writer` those of who writes; both must be
    /// allowed to, so that a program cannot be tricked into writing a map
    /// for who passed it the file.
    pub fn set_map(&self, kind: IdKind, text: &[u8], opener: &Cred, writer: &Cred) -> Result<()> {
        let nested = self.0.as_ref().ok_or(Errno::EPERM)?;
        if opener.user_ns != *self && opener.user_ns != nested.parent {
            return Err(Errno::EPERM);
        }
        // Holding it keeps `setgroups` and the map of groups from changing
        // under each other.
        let setgroups = nested.setgroups.lock();
        let slot = UserNs::map(nested, kind);
        if slot.is_completed() || !opener.capable_in(self, Capability::SysAdmin) {
            return Err(Errno::EPERM);
        }
        let map = IdMap::parse(text)?;
        if !self.may_map(nested, kind, &map, *setgroups, opener, writer) {
            return Err(Errno::EPERM);
        }
        let map = map
            .rebased(|id, count| nested.parent.outward(kind, id, count))
            .ok_or(Errno::EPERM)?;
        slot.call_once(|| map);
        Ok(())
    }

    /// `new_idmap_permitted`: whoever made the namespace maps itself, and
    /// anything more takes `CAP_SETUID` or `CAP_SETGID` over the parent.
    fn may_map(
        &self,
        nested: &Nested,
        kind: IdKind,
        map: &IdMap,
        setgroups: bool,
        opener: &Cred,
        writer: &Cred,
    ) -> bool {
        let parent = &nested.parent;
        let maps_root = map.extents().iter().any(|extent| extent.outside == 0);
        if kind == IdKind::User && maps_root {
            let allowed = match opener.user_ns == *self {
                true => nested.maker_set_fcaps,
                false => opener.capable_in(parent, Capability::Setfcap),
            };
            if !allowed {
                return false;
            }
        }
        if let (
            [Extent {
                outside, count: 1, ..
            }],
            true,
        ) = (map.extents(), nested.owner == opener.euid)
        {
            let id = parent.global(kind, *outside);
            let itself = match kind {
                IdKind::User => id == Some(opener.euid),
                IdKind::Group => !setgroups && id == Some(opener.egid),
            };
            if itself {
                return true;
            }
        }
        let capability = match kind {
            IdKind::User => Capability::Setuid,
            IdKind::Group => Capability::Setgid,
        };
        writer.capable_in(parent, capability) && opener.capable_in(parent, capability)
    }

    /// Whether `/proc/<pid>/setgroups` reads `allow`.
    pub fn allows_setgroups(&self) -> bool {
        self.0
            .as_ref()
            .is_none_or(|nested| *nested.setgroups.lock())
    }

    /// Writes `/proc/<pid>/setgroups`: `deny` holds for good, and comes
    /// before the map of groups.
    pub fn set_allows_setgroups(&self, allow: bool) -> Result<()> {
        let Some(nested) = &self.0 else {
            return if allow { Ok(()) } else { Err(Errno::EPERM) };
        };
        let mut setgroups = nested.setgroups.lock();
        let refused = match allow {
            true => !*setgroups,
            false => nested.gids.is_completed(),
        };
        if refused {
            return Err(Errno::EPERM);
        }
        *setgroups = allow;
        Ok(())
    }

    /// Whether a member with `CAP_SETGID` may change its groups: not before
    /// there are any to change to.
    pub(crate) fn may_setgroups(&self) -> bool {
        self.0
            .as_ref()
            .is_none_or(|nested| *nested.setgroups.lock() && nested.gids.is_completed())
    }
}

impl Cred {
    /// Whether the thread has `capability` over what `ns` owns: in effect,
    /// in its own namespace, and over every namespace below one it made.
    pub fn capable_in(&self, ns: &UserNs, capability: Capability) -> bool {
        let mut at = ns;
        loop {
            if *at == self.user_ns {
                return self.effective.has(capability);
            }
            let Some(nested) = &at.0 else { return false };
            if nested.level <= self.user_ns.level() {
                return false;
            }
            if nested.parent == self.user_ns && nested.owner == self.euid {
                return true;
            }
            at = &nested.parent;
        }
    }

    /// `EPERM` unless [`Cred::capable_in`] holds.
    pub fn require_in(&self, ns: &UserNs, capability: Capability) -> Result<()> {
        if self.capable_in(ns, capability) {
            Ok(())
        } else {
            Err(Errno::EPERM)
        }
    }

    /// Whether the thread has `capability` over a file of user `uid` and
    /// group `gid`: its namespace must have a name for both.
    #[inline]
    pub fn capable_over_file(&self, uid: u32, gid: u32, capability: Capability) -> bool {
        self.effective.has(capability) && self.user_ns.names(uid, gid)
    }

    /// Whether the thread may do what only the owner of a file of user
    /// `uid` may: as that user, or with `CAP_FOWNER` where its namespace has
    /// a name for them.
    #[inline]
    pub fn owns(&self, uid: u32) -> bool {
        self.fsuid == uid
            || self.effective.has(Capability::Fowner) && self.user_ns.local_uid(uid).is_some()
    }

    /// Whether `uid` is what this thread's namespace calls user 0.
    pub(crate) fn is_root(&self, uid: u32) -> bool {
        self.user_ns.local_uid(uid) == Some(0)
    }

    /// Makes a user namespace below the thread's and returns the credentials
    /// the thread has as its first member: the same ids, and every
    /// capability in there. `inode` names the namespace. `EPERM` for a
    /// thread whose ids have no name where it is.
    pub fn enter_new_user_ns(&self, inode: u64) -> Result<Cred> {
        let parent = &self.user_ns;
        let level = parent.level() + 1;
        if level > MAX_LEVEL {
            return Err(Errno::ENOSPC);
        }
        let counted = parent.count(NsKind::User, self.euid)?;
        if parent.local_uid(self.euid).is_none() || parent.local_gid(self.egid).is_none() {
            return Err(Errno::EPERM);
        }
        let ns = UserNs(Some(Arc::new(Nested {
            inode,
            parent: parent.clone(),
            level,
            owner: self.euid,
            group: self.egid,
            maker_set_fcaps: self.effective.has(Capability::Setfcap),
            uids: Once::new(),
            gids: Once::new(),
            setgroups: Mutex::new(parent.allows_setgroups()),
            quotas: Quotas::new(),
            _counted: counted.named(inode),
        })));
        Ok(self.in_user_ns(ns))
    }

    /// The credentials the thread has once it entered `ns`, with every
    /// capability in there and none anywhere else.
    fn in_user_ns(&self, ns: UserNs) -> Cred {
        Cred {
            user_ns: ns,
            inheritable: crate::CapSet::EMPTY,
            permitted: crate::CapSet::FULL,
            effective: crate::CapSet::FULL,
            bounding: crate::CapSet::FULL,
            ambient: crate::CapSet::EMPTY,
            securebits: crate::Securebits::default(),
            ..self.clone()
        }
    }

    /// `setns` to a user namespace: `EINVAL` for the one the thread is in,
    /// and `EPERM` for one it has no `CAP_SYS_ADMIN` over.
    pub fn join_user_ns(&self, ns: &UserNs) -> Result<Cred> {
        if self.user_ns == *ns {
            return Err(Errno::EINVAL);
        }
        self.require_in(ns, Capability::SysAdmin)?;
        Ok(self.in_user_ns(ns.clone()))
    }
}

impl UserNs {
    /// The effective group id of who made it.
    pub fn group(&self) -> u32 {
        self.0.as_ref().map_or(0, |nested| nested.group)
    }
}
