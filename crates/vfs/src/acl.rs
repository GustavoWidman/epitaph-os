//! POSIX access control lists: who besides its owner may use a file, and what
//! the files made in a directory start with.
//!
//! An [`Acl`] always has an entry for the owner, the owning group and the
//! others, which are what a mode says as well. Entries for further users and
//! groups make it more than a mode, and then it has a mask, which bounds them
//! and the owning group. The group bits of the file's mode are the mask, so a
//! program that knows only modes sees, and with `chmod` sets, the most that
//! anyone but the owner and the others gets.
//!
//! A filesystem keeps a list with the ids it stores, and `getxattr` and
//! `setxattr` carry it with those of the caller; [`Path`] translates between
//! the two.

use alloc::sync::Arc;
use alloc::vec::Vec;

use abi::WatchMask;
use cred::{Cred, IdKind};

use crate::path::Path;
use crate::{Access, Errno, FileType, NodeKind, Result};

/// The two lists of a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AclKind {
    /// Says who may use the file.
    Access,
    /// Of a directory: what is made in it starts with it.
    Default,
}

impl AclKind {
    /// The kind that the extended attribute `name` holds.
    pub fn of_xattr(name: &[u8]) -> Option<AclKind> {
        [AclKind::Access, AclKind::Default]
            .into_iter()
            .find(|kind| kind.xattr() == name)
    }

    /// The name of the extended attribute that holds the list.
    pub const fn xattr(self) -> &'static [u8] {
        match self {
            AclKind::Access => b"system.posix_acl_access",
            AclKind::Default => b"system.posix_acl_default",
        }
    }
}

/// The lists a file has.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Acls {
    pub access: Option<Arc<Acl>>,
    pub default: Option<Arc<Acl>>,
}

impl Acls {
    pub fn get(&self, kind: AclKind) -> Option<&Arc<Acl>> {
        match kind {
            AclKind::Access => self.access.as_ref(),
            AclKind::Default => self.default.as_ref(),
        }
    }

    /// Puts `acl` in the place of the list of `kind` of a file with the
    /// permissions `perm`, and returns those it has then. An access list
    /// that they say all of is not kept.
    pub fn set(&mut self, kind: AclKind, acl: Option<Arc<Acl>>, perm: u32) -> u32 {
        match kind {
            AclKind::Access => {
                let perm = acl.as_ref().map_or(perm, |acl| perm & !0o777 | acl.perm());
                self.access = acl.filter(|acl| !acl.is_minimal());
                perm
            }
            AclKind::Default => {
                self.default = acl;
                perm
            }
        }
    }

    /// Follows a `chmod` of the file to `perm`.
    pub fn set_perm(&mut self, perm: u32) {
        if let Some(acl) = &mut self.access {
            *acl = Arc::new(acl.with_perm(perm));
        }
    }

    /// The names of the attributes that hold them, each ended by a NUL.
    pub fn names(&self) -> Vec<u8> {
        let mut names = Vec::new();
        for kind in [AclKind::Access, AclKind::Default] {
            if self.get(kind).is_some() {
                names.extend_from_slice(kind.xattr());
                names.push(0);
            }
        }
        names
    }

    /// Both with their ids translated by `name`; `None` if one has no name.
    pub fn renamed(&self, name: impl Fn(IdKind, u32) -> Option<u32>) -> Option<Acls> {
        let renamed = |acl: &Option<Arc<Acl>>| match acl {
            Some(acl) => acl.renamed(&name).map(|acl| Some(Arc::new(acl))),
            None => Some(None),
        };
        Some(Acls {
            access: renamed(&self.access)?,
            default: renamed(&self.default)?,
        })
    }
}

/// What the list gives a user or a group by id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Named {
    id: u32,
    access: Access,
}

/// A list that is complete and in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Acl {
    owner: Access,
    users: Vec<Named>,
    group: Access,
    groups: Vec<Named>,
    /// There if `users` or `groups` has an entry.
    mask: Option<Access>,
    other: Access,
}

/// The layout of the attributes: a version in 4 bytes, then for each entry a
/// tag and the permissions in 2 bytes and an id in 4.
const VERSION: u32 = 2;
const HEADER_LEN: usize = 4;
const ENTRY_LEN: usize = 8;

const USER_OBJ: u16 = 0x01;
const USER: u16 = 0x02;
const GROUP_OBJ: u16 = 0x04;
const GROUP: u16 = 0x08;
const MASK: u16 = 0x10;
const OTHER: u16 = 0x20;

/// The id of an entry that names nobody.
const NO_ID: u32 = u32::MAX;

/// The entries of a list as a program wrote them, which need not make one
/// yet.
pub struct AclEntries(Vec<Entry>);

#[derive(Clone, Copy)]
struct Entry {
    tag: u16,
    perm: u16,
    id: u32,
}

/// Whom an entry with `tag` names, if it names anyone.
fn named_kind(tag: u16) -> Option<IdKind> {
    match tag {
        USER => Some(IdKind::User),
        GROUP => Some(IdKind::Group),
        _ => None,
    }
}

impl AclEntries {
    /// Reads the value of an attribute, with the ids translated by `name`.
    /// `None` for one without entries, which stands for no list. `EINVAL`
    /// for what is not a row of entries, or has an id without a name,
    /// `EOPNOTSUPP` for another version of the layout, and `ENOMEM` if there is
    /// no memory for them.
    pub fn read(
        value: &[u8],
        name: impl Fn(IdKind, u32) -> Option<u32>,
    ) -> Result<Option<AclEntries>> {
        if value.is_empty() {
            return Ok(None);
        }
        let (version, entries) = value
            .split_first_chunk::<HEADER_LEN>()
            .ok_or(Errno::EINVAL)?;
        if u32::from_le_bytes(*version) != VERSION {
            return Err(Errno::EOPNOTSUPP);
        }
        let (entries, rest) = entries.as_chunks::<ENTRY_LEN>();
        if !rest.is_empty() {
            return Err(Errno::EINVAL);
        }
        if entries.is_empty() {
            return Ok(None);
        }
        let read = |&[t0, t1, p0, p1, i0, i1, i2, i3]: &[u8; ENTRY_LEN]| {
            let tag = u16::from_le_bytes([t0, t1]);
            if !matches!(tag, USER_OBJ | USER | GROUP_OBJ | GROUP | MASK | OTHER) {
                return Err(Errno::EINVAL);
            }
            let id = match named_kind(tag) {
                Some(kind) => {
                    name(kind, u32::from_le_bytes([i0, i1, i2, i3])).ok_or(Errno::EINVAL)?
                }
                None => NO_ID,
            };
            let perm = u16::from_le_bytes([p0, p1]);
            Ok(Entry { tag, perm, id })
        };
        let mut all = crate::room(entries.len())?;
        for entry in entries {
            all.push(read(entry)?);
        }
        Ok(Some(AclEntries(all)))
    }

    /// The list the entries make, with the ids translated by `name`.
    /// `EINVAL` if one is missing, out of order, or has unknown permissions
    /// or an id without a name, and `ENOMEM` if there is no memory for it.
    pub fn into_acl(self, name: impl Fn(IdKind, u32) -> Option<u32>) -> Result<Acl> {
        let named = |tag: u16| self.0.iter().filter(|entry| entry.tag == tag).count();
        let lists = [crate::room(named(USER))?, crate::room(named(GROUP))?];
        self.list(name, lists).ok_or(Errno::EINVAL)
    }

    /// The list, whose users and groups go to these lists, which have room for
    /// them.
    fn list(
        self,
        name: impl Fn(IdKind, u32) -> Option<u32>,
        [mut users, mut groups]: [Vec<Named>; 2],
    ) -> Option<Acl> {
        if self.0.iter().any(|entry| entry.perm & !7 != 0) {
            return None;
        }
        let mut entries = self.0.into_iter().peekable();
        let mut next = |tag: u16| {
            let entry = entries.next_if(|entry| entry.tag == tag)?;
            let access = Access::from_mode(entry.perm.into());
            Some(Named {
                id: entry.id,
                access,
            })
        };
        let renamed = |kind, Named { id, access }| {
            let id = name(kind, id)?;
            Some(Named { id, access })
        };
        let owner = next(USER_OBJ)?.access;
        while let Some(user) = next(USER) {
            users.push(renamed(IdKind::User, user)?);
        }
        let group = next(GROUP_OBJ)?.access;
        while let Some(group) = next(GROUP) {
            groups.push(renamed(IdKind::Group, group)?);
        }
        let mask = next(MASK).map(|mask| mask.access);
        let other = next(OTHER)?.access;
        let complete = mask.is_some() || users.is_empty() && groups.is_empty();
        (complete && entries.next().is_none()).then_some(Acl {
            owner,
            users,
            group,
            groups,
            mask,
            other,
        })
    }
}

impl Acl {
    /// Reads the value of an attribute whose ids need no translation.
    pub fn from_xattr(value: &[u8]) -> Result<Option<Acl>> {
        let same = |_, id| Some(id);
        match AclEntries::read(value, same)? {
            Some(entries) => entries.into_acl(same).map(Some),
            None => Ok(None),
        }
    }

    /// The value of the attribute that holds the list, with the ids
    /// translated by `name`. One without a name is -1.
    pub fn to_xattr(&self, name: impl Fn(IdKind, u32) -> Option<u32>) -> Vec<u8> {
        let mut value = VERSION.to_le_bytes().to_vec();
        let mut put = |tag: u16, access: Access, id: u32| {
            value.extend_from_slice(&tag.to_le_bytes());
            value.extend_from_slice(&(access.bits() as u16).to_le_bytes());
            value.extend_from_slice(&id.to_le_bytes());
        };
        put(USER_OBJ, self.owner, NO_ID);
        for user in &self.users {
            put(
                USER,
                user.access,
                name(IdKind::User, user.id).unwrap_or(NO_ID),
            );
        }
        put(GROUP_OBJ, self.group, NO_ID);
        for group in &self.groups {
            let id = name(IdKind::Group, group.id).unwrap_or(NO_ID);
            put(GROUP, group.access, id);
        }
        if let Some(mask) = self.mask {
            put(MASK, mask, NO_ID);
        }
        put(OTHER, self.other, NO_ID);
        value
    }

    /// The list with its ids translated by `name`; `None` if one has no
    /// name.
    pub fn renamed(&self, name: impl Fn(IdKind, u32) -> Option<u32>) -> Option<Acl> {
        let renamed = |kind: IdKind, named: &[Named]| {
            let entries = named.iter().map(|&Named { id, access }| {
                let id = name(kind, id)?;
                Some(Named { id, access })
            });
            entries.collect::<Option<Vec<_>>>()
        };
        Some(Acl {
            users: renamed(IdKind::User, &self.users)?,
            groups: renamed(IdKind::Group, &self.groups)?,
            ..*self
        })
    }

    /// The nine permission bits of a file with this list.
    pub fn perm(&self) -> u32 {
        let group = self.mask.unwrap_or(self.group);
        self.owner.bits() << 6 | group.bits() << 3 | self.other.bits()
    }

    /// Whether the permission bits alone say all that the list does.
    pub fn is_minimal(&self) -> bool {
        self.mask.is_none()
    }

    /// The list after `chmod` to `perm`.
    pub fn with_perm(&self, perm: u32) -> Acl {
        let class = |shift| Access::from_mode(perm >> shift);
        let mut acl = self.clone();
        acl.owner = class(6);
        *acl.mask.as_mut().unwrap_or(&mut acl.group) = class(3);
        acl.other = class(0);
        acl
    }

    /// The lists of what a program makes with the permissions `perm` in a
    /// directory with this default list, and the permissions it has then: no
    /// class gets more than either says.
    pub(crate) fn inherited(self: &Arc<Acl>, kind: NodeKind, perm: u32) -> (Acls, u32) {
        let mut acls = Acls::default();
        if kind == NodeKind::Directory {
            acls.default = Some(self.clone());
        }
        let access = Arc::new(self.with_perm(self.perm() & perm));
        let perm = acls.set(AclKind::Access, Some(access), perm);
        (acls, perm)
    }

    /// Whether the list lets `cred`, who is not the owner, use a file of
    /// group `gid` in the ways `access` says. `shown` tells who an id of the
    /// list is to `cred`.
    ///
    /// An entry that names the user decides alone. Of those of their groups
    /// one must give all of `access`: what two give in part does not add up.
    /// Others are who none of these is about.
    pub fn allows(
        &self,
        cred: &Cred,
        gid: u32,
        access: Access,
        shown: impl Fn(IdKind, u32) -> Option<u32>,
    ) -> bool {
        let masked = |given: Access| {
            given.contains(access) && self.mask.is_none_or(|mask| mask.contains(access))
        };
        let is_user = |user: &&Named| shown(IdKind::User, user.id) == Some(cred.fsuid);
        if let Some(user) = self.users.iter().find(is_user) {
            return masked(user.access);
        }
        let in_group = |id: Option<u32>| id.is_some_and(|id| cred.in_group(id));
        let groups = self.groups.iter();
        let named = groups.filter(|group| in_group(shown(IdKind::Group, group.id)));
        let own = in_group(Some(gid)).then_some(self.group);
        let mut theirs = own
            .into_iter()
            .chain(named.map(|group| group.access))
            .peekable();
        match theirs.peek() {
            Some(_) => theirs.any(masked),
            None => self.other.contains(access),
        }
    }
}

impl Path {
    /// Whether the located file can have lists: `EOPNOTSUPP` if not.
    fn takes_acls(&self) -> Result<()> {
        match self.filesystem().keeps_acls() && self.file_type() != FileType::Symlink {
            true => Ok(()),
            false => Err(Errno::EOPNOTSUPP),
        }
    }

    /// The value of the attribute that holds a list of the file, with the
    /// ids `cred` knows its users and groups by: `ENODATA` without a list.
    pub fn acl(&self, cred: &Cred, kind: AclKind) -> Result<Vec<u8>> {
        self.takes_acls()?;
        let acl = self.inode().acl(kind)?.ok_or(Errno::ENODATA)?;
        Ok(acl.to_xattr(|kind, id| cred.user_ns.local(kind, self.shown_id(kind, id)?)))
    }

    /// Gives the file the list that `value` holds, with ids as `cred` knows
    /// them, or takes the one it has if `value` has no entries. Only the
    /// owner may, and a default list is for directories.
    pub fn set_acl(&self, cred: &Cred, kind: AclKind, value: &[u8]) -> Result<()> {
        if self.read_only() {
            return Err(Errno::EROFS);
        }
        if self.has_flag(crate::flags::PROTECTED) {
            return Err(Errno::EPERM);
        }
        let entries = AclEntries::read(value, |kind, id| cred.user_ns.global(kind, id))?;
        let meta = self.metadata();
        if meta.lacks_owner() {
            return Err(Errno::EPERM);
        }
        self.takes_acls()?;
        if kind == AclKind::Default && !meta.is_dir() {
            return match entries {
                Some(_) => Err(Errno::EACCES),
                None => Ok(()),
            };
        }
        if !meta.owned_by(cred) {
            return Err(Errno::EPERM);
        }
        let stored = |kind, id| self.stored_id(kind, id);
        let acl = entries
            .map(|entries| entries.into_acl(stored))
            .transpose()?;
        let keeps_group_id = meta.may_set_group_id(cred);
        {
            let _changing = self.start_change()?;
            self.inode()
                .set_acl(kind, acl.map(Arc::new), keeps_group_id)?;
        }
        self.tell(WatchMask::IN_ATTRIB);
        self.settle()
    }
}
