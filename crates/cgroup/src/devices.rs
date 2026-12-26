//! Cgroup BPF attachment, sharing and inheritance, independently per hook.

use alloc::{sync::Arc, vec::Vec};

use abi::Errno;
use bpf::{
    device,
    map::Map,
    skb,
    socket::{self, Kind},
};

use crate::{Id, Result, Tree};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hook {
    Ingress,
    Egress,
    Device,
    /// What happens to a socket.
    Socket(Kind),
}

/// How many hooks there are.
pub(crate) const HOOKS: usize = 11;

impl Hook {
    /// Each hook there is.
    pub fn all() -> impl Iterator<Item = Hook> {
        const KINDS: [Kind; HOOKS - 3] = [
            Kind::Create,
            Kind::Release,
            Kind::Bind4,
            Kind::Bind6,
            Kind::Connect4,
            Kind::Connect6,
            Kind::Send4,
            Kind::Send6,
        ];
        let others = [Hook::Ingress, Hook::Egress, Hook::Device];
        others.into_iter().chain(KINDS.map(Hook::Socket))
    }

    fn index(self) -> usize {
        match self {
            Hook::Ingress => 0,
            Hook::Egress => 1,
            Hook::Device => 2,
            Hook::Socket(kind) => 3 + kind as usize,
        }
    }
}

#[derive(Debug)]
pub enum Program {
    Device(device::Program),
    Packet(skb::Program),
    Socket(socket::Program),
}

impl Program {
    pub fn instructions(&self) -> &[device::Instruction] {
        match self {
            Self::Device(p) => p.instructions(),
            Self::Packet(p) => p.instructions(),
            Self::Socket(p) => p.instructions(),
        }
    }

    pub fn maps(&self) -> &[Arc<dyn Map>] {
        match self {
            Self::Device(_) => &[],
            Self::Packet(p) => p.maps(),
            Self::Socket(p) => p.maps(),
        }
    }

    /// Whether the program is one for `hook`.
    pub fn fits(&self, hook: Hook) -> bool {
        match self {
            Self::Device(_) => hook == Hook::Device,
            Self::Packet(_) => matches!(hook, Hook::Ingress | Hook::Egress),
            Self::Socket(p) => p.kind() != Kind::Filter && hook == Hook::Socket(p.kind()),
        }
    }
}

/// How many programs one group takes, `BPF_CGROUP_MAX_PROGS`.
const MAX: usize = 64;

/// A program that the kernel has loaded.
#[derive(Debug)]
pub struct Filter {
    pub id: u32,
    pub program: Program,
    pub name: [u8; 16],
    /// Who loaded it.
    pub uid: u32,
    /// When, in nanoseconds since the boot.
    pub loaded: u64,
}

/// What a group's programs let the groups below it have, in the flags of
/// `BPF_PROG_ATTACH`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Sharing {
    /// The group has one program, and none below it has any.
    #[default]
    Alone,
    /// It has one, in place of which another runs for a group that has its
    /// own.
    Overridable,
    /// It has any number, which run besides those of the groups below.
    Several,
}

impl Sharing {
    const OVERRIDABLE: u32 = 1;
    const SEVERAL: u32 = 2;

    /// `EINVAL` for both flags, or one that is neither.
    pub fn from_flags(flags: u32) -> Result<Sharing> {
        Ok(match flags {
            0 => Sharing::Alone,
            Self::OVERRIDABLE => Sharing::Overridable,
            Self::SEVERAL => Sharing::Several,
            _ => return Err(Errno::EINVAL),
        })
    }

    pub fn flags(self) -> u32 {
        match self {
            Sharing::Alone => 0,
            Sharing::Overridable => Self::OVERRIDABLE,
            Sharing::Several => Self::SEVERAL,
        }
    }
}

/// A program at a hook of a group.
#[derive(Clone, Debug)]
struct Attachment {
    filter: Arc<Filter>,
    /// The number of the link that holds it there, if one does.
    link: Option<u32>,
}

/// The programs attached to a group.
#[derive(Debug, Default)]
pub(crate) struct Filters {
    sharing: Sharing,
    attached: Vec<Attachment>,
    /// How often they changed.
    changes: u64,
}

/// What `BPF_PROG_QUERY` says of a group.
#[derive(Debug)]
pub struct Attached {
    pub sharing: Sharing,
    pub filters: Vec<Arc<Filter>>,
    pub revision: u64,
}

/// What another kernel needs to have the same programs attached to a group.
#[derive(Debug)]
pub struct KeptPrograms<'a> {
    pub sharing: Sharing,
    pub revision: u64,
    attached: &'a [Attachment],
}

impl KeptPrograms<'_> {
    /// The numbers of the programs, in the order that they run in.
    pub fn numbers(&self) -> impl ExactSizeIterator<Item = u32> + '_ {
        self.attached.iter().map(|one| one.filter.id)
    }
}

impl<T: Clone> Tree<T> {
    /// Attaches `filter` to group `id`, in place of `old` if there is one.
    /// `expected` is the revision the caller knows, or zero.
    ///
    /// `EPERM` if a group above lets none below have a program, or if those
    /// of this one were attached to be shared in another way.
    pub fn attach_filter(
        &mut self,
        id: Id,
        hook: Hook,
        filter: Arc<Filter>,
        old: Option<&Arc<Filter>>,
        sharing: Sharing,
        expected: u64,
    ) -> Result<()> {
        if old.is_some() && sharing != Sharing::Several {
            return Err(Errno::EINVAL);
        }
        let filters = self.open_filters(id, hook, sharing, expected)?;
        let place = match old {
            _ if sharing != Sharing::Several => (!filters.attached.is_empty()).then_some(0),
            Some(old) if filters.place(&filter).is_some() && !Arc::ptr_eq(old, &filter) => {
                return Err(Errno::EINVAL);
            }
            Some(old) => Some(filters.place(old).ok_or(Errno::ENOENT)?),
            None if filters.place(&filter).is_some() => return Err(Errno::EINVAL),
            None => None,
        };
        self.put_filter(id, hook, Attachment { filter, link: None }, place, sharing);
        Ok(())
    }

    /// Attaches `filter` to group `id` for as long as `link` holds it there,
    /// beside whatever else is there. The same program may be attached by
    /// more links and without one.
    pub fn attach_link(
        &mut self,
        id: Id,
        hook: Hook,
        filter: Arc<Filter>,
        link: u32,
        expected: u64,
    ) -> Result<()> {
        self.open_filters(id, hook, Sharing::Several, expected)?;
        let link = Some(link);
        self.put_filter(
            id,
            hook,
            Attachment { filter, link },
            None,
            Sharing::Several,
        );
        Ok(())
    }

    /// Puts `filter` in place of the program that `link` holds.
    pub fn replace_link(
        &mut self,
        id: Id,
        hook: Hook,
        filter: Arc<Filter>,
        link: u32,
    ) -> Result<()> {
        let place = self.live(id)?.filters[hook.index()].place_of_link(link)?;
        let link = Some(link);
        let sharing = Sharing::Several;
        self.put_filter(id, hook, Attachment { filter, link }, Some(place), sharing);
        Ok(())
    }

    /// Takes the program off that `link` holds.
    pub fn detach_link(&mut self, id: Id, hook: Hook, link: u32) -> Result<()> {
        let place = self.live(id)?.filters[hook.index()].place_of_link(link)?;
        self.group_mut(id).filters[hook.index()].remove(place);
        Ok(())
    }

    /// The programs at `hook` of group `id`, if one more may be attached
    /// there with `sharing`.
    fn open_filters(
        &self,
        id: Id,
        hook: Hook,
        sharing: Sharing,
        expected: u64,
    ) -> Result<&Filters> {
        let filters = &self.live(id)?.filters[hook.index()];
        filters.expect(expected)?;
        let nearest = self
            .upward(id)
            .skip(1)
            .map(|above| &self.group(above).filters[hook.index()])
            .find(|above| !above.attached.is_empty());
        if nearest.is_some_and(|above| above.sharing == Sharing::Alone) {
            return Err(Errno::EPERM);
        }
        if !filters.attached.is_empty() && filters.sharing != sharing {
            return Err(Errno::EPERM);
        }
        if filters.attached.len() >= MAX {
            return Err(Errno::E2BIG);
        }
        Ok(filters)
    }

    /// Adds an attachment, or puts it in place of another.
    fn put_filter(
        &mut self,
        id: Id,
        hook: Hook,
        attachment: Attachment,
        place: Option<usize>,
        sharing: Sharing,
    ) {
        let filters = &mut self.group_mut(id).filters[hook.index()];
        match place {
            Some(place) => filters.attached[place] = attachment,
            None => filters.attached.push(attachment),
        }
        filters.sharing = sharing;
        filters.changes += 1;
    }

    /// Takes `filter` off group `id`. Which one it is only matters where
    /// there may be several.
    pub fn detach_filter(
        &mut self,
        id: Id,
        hook: Hook,
        filter: Option<&Arc<Filter>>,
        expected: u64,
    ) -> Result<()> {
        self.live(id)?;
        let filters = &mut self.group_mut(id).filters[hook.index()];
        filters.expect(expected)?;
        let place = match filters.sharing {
            Sharing::Several => filters.place(filter.ok_or(Errno::EINVAL)?),
            _ => (!filters.attached.is_empty()).then_some(0),
        };
        filters.remove(place.ok_or(Errno::ENOENT)?);
        Ok(())
    }

    /// The programs of group `id` itself.
    pub fn filters(&self, id: Id, hook: Hook) -> Result<Attached> {
        let filters = &self.live(id)?.filters[hook.index()];
        Ok(Attached {
            sharing: filters.sharing,
            filters: filters.programs().cloned().collect(),
            revision: filters.revision(),
        })
    }

    /// The same of a group that may be removed, for the next kernel to go on
    /// with. This takes no memory. `EBUSY` if a link holds one of them.
    pub fn kept_filters(&self, id: Id, hook: Hook) -> Result<KeptPrograms<'_>> {
        let filters = &self.group(id).filters[hook.index()];
        if filters.attached.iter().any(|one| one.link.is_some()) {
            return Err(Errno::EBUSY);
        }
        Ok(KeptPrograms {
            sharing: filters.sharing,
            revision: filters.revision(),
            attached: &filters.attached,
        })
    }

    /// Goes on with those of another kernel, before anybody is in a group.
    /// `EINVAL` if one is not for `hook`.
    pub fn go_on_with_filters(&mut self, id: Id, hook: Hook, attached: Attached) -> Result<()> {
        let Attached {
            sharing,
            filters,
            revision,
        } = attached;
        if !filters.iter().all(|filter| filter.program.fits(hook)) {
            return Err(Errno::EINVAL);
        }
        let attached = filters.into_iter();
        self.group_mut(id).filters[hook.index()] = Filters {
            sharing,
            attached: attached
                .map(|filter| Attachment { filter, link: None })
                .collect(),
            changes: revision.saturating_sub(1),
        };
        Ok(())
    }

    /// The programs that have to allow what a process of group `id` does.
    pub fn effective_filters(&self, id: Id, hook: Hook) -> Vec<Arc<Filter>> {
        let mut found = Vec::new();
        for above in self.upward(id) {
            let filters = &self.group(above).filters[hook.index()];
            if found.is_empty() || filters.sharing == Sharing::Several {
                found.extend(filters.programs().cloned());
            }
        }
        found
    }
}

impl Filters {
    fn programs(&self) -> impl Iterator<Item = &Arc<Filter>> {
        self.attached.iter().map(|one| &one.filter)
    }

    /// Where `filter` is that no link holds.
    fn place(&self, filter: &Arc<Filter>) -> Option<usize> {
        let is_it = |one: &Attachment| one.link.is_none() && Arc::ptr_eq(&one.filter, filter);
        self.attached.iter().position(is_it)
    }

    fn place_of_link(&self, link: u32) -> Result<usize> {
        let is_it = |one: &Attachment| one.link == Some(link);
        self.attached.iter().position(is_it).ok_or(Errno::ENOENT)
    }

    fn remove(&mut self, place: usize) {
        self.attached.remove(place);
        self.changes += 1;
        if self.attached.is_empty() {
            self.sharing = Sharing::Alone;
        }
    }

    fn revision(&self) -> u64 {
        self.changes + 1
    }

    fn expect(&self, revision: u64) -> Result<()> {
        match revision == 0 || revision == self.revision() {
            true => Ok(()),
            false => Err(Errno::ESTALE),
        }
    }
}
