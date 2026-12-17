//! Cgroup BPF attachment, sharing and inheritance, independently per hook.

use alloc::{sync::Arc, vec::Vec};

use abi::Errno;
use bpf::{device, skb};

use crate::{Id, Result, Tree};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hook {
    Ingress,
    Egress,
    Device,
}

#[derive(Debug)]
pub enum Program {
    Device(device::Program),
    Packet(skb::Program),
}

impl Program {
    pub fn instructions(&self) -> &[device::Instruction] {
        match self {
            Self::Device(p) => p.instructions(),
            Self::Packet(p) => p.instructions(),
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

/// The programs attached to a group.
#[derive(Debug, Default)]
pub(crate) struct Filters {
    sharing: Sharing,
    attached: Vec<Arc<Filter>>,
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
        let filters = &self.live(id)?.filters[hook as usize];
        let several = sharing == Sharing::Several;
        if old.is_some() && !several {
            return Err(Errno::EINVAL);
        }
        filters.expect(expected)?;
        let nearest = self
            .upward(id)
            .skip(1)
            .map(|above| &self.group(above).filters[hook as usize])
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
        let place = match old {
            _ if !several => (!filters.attached.is_empty()).then_some(0),
            Some(old) if filters.place(&filter).is_some() && !Arc::ptr_eq(old, &filter) => {
                return Err(Errno::EINVAL);
            }
            Some(old) => Some(filters.place(old).ok_or(Errno::ENOENT)?),
            None if filters.place(&filter).is_some() => return Err(Errno::EINVAL),
            None => None,
        };
        let filters = &mut self.group_mut(id).filters[hook as usize];
        match place {
            Some(place) => filters.attached[place] = filter,
            None => filters.attached.push(filter),
        }
        filters.sharing = sharing;
        filters.changes += 1;
        Ok(())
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
        let filters = &mut self.group_mut(id).filters[hook as usize];
        filters.expect(expected)?;
        let place = match filters.sharing {
            Sharing::Several => filters.place(filter.ok_or(Errno::EINVAL)?),
            _ => (!filters.attached.is_empty()).then_some(0),
        };
        filters.attached.remove(place.ok_or(Errno::ENOENT)?);
        filters.changes += 1;
        if filters.attached.is_empty() {
            filters.sharing = Sharing::Alone;
        }
        Ok(())
    }

    /// The programs of group `id` itself.
    pub fn filters(&self, id: Id, hook: Hook) -> Result<Attached> {
        let filters = &self.live(id)?.filters[hook as usize];
        Ok(Attached {
            sharing: filters.sharing,
            filters: filters.attached.clone(),
            revision: filters.revision(),
        })
    }

    /// The programs that have to allow what a process of group `id` does.
    pub fn effective_filters(&self, id: Id, hook: Hook) -> Vec<Arc<Filter>> {
        let mut found = Vec::new();
        for above in self.upward(id) {
            let filters = &self.group(above).filters[hook as usize];
            if found.is_empty() || filters.sharing == Sharing::Several {
                found.extend(filters.attached.iter().cloned());
            }
        }
        found
    }
}

impl Filters {
    fn place(&self, filter: &Arc<Filter>) -> Option<usize> {
        let is_it = |other: &Arc<Filter>| Arc::ptr_eq(other, filter);
        self.attached.iter().position(is_it)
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
