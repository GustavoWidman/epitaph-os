//! One mapping of an address space: its range, what backs it, who may do
//! what with it, and what the program asked of it.

use alloc::sync::Arc;
use core::{ops::BitOr, ptr};

use abi::{Errno, ProtFlags};
use vfs::{ahead::Nearby, MountFlags, Path};

use super::{layout::STACK_GUARD, Access, MemoryObject};
use crate::{
    ipc::shm::Attachment,
    mm::{VirtAddr, PAGE_SIZE},
};

/// Who may do what with a mapping, with the `PROT_*` bit values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Protection(u8);

impl Protection {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(1);
    pub const WRITE: Self = Self(2);
    pub const EXEC: Self = Self(4);

    pub const fn from_prot(prot: ProtFlags) -> Self {
        Self((prot.0 & 7) as u8)
    }

    pub const fn to_prot(self) -> u8 {
        self.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    pub(super) fn allows(self, access: Access) -> bool {
        match access {
            Access::Read => self != Self::NONE,
            Access::Write => self.contains(Self::WRITE),
            Access::Execute => self.contains(Self::EXEC),
        }
    }
}

/// Whether writes reach other mappings of the same pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sharing {
    /// Writes go to a private copy of the page.
    Private,
    Shared,
}

#[derive(Clone)]
pub enum Backing {
    /// Zero-filled pages that belong to this mapping.
    Anonymous,
    /// Page `first_page + n` of `object` backs page `n` of the mapping.
    Object {
        object: Arc<dyn MemoryObject>,
        first_page: u64,
    },
}

/// What `/proc/<pid>/maps` shows in the last column.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VmaName {
    Anonymous,
    Heap,
    Stack,
    /// The code the kernel maps into every process, `[vdso]`.
    Vdso,
    /// The data page the vDSO reads, `[vvar]`.
    Vvar,
    Path(Arc<[u8]>),
    /// Counts the mapping with the shared memory segment it maps. The file
    /// behind that names it.
    Segment(Attachment),
}

impl VmaName {
    /// What comes before the name that a program gave: that of private memory,
    /// and of shared memory without a file.
    const GIVEN: [&[u8]; 2] = [b"[anon:", b"[anon_shmem:"];

    /// The one of anonymous memory that a program named `name`.
    fn given(name: &[u8], is_shared: bool) -> Self {
        let before = Self::GIVEN[usize::from(is_shared)];
        Self::Path([before, name, b"]"].concat().into())
    }

    fn is_given(&self) -> bool {
        match self {
            Self::Path(path) => Self::GIVEN.iter().any(|before| path.starts_with(before)),
            _ => false,
        }
    }
}

/// What a program asked of a mapping with the flags of `mmap`, `madvise`,
/// `mlock` and `mseal`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Traits(u16);

impl Traits {
    pub const NONE: Self = Self(0);

    /// The kernel of another layout counts from the other end.
    const fn bit(number: u32) -> Self {
        match cfg!(feature = "handover") {
            true => Self(1 << (u16::BITS - 1 - number)),
            false => Self(1 << number),
        }
    }

    /// A child of `fork` does not get the mapping.
    pub const DONT_FORK: Self = Self::bit(0);
    /// A child of `fork` gets the mapping without its pages.
    pub const WIPE_ON_FORK: Self = Self::bit(1);
    pub const DONT_DUMP: Self = Self::bit(2);
    /// Its pages stay in memory, and come there at once.
    pub const LOCKED: Self = Self::bit(3);
    /// With `LOCKED`: a page comes with its first use, and stays.
    pub const ON_FAULT: Self = Self::bit(4);
    /// Everything `mlock` sets.
    pub const LOCK: Self = Self(Self::LOCKED.0 | Self::ON_FAULT.0);
    pub const RANDOM: Self = Self::bit(5);
    pub const SEQUENTIAL: Self = Self::bit(6);
    pub const HUGE: Self = Self::bit(7);
    pub const NO_HUGE: Self = Self::bit(8);
    /// Private memory whose pages the kernel keeps too, as an object that is
    /// mapped shared, so that both see all stores. A child of `fork` gets
    /// copies of the pages.
    pub const PINNED: Self = Self::bit(9);
    /// Nobody may change the mapping, nor take its contents.
    pub const SEALED: Self = Self::bit(10);
    /// `MAP_DROPPABLE`: the kernel may take its pages at any time, which it
    /// never does. It cannot be locked, and a child always finds it empty.
    pub const DROPPABLE: Self = Self::bit(11);
    /// A stack: a fault below it makes it longer, up to a limit.
    pub const GROWS_DOWN: Self = Self::bit(12);
    /// `MAP_NORESERVE`: it may be larger than the memory of the machine.
    pub const NO_RESERVE: Self = Self::bit(13);

    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// With `add`, and without `remove`.
    #[must_use]
    pub const fn changed(self, add: Self, remove: Self) -> Self {
        Self(self.0 & !remove.0 | add.0)
    }

    /// How a program that asked for these goes on from one page.
    pub fn nearby(self) -> Nearby {
        if self.contains(Self::RANDOM) {
            Nearby::Unlikely
        } else if self.contains(Self::SEQUENTIAL) {
            Nearby::Following
        } else {
            Nearby::Unknown
        }
    }
}

impl BitOr for Traits {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// One mapping: page-aligned `start..end` with uniform attributes.
#[derive(Clone)]
pub struct Vma {
    pub start: VirtAddr,
    pub end: VirtAddr,
    pub protection: Protection,
    pub sharing: Sharing,
    pub backing: Backing,
    pub traits: Traits,
    pub name: VmaName,
}

impl Vma {
    pub fn pages(&self) -> u64 {
        (self.end.as_u64() - self.start.as_u64()) / PAGE_SIZE as u64
    }

    /// The lowest address that has to stay free for it: below a stack there
    /// is nothing that a program could run into from it.
    pub(super) fn needs_from(&self) -> u64 {
        match self.traits.contains(Traits::GROWS_DOWN) {
            true => self.start.as_u64().saturating_sub(STACK_GUARD),
            false => self.start.as_u64(),
        }
    }

    /// Whether nobody but this address space has its pages, and no file
    /// does.
    pub fn is_anonymous(&self) -> bool {
        matches!(self.backing, Backing::Anonymous)
    }

    /// Whether it is private memory that the program may change, and not a
    /// stack.
    pub fn is_data(&self) -> bool {
        self.sharing == Sharing::Private
            && self.protection.contains(Protection::WRITE)
            && !self.traits.contains(Traits::GROWS_DOWN)
    }

    /// Whether its size counts as memory that the program asked for.
    pub fn is_asked_for(&self) -> bool {
        self.is_data() && !self.traits.contains(Traits::NO_RESERVE)
    }

    /// How many of its pages count in what programs have the machine promise.
    /// A stack does, however little of it is there.
    pub fn asked(&self) -> u64 {
        match self.is_asked_for() || self.traits.contains(Traits::GROWS_DOWN) {
            true => self.pages(),
            false => 0,
        }
    }

    /// Its traits with `add` and without `remove`. Droppable memory cannot be
    /// locked, and stays as it is.
    pub(super) fn traits_with(&self, add: Traits, remove: Traits) -> Traits {
        let add = match self.traits.contains(Traits::DROPPABLE) {
            true => add.changed(Traits::NONE, Traits::LOCK),
            false => add,
        };
        self.traits.changed(add, remove)
    }

    /// Whether stores through a shared mapping may reach what backs it.
    pub fn writable(&self) -> bool {
        match &self.backing {
            Backing::Anonymous => true,
            Backing::Object { object, .. } => object.writable(),
        }
    }

    /// Whether `mprotect` may give it `protection`. A shared one of pages it
    /// may not store to never becomes writable, and one of a file on a mount
    /// that runs no programs never executable.
    pub(super) fn may_have(&self, protection: Protection) -> Result<(), Errno> {
        let stores = protection.contains(Protection::WRITE) && self.sharing == Sharing::Shared;
        let runs = protection.contains(Protection::EXEC);
        if stores && !self.writable() || runs && self.is_of_noexec_file() {
            return Err(Errno::EACCES);
        }
        match self.traits.contains(Traits::SEALED) {
            true => Err(Errno::EPERM),
            false => Ok(()),
        }
    }

    /// The file that it is of.
    pub fn file(&self) -> Option<&Path> {
        match &self.backing {
            Backing::Object { object, .. } => object.file(),
            Backing::Anonymous => None,
        }
    }

    fn is_of_noexec_file(&self) -> bool {
        let file = self.file();
        file.is_some_and(|file| file.mount_flags().contains(MountFlags::NOEXEC))
    }

    /// What it is called once a program names it `name`, or nothing. The heap,
    /// the stack and the kernel's own pages keep their names. `EBADF` for a
    /// mapping of a file.
    pub(super) fn renamed(&self, name: Option<&[u8]>) -> Result<VmaName, Errno> {
        match &self.name {
            VmaName::Heap | VmaName::Stack | VmaName::Vdso | VmaName::Vvar => {
                return Ok(self.name.clone())
            }
            VmaName::Path(_) if !self.name.is_given() => return Err(Errno::EBADF),
            VmaName::Segment(_) => return Err(Errno::EBADF),
            VmaName::Path(_) | VmaName::Anonymous => {}
        }
        let is_shared = self.sharing == Sharing::Shared && !self.traits.contains(Traits::PINNED);
        Ok(match name {
            Some(name) => VmaName::given(name, is_shared),
            None => VmaName::Anonymous,
        })
    }

    /// Whether `next`, which starts where this one ends, goes on with it:
    /// the two are the same as one mapping over both ranges.
    pub(super) fn goes_on_in(&self, next: &Vma) -> bool {
        self.protection == next.protection
            && self.traits == next.traits
            && self.sharing == next.sharing
            && match (&self.backing, &next.backing) {
                (Backing::Anonymous, Backing::Anonymous) => true,
                (
                    Backing::Object { object, first_page },
                    Backing::Object {
                        object: next_object,
                        first_page: next_page,
                    },
                ) => {
                    first_page + self.pages() == *next_page
                        && ptr::addr_eq(Arc::as_ptr(object), Arc::as_ptr(next_object))
                }
                _ => false,
            }
            && self.name == next.name
    }
}
