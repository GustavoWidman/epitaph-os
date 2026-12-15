//! User address spaces: a root table and the VMAs that say what each user
//! address may hold. Pages appear on first touch, through `handle_fault`.

mod access;
mod fault;
mod file;
mod object;

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::{
    ops::Range,
    sync::atomic::{AtomicUsize, Ordering},
};

use abi::{Errno, ProtFlags};
use vfs::MountFlags;

use self::object::shared_ref;
pub use self::{
    fault::{Access, Fault},
    file::FileObject,
    object::{KernelPages, MemoryObject, SharedAnonymous},
};
use super::{
    frame,
    paging::{self, LeafTable, PageFlags},
    tlb::{self, Batch, Root, Scope},
    VirtAddr, PAGE_SIZE, USER_END,
};

/// The lowest address a mapping may take, Linux's default `mmap_min_addr`.
pub const MMAP_MIN: u64 = 0x1_0000;
/// The top of the initial stack.
pub const STACK_TOP: u64 = 0x0000_7fff_ffff_f000;
/// The size of the stack mapping, the default `RLIMIT_STACK`.
pub const STACK_SIZE: u64 = 8 << 20;
/// Mappings placed anywhere go top-down from here.
pub const MMAP_BASE: u64 = STACK_TOP - (256 << 20);
/// How many mappings `mmap` gives an address space, which
/// `/proc/sys/vm/max_map_count` sets.
pub static MAP_COUNT: AtomicUsize = AtomicUsize::new(65530);

pub(super) fn init() {
    object::init_zero_page();
}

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

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    fn allows(self, access: Access) -> bool {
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

/// What a child gets of a mapping when the process forks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtFork {
    /// The same bytes.
    Keep,
    /// Zeros, as `MADV_WIPEONFORK` asks for.
    Wipe,
    /// Zeros, whatever is asked later: a `MAP_DROPPABLE` mapping.
    AlwaysWipe,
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
}

/// One mapping: page-aligned `start..end` with uniform attributes.
#[derive(Clone)]
pub struct Vma {
    pub start: VirtAddr,
    pub end: VirtAddr,
    pub protection: Protection,
    pub sharing: Sharing,
    pub backing: Backing,
    pub name: VmaName,
    pub at_fork: AtFork,
}

/// Where `map` puts a new mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placement {
    /// Below `MMAP_BASE`, in the highest gap that fits.
    Anywhere,
    /// At the address if the range is free, otherwise anywhere.
    Hint(VirtAddr),
    /// At the address, replacing whatever was there (`MAP_FIXED`).
    Fixed(VirtAddr),
    /// At the address, failing with `EEXIST` if anything is there.
    FixedNoReplace(VirtAddr),
}

pub struct AddressSpace {
    root: Arc<Root>,
    /// Keyed by start address; the ranges never overlap.
    vmas: BTreeMap<u64, Vma>,
    brk_start: u64,
    brk: u64,
    /// Where the vDSO's image starts, `AT_SYSINFO_EHDR`.
    vdso: Option<VirtAddr>,
    /// Where a signal handler returns when its action names no restorer.
    sigreturn: Option<VirtAddr>,
    image: Image,
    /// The page the last fault found missing from its object's memory,
    /// or not yet ready for stores, for the caller to deal with once it
    /// holds no lock: see [`Fault::Missing`].
    missing: Option<Missing>,
}

/// A page a fault could not map without sleeping: one to read into
/// memory, or one a store needs readied first.
pub struct Missing {
    object: Arc<dyn MemoryObject>,
    index: u64,
    write: bool,
}

impl Missing {
    /// Reads the page in, or readies it for stores, sleeping if it must.
    /// Never called under a lock.
    pub fn resolve(&self) -> Result<(), Fault> {
        match self.write {
            true => self.object.prepare_write(self.index),
            false => self.object.load(self.index),
        }
    }
}

/// What `execve` put in an address space, as `/proc/<pid>` shows it.
#[derive(Clone, Default)]
pub struct Image {
    /// The program file, `/proc/<pid>/exe`.
    pub exe: Option<vfs::Path>,
    /// Where the argument strings lie, `/proc/<pid>/cmdline`.
    pub args: Range<u64>,
    /// Where the environment strings lie, `/proc/<pid>/environ`.
    pub env: Range<u64>,
}

impl AddressSpace {
    pub fn new() -> Result<Self, Errno> {
        Ok(Self {
            root: Arc::new(Root::new(paging::new_user_root().ok_or(Errno::ENOMEM)?)),
            vmas: BTreeMap::new(),
            brk_start: 0,
            brk: 0,
            vdso: None,
            sigreturn: None,
            image: Image::default(),
            missing: None,
        })
    }

    /// Takes the page the last fault returned [`Fault::Missing`] for, for
    /// [`Missing::resolve`].
    pub fn take_missing(&mut self) -> Option<Missing> {
        self.missing.take()
    }

    pub fn image(&self) -> &Image {
        &self.image
    }

    pub fn image_mut(&mut self) -> &mut Image {
        &mut self.image
    }

    /// Maps the vDSO's data page read-only at `hint` or, when that is
    /// taken, anywhere, with its image after it, read-only and executable.
    /// Page 0 of `pages` is the data page and the rest the image;
    /// `sigreturn` is where in the image a signal handler whose action names
    /// no restorer returns. Returns the start of the image.
    pub fn map_vdso(
        &mut self,
        pages: Arc<KernelPages>,
        image_pages: u64,
        sigreturn: Option<u64>,
        hint: VirtAddr,
    ) -> Result<VirtAddr, Errno> {
        let page = PAGE_SIZE as u64;
        let data = self.map(
            Placement::Hint(hint),
            ((1 + image_pages) * page) as usize,
            Protection::READ,
            Sharing::Private,
            Backing::Object {
                object: pages.clone(),
                first_page: 0,
            },
            VmaName::Vvar,
        )?;
        let image = VirtAddr::new(data.as_u64() + page);
        self.map(
            Placement::Fixed(image),
            (image_pages * page) as usize,
            Protection::READ.union(Protection::EXEC),
            Sharing::Private,
            Backing::Object {
                object: pages,
                first_page: 1,
            },
            VmaName::Vdso,
        )?;
        self.vdso = Some(image);
        self.sigreturn = sigreturn.map(|offset| VirtAddr::new(image.as_u64() + offset));
        Ok(image)
    }

    pub fn vdso(&self) -> Option<VirtAddr> {
        self.vdso
    }

    pub fn sigreturn(&self) -> Option<VirtAddr> {
        self.sigreturn
    }

    /// The root table, which makes this address space translate user
    /// addresses on a CPU that activates it. Dropping the address space
    /// makes every CPU leave it first.
    pub fn root(&self) -> &Arc<Root> {
        &self.root
    }

    pub fn vmas(&self) -> impl Iterator<Item = &Vma> {
        self.vmas.values()
    }

    /// The mapping that contains `addr`.
    pub fn vma_at(&self, addr: VirtAddr) -> Option<&Vma> {
        self.vmas
            .range(..=addr.as_u64())
            .next_back()
            .map(|(_, vma)| vma)
            .filter(|vma| addr < vma.end)
    }

    /// Maps `len` bytes, rounded up to whole pages, and returns the start.
    /// A shared anonymous mapping gets its own `SharedAnonymous` object, so
    /// a forked child shares its pages too.
    pub fn map(
        &mut self,
        placement: Placement,
        len: usize,
        protection: Protection,
        sharing: Sharing,
        backing: Backing,
        name: VmaName,
    ) -> Result<VirtAddr, Errno> {
        if len == 0 {
            return Err(Errno::EINVAL);
        }
        let len = page_ceil(len as u64).ok_or(Errno::ENOMEM)?;
        let start = match placement {
            Placement::Fixed(addr) => {
                let start = checked_range(addr, len)?;
                self.remove_range(start, start + len);
                start
            }
            Placement::FixedNoReplace(addr) => {
                let start = checked_range(addr, len)?;
                if self.overlaps(start, start + len) {
                    return Err(Errno::EEXIST);
                }
                start
            }
            Placement::Hint(addr) => {
                let hint = page_floor(addr.as_u64());
                match checked_range(VirtAddr::new(hint), len) {
                    Ok(start) if !self.overlaps(start, start + len) => start,
                    _ => self.find_gap(len, MMAP_BASE).ok_or(Errno::ENOMEM)?,
                }
            }
            Placement::Anywhere => self.find_gap(len, MMAP_BASE).ok_or(Errno::ENOMEM)?,
        };
        if self.vmas.len() > MAP_COUNT.load(Ordering::Relaxed) {
            return Err(Errno::ENOMEM);
        }
        let backing = match (sharing, backing) {
            (Sharing::Shared, Backing::Anonymous) => Backing::Object {
                object: Arc::new(SharedAnonymous::new(len / PAGE_SIZE as u64)),
                first_page: 0,
            },
            (_, backing) => backing,
        };
        self.vmas.insert(
            start,
            Vma {
                start: VirtAddr::new(start),
                end: VirtAddr::new(start + len),
                protection,
                sharing,
                backing,
                name,
                at_fork: AtFork::Keep,
            },
        );
        Ok(VirtAddr::new(start))
    }

    /// Removes every mapping in `start..start + len`, splitting the ones
    /// that straddle its ends.
    pub fn unmap(&mut self, start: VirtAddr, len: usize) -> Result<(), Errno> {
        let len = page_ceil(len as u64).ok_or(Errno::EINVAL)?;
        if len == 0 {
            return Err(Errno::EINVAL);
        }
        let start = checked_range(start, len).map_err(|_| Errno::EINVAL)?;
        self.remove_range(start, start + len);
        Ok(())
    }

    /// Changes the protection of `start..start + len`, which mappings must
    /// cover without a hole.
    pub fn protect(
        &mut self,
        start: VirtAddr,
        len: usize,
        protection: Protection,
    ) -> Result<(), Errno> {
        let len = page_ceil(len as u64).ok_or(Errno::ENOMEM)?;
        if !start.is_page_aligned() {
            return Err(Errno::EINVAL);
        }
        let start = start.as_u64();
        let end = start.checked_add(len).ok_or(Errno::ENOMEM)?;
        if end > USER_END {
            return Err(Errno::ENOMEM);
        }
        if !self.covers(start, end) {
            return Err(Errno::ENOMEM);
        }
        if protection.contains(Protection::WRITE) && self.has_unwritable_shared(start, end) {
            return Err(Errno::EACCES);
        }
        if protection.contains(Protection::EXEC) && self.has_noexec_file(start, end) {
            return Err(Errno::EACCES);
        }

        self.split_at(start);
        self.split_at(end);
        let root = self.root.table();
        let mut batch = Batch::new(Scope::User(&self.root));
        for vma in self.vmas.range_mut(start..end).map(|(_, vma)| vma) {
            vma.protection = protection;
            let shared = vma.sharing == Sharing::Shared;
            paging::leaves(root, vma.start, vma.end, |mut leaf| {
                // A private page keeps its write right only if it already has
                // it: a read-only private page may be shared copy-on-write.
                let writable = protection.contains(Protection::WRITE)
                    && (shared || leaf.flags().contains(PageFlags::WRITE));
                let flags = page_flags(protection, writable);
                if flags != leaf.flags() {
                    leaf.protect(flags);
                    batch.page(leaf.virt);
                }
            });
        }
        Ok(())
    }

    /// Says what a child gets of the mappings in `start..start + len`.
    /// `EINVAL` if one of them cannot have it, and `ENOMEM`, after doing the
    /// rest, if they leave a hole.
    pub fn set_at_fork(
        &mut self,
        start: VirtAddr,
        len: usize,
        at_fork: AtFork,
    ) -> Result<(), Errno> {
        let len = page_ceil(len as u64).ok_or(Errno::EINVAL)?;
        if !start.is_page_aligned() {
            return Err(Errno::EINVAL);
        }
        let start = start.as_u64();
        let end = start.checked_add(len).ok_or(Errno::EINVAL)?;
        if start == end {
            return Ok(());
        }
        let whole = self.covers(start, end);
        self.split_at(start);
        self.split_at(end);
        for (_, vma) in self.vmas.range_mut(start..end) {
            let anonymous = matches!(vma.backing, Backing::Anonymous);
            match at_fork {
                AtFork::Keep if vma.at_fork == AtFork::AlwaysWipe => return Err(Errno::EINVAL),
                AtFork::Wipe | AtFork::AlwaysWipe if !anonymous => return Err(Errno::EINVAL),
                AtFork::Wipe if vma.at_fork == AtFork::AlwaysWipe => {}
                _ => vma.at_fork = at_fork,
            }
        }
        match whole {
            true => Ok(()),
            false => Err(Errno::ENOMEM),
        }
    }

    /// Whether a mapping in `start..end` is of a file on a mount that runs
    /// no programs.
    fn has_noexec_file(&self, start: u64, end: u64) -> bool {
        self.overlapping(start, end).any(|vma| match &vma.backing {
            Backing::Object { object, .. } => object
                .file()
                .is_some_and(|file| file.mount_flags().contains(MountFlags::NOEXEC)),
            Backing::Anonymous => false,
        })
    }

    /// Whether a shared mapping in `start..end` maps pages it may not store
    /// to, so that no change of protection can make it writable.
    fn has_unwritable_shared(&self, start: u64, end: u64) -> bool {
        self.overlapping(start, end).any(|vma| {
            vma.sharing == Sharing::Shared
                && matches!(&vma.backing, Backing::Object { object, .. } if !object.writable())
        })
    }

    /// The mappings that have pages in `start..end`, from the last.
    fn overlapping(&self, start: u64, end: u64) -> impl Iterator<Item = &Vma> {
        self.vmas
            .range(..end)
            .rev()
            .map(|(_, vma)| vma)
            .take_while(move |vma| vma.end.as_u64() > start)
    }

    /// The current program break.
    pub fn brk(&self) -> VirtAddr {
        VirtAddr::new(self.brk)
    }

    /// Moves the program break to `requested` and returns the break, which
    /// stays where it was if the request is below the heap start or would
    /// run into another mapping, or if no `exec` has placed the heap.
    pub fn set_brk(&mut self, requested: VirtAddr) -> VirtAddr {
        let requested = requested.as_u64();
        if self.brk_start == 0 || requested < self.brk_start {
            return self.brk();
        }
        let Some(new_end) = page_ceil(requested).filter(|&end| end <= MMAP_BASE) else {
            return self.brk();
        };
        let old_end = page_ceil(self.brk).expect("break below the user end");
        if new_end < old_end {
            self.remove_range(new_end, old_end);
        } else if new_end > old_end {
            if self.overlaps(old_end, new_end) {
                return self.brk();
            }
            let heap = self
                .vmas
                .range_mut(..old_end)
                .next_back()
                .map(|(_, vma)| vma)
                .filter(|vma| vma.end.as_u64() == old_end && vma.name == VmaName::Heap);
            match heap {
                Some(vma) => vma.end = VirtAddr::new(new_end),
                None => {
                    self.vmas.insert(
                        old_end,
                        Vma {
                            start: VirtAddr::new(old_end),
                            end: VirtAddr::new(new_end),
                            protection: Protection::READ.union(Protection::WRITE),
                            sharing: Sharing::Private,
                            backing: Backing::Anonymous,
                            name: VmaName::Heap,
                            at_fork: AtFork::Keep,
                        },
                    );
                }
            }
        }
        self.brk = requested;
        self.brk()
    }

    /// Starts an empty heap at `start`, which `exec` puts past the image.
    pub(crate) fn init_brk(&mut self, start: VirtAddr) {
        self.brk_start = start.as_u64();
        self.brk = start.as_u64();
    }

    /// A copy-on-write copy for `fork`. Private pages turn read-only in both
    /// address spaces and gain a reference; the first write to one copies it.
    /// Shared pages stay shared. A mapping that is wiped comes without its
    /// pages, so the child finds zeros.
    pub fn fork(&mut self) -> Result<AddressSpace, Errno> {
        let mut child = AddressSpace::new()?;
        child.vmas = self.vmas.clone();
        child.brk_start = self.brk_start;
        child.brk = self.brk;
        child.vdso = self.vdso;
        child.sigreturn = self.sigreturn;
        child.image = self.image.clone();
        let (root, child_root) = (self.root.table(), child.root.table());
        let mut result = Ok(());
        let mut table: Option<LeafTable> = None;
        // Other threads of this process may still write through the old
        // entries until every CPU has flushed them.
        let mut batch = Batch::new(Scope::User(&self.root));
        for vma in self.vmas.values() {
            if vma.at_fork != AtFork::Keep {
                continue;
            }
            let private = vma.sharing == Sharing::Private;
            paging::leaves(root, vma.start, vma.end, |mut leaf| {
                if result.is_err() {
                    return;
                }
                if private && leaf.flags().contains(PageFlags::WRITE) {
                    leaf.protect(page_flags(vma.protection, false));
                    batch.page(leaf.virt);
                }
                if !table.as_ref().is_some_and(|table| table.covers(leaf.virt)) {
                    table = LeafTable::make(child_root, leaf.virt).ok();
                }
                match &mut table {
                    Some(table) => {
                        table.map(leaf.virt, shared_ref(leaf.frame()), leaf.flags());
                    }
                    None => result = Err(Errno::ENOMEM),
                }
            });
        }
        result.map(|()| child)
    }

    /// Whether mappings cover `start..end` without a hole.
    pub fn covers(&self, start: u64, end: u64) -> bool {
        let mut covered = start;
        for vma in self.vmas.range(..end).map(|(_, vma)| vma) {
            if vma.end.as_u64() <= covered {
                continue;
            }
            if vma.start.as_u64() > covered {
                return false;
            }
            covered = vma.end.as_u64();
        }
        covered >= end
    }

    /// `mremap`: resizes the mapping at `old` from `old_len` to `new_len`
    /// bytes, growing it in place when the pages after it are free and
    /// otherwise moving it, with its pages, where `to` says. The old range
    /// must lie in one mapping.
    pub fn remap(
        &mut self,
        old: VirtAddr,
        old_len: usize,
        new_len: usize,
        to: Option<Placement>,
    ) -> Result<VirtAddr, Errno> {
        if !old.is_page_aligned() {
            return Err(Errno::EINVAL);
        }
        let old_len = page_ceil(old_len as u64).ok_or(Errno::EINVAL)?;
        let new_len = page_ceil(new_len as u64).ok_or(Errno::EINVAL)?;
        if old_len == 0 || new_len == 0 {
            return Err(Errno::EINVAL);
        }
        let start = old.as_u64();
        let old_end = start.checked_add(old_len).ok_or(Errno::EFAULT)?;
        let vma = self.vma_at(old).ok_or(Errno::EFAULT)?;
        if vma.end.as_u64() < old_end {
            return Err(Errno::EFAULT);
        }
        let growable = match &vma.backing {
            Backing::Anonymous => true,
            Backing::Object { object, .. } => object.file().is_some(),
        };
        let fixed = matches!(to, Some(Placement::Fixed(_)));

        if new_len <= old_len && !fixed {
            if new_len < old_len {
                self.remove_range(start + new_len, old_end);
            }
            return Ok(old);
        }
        let new_end = start.checked_add(new_len).filter(|&end| end <= USER_END);
        if !fixed && growable {
            if let Some(new_end) = new_end {
                if !self.overlaps(old_end, new_end) {
                    self.split_at(start);
                    self.split_at(old_end);
                    let vma = self.vmas.get_mut(&start).expect("split at the start");
                    vma.end = VirtAddr::new(new_end);
                    return Ok(old);
                }
            }
        }
        let Some(placement) = to else {
            return Err(Errno::ENOMEM);
        };
        if !growable && new_len > old_len {
            return Err(Errno::ENOMEM);
        }
        self.move_range(start, old_end, new_len, placement)
    }

    /// Moves the mapping `start..end` and its pages to a place for
    /// `new_len` bytes, which `placement` picks, and returns that place.
    fn move_range(
        &mut self,
        start: u64,
        end: u64,
        new_len: u64,
        placement: Placement,
    ) -> Result<VirtAddr, Errno> {
        self.split_at(start);
        self.split_at(end);
        let mut moved = self.vmas.remove(&start).expect("split at the start");
        let target = match placement {
            Placement::Fixed(addr) => {
                let target = checked_range(addr, new_len)?;
                if target < end && start < target + new_len {
                    self.vmas.insert(start, moved);
                    return Err(Errno::EINVAL);
                }
                self.remove_range(target, target + new_len);
                Some(target)
            }
            _ => self.find_gap(new_len, MMAP_BASE),
        };
        let Some(target) = target else {
            self.vmas.insert(start, moved);
            return Err(Errno::ENOMEM);
        };
        let root = self.root.table();
        let kept = (end - start).min(new_len);
        let mut leaves = Vec::new();
        paging::leaves(root, VirtAddr::new(start), VirtAddr::new(end), |leaf| {
            let flags = leaf.flags();
            leaves.push((leaf.virt, leaf.unmap(), flags));
        });
        let mut failed = false;
        let mut batch = Batch::new(Scope::User(&self.root));
        for (virt, frame, flags) in leaves {
            batch.page(virt);
            let offset = virt.as_u64() - start;
            let moved_to = VirtAddr::new(target + offset);
            if offset >= kept || paging::map(root, moved_to, frame, flags).is_err() {
                failed |= offset < kept;
                batch.release(frame);
            }
        }
        drop(batch);
        moved.start = VirtAddr::new(target);
        moved.end = VirtAddr::new(target + new_len);
        self.vmas.insert(target, moved);
        if failed {
            return Err(Errno::ENOMEM);
        }
        Ok(VirtAddr::new(target))
    }

    fn overlaps(&self, start: u64, end: u64) -> bool {
        self.vmas
            .range(..end)
            .next_back()
            .is_some_and(|(_, vma)| vma.end.as_u64() > start)
    }

    /// The highest page-aligned `len` bytes below `limit` that no mapping
    /// touches.
    fn find_gap(&self, len: u64, limit: u64) -> Option<u64> {
        let mut top = limit;
        for vma in self.vmas.range(..limit).rev().map(|(_, vma)| vma) {
            let end = vma.end.as_u64();
            if end <= top && top - end >= len {
                return Some(top - len);
            }
            top = top.min(vma.start.as_u64());
        }
        top.checked_sub(len).filter(|&start| start >= MMAP_MIN)
    }

    /// Cuts the mapping that contains `addr` in two at `addr`.
    fn split_at(&mut self, addr: u64) {
        let Some(vma) = self
            .vmas
            .range_mut(..addr)
            .next_back()
            .map(|(_, vma)| vma)
            .filter(|vma| vma.end.as_u64() > addr)
        else {
            return;
        };
        let mut upper = vma.clone();
        vma.end = VirtAddr::new(addr);
        upper.start = VirtAddr::new(addr);
        if let Backing::Object { first_page, .. } = &mut upper.backing {
            *first_page += (addr - vma.start.as_u64()) / PAGE_SIZE as u64;
        }
        self.vmas.insert(addr, upper);
    }

    fn remove_range(&mut self, start: u64, end: u64) {
        self.split_at(start);
        self.split_at(end);
        let starts: Vec<u64> = self.vmas.range(start..end).map(|(&key, _)| key).collect();
        for key in starts {
            let vma = self.vmas.remove(&key).expect("listed mapping");
            release_pages(&self.root, vma.start, vma.end);
        }
    }
}

impl Drop for AddressSpace {
    /// No CPU translates through the root afterwards, so the tables and
    /// pages go without a flush.
    fn drop(&mut self) {
        self.root.release();
        paging::leaves(
            self.root.table(),
            VirtAddr::new(0),
            VirtAddr::new(USER_END),
            |leaf| frame::put_frames(leaf.frame()),
        );
        paging::free_user_root(self.root.table());
    }
}

/// Leaves no user address mapped on this CPU.
pub fn deactivate() {
    tlb::deactivate();
}

/// Unmaps every page in `start..end` and drops its frame once no CPU can
/// reach it.
fn release_pages(root: &Root, start: VirtAddr, end: VirtAddr) {
    let mut batch = Batch::new(Scope::User(root));
    paging::leaves(root.table(), start, end, |leaf| {
        batch.page(leaf.virt);
        batch.release(leaf.unmap());
    });
}

/// The entry flags of a user page. A page of a `PROT_NONE` mapping stays
/// mapped, for the kernel only, so it keeps its contents.
fn page_flags(protection: Protection, writable: bool) -> PageFlags {
    let mut flags = PageFlags::READ;
    if protection == Protection::NONE {
        flags = flags | PageFlags::NO_ACCESS;
    } else {
        flags = flags | PageFlags::USER;
    }
    if writable {
        flags = flags | PageFlags::WRITE;
    }
    if protection.contains(Protection::EXEC) {
        flags = flags | PageFlags::EXECUTE;
    }
    flags
}

/// The page-aligned start of `len` bytes at `addr` if they fit between
/// `MMAP_MIN` and the user end.
fn checked_range(addr: VirtAddr, len: u64) -> Result<u64, Errno> {
    if !addr.is_page_aligned() {
        return Err(Errno::EINVAL);
    }
    let start = addr.as_u64();
    if start < MMAP_MIN {
        return Err(Errno::EPERM);
    }
    match start.checked_add(len) {
        Some(end) if end <= USER_END => Ok(start),
        _ => Err(Errno::ENOMEM),
    }
}

const fn page_floor(addr: u64) -> u64 {
    addr & !(PAGE_SIZE as u64 - 1)
}

fn page_ceil(addr: u64) -> Option<u64> {
    Some(addr.checked_add(PAGE_SIZE as u64 - 1)? & !(PAGE_SIZE as u64 - 1))
}
