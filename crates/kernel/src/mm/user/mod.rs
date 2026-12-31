//! User address spaces: a root table and the VMAs that say what each user
//! address may hold. Pages appear on first touch, through `handle_fault`.

mod access;
mod advice;
mod area;
pub mod arrive;
mod fault;
mod file;
mod gaps;
pub mod layout;
pub mod leave;
mod object;
mod remains;
mod swap;
mod usage;
mod vma;

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::{
    ops::{Bound, Range},
    sync::atomic::{AtomicUsize, Ordering},
};

use abi::Errno;
use vfs::ahead::Nearby;

pub use self::{
    advice::Advice,
    area::Area,
    fault::{Access, Fault, Outcome},
    file::FileObject,
    object::{KernelPages, MemoryObject, SharedAnonymous},
    remains::Remains,
    swap::Scanned,
    usage::{Faulted, Resident, Share, Usage},
    vma::{Backing, Protection, Sharing, Traits, Vma, VmaName},
};
use self::{
    gaps::{Gaps, LOW},
    layout::Layout,
    object::{copy_frame, is_guard, shared_ref, Source},
    usage::Counts,
};
use super::{
    frame,
    paging::{self, Entry as Place, Leaf, LeafTable, PageFlags, TABLE_SPAN},
    swap as swap_space,
    tlb::{self, Batch, Root, Scope},
    PhysAddr, VirtAddr, PAGE_SIZE, USER_END,
};
use crate::{cgroup::memory, sched};

/// The lowest address a mapping may take, Linux's default `mmap_min_addr`.
pub const MMAP_MIN: u64 = 0x1_0000;
/// How many mappings `mmap` gives an address space, which
/// `/proc/sys/vm/max_map_count` sets.
pub static MAP_COUNT: AtomicUsize = AtomicUsize::new(65530);

pub(super) fn init() {
    object::init_special_pages();
}

/// How many tables an unmap frees with their pages before it leaves the rest
/// for later: as many as a program's usual small ones need.
const TABLES_AT_ONCE: usize = 4;

/// Where `map` puts a new mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placement {
    /// Below the layout's `mmap_top`, in the highest gap that fits.
    Anywhere,
    /// The same in the part of the program's translator.
    ForTranslator,
    /// At the address if the range is free and ends in the first 2 GiB,
    /// otherwise anywhere in the second of them, for `MAP_32BIT`.
    Low(VirtAddr),
    /// At the address if the range is free, otherwise anywhere in the same
    /// part.
    Hint(VirtAddr),
    /// At the address, replacing whatever was there (`MAP_FIXED`).
    Fixed(VirtAddr),
    /// At the address, failing with `EEXIST` if anything is there.
    FixedNoReplace(VirtAddr),
}

pub struct AddressSpace {
    root: Arc<Root>,
    layout: Layout,
    /// Keyed by start address; the ranges never overlap.
    vmas: BTreeMap<u64, Vma>,
    /// What mappings start out with, which `mlockall` sets.
    future: Traits,
    brk_start: u64,
    brk: u64,
    /// Where the vDSO's image starts, `AT_SYSINFO_EHDR`.
    vdso: Option<VirtAddr>,
    /// Where a signal handler returns when its action names no restorer.
    sigreturn: Option<VirtAddr>,
    image: Image,
    /// The page the last fault found missing from its object's memory,
    /// or not yet ready for stores, or the pages after which the object
    /// reads on, for the caller to deal with once it holds no lock: see
    /// [`Fault::Missing`].
    missing: Option<Missing>,
    counts: Counts,
    gaps: Gaps,
    /// The pages that `MADV_PAGEOUT` sent to swap, to write.
    pushed: Vec<crate::mm::swap::Pushed>,
    /// What is left to free of mappings that are gone.
    remains: Remains,
    /// Whether [`AddressSpace::clear`] took everything away.
    is_clear: bool,
}

/// What a fault could not do without sleeping: read a page into memory,
/// ready one for a store, or read what comes after the pages it mapped.
pub struct Missing {
    from: From,
    need: Need,
}

/// Where a missing page is.
enum From {
    /// Page `index` of an object.
    Object(Arc<dyn MemoryObject>, u64),
    Swap(::swap::Entry),
}

enum Need {
    /// The page, and others near it as they will be used.
    Read(Nearby),
    /// To store to it, and then perhaps to those after it, up to this one.
    Store(u64),
    /// What follows the pages from it to this one, which are mapped.
    Next(u64),
    /// That a read or a write of it ends.
    Idle,
}

impl Missing {
    /// Whether the page is in memory and a store is what it is not ready
    /// for.
    pub fn is_write(&self) -> bool {
        matches!(self.need, Need::Store(_))
    }

    /// Whether the fault was resolved, and only what the program may get to
    /// next is missing.
    pub fn is_next(&self) -> bool {
        matches!(self.need, Need::Next(_))
    }

    /// The file that it is of.
    pub fn file(&self) -> Option<&vfs::Path> {
        match &self.from {
            From::Object(object, _) => object.file(),
            From::Swap(_) => None,
        }
    }

    /// Reads the page in, or readies it for stores, sleeping if it must.
    /// Never called under a lock.
    pub fn resolve(&self) -> Result<(), Fault> {
        let brings_pages = matches!(self.need, Need::Read(_) | Need::Next(_));
        if brings_pages && !memory::may_grow() {
            return Err(Fault::OutOfMemory);
        }
        let (object, index) = match &self.from {
            From::Object(object, index) => (object, *index),
            // Without a record of which pages were in use when they went,
            // each that comes back counts as a stall, which under pressure
            // most are.
            From::Swap(entry) => {
                return sched::memory_stall(|| {
                    sched::io_wait(|| match self.need {
                        Need::Idle => {
                            swap_space::wait_idle(*entry);
                            Ok(())
                        }
                        _ => swap_space::read(*entry),
                    })
                });
            }
        };
        match self.need {
            Need::Store(end) => {
                object.prepare_write(index)?;
                if index + 1 < end {
                    object.ready_ahead(index + 1..end);
                }
                Ok(())
            }
            Need::Read(nearby) => object.load(index, nearby),
            Need::Next(end) => {
                object.read_on(&(index..end));
                Ok(())
            }
            Need::Idle => Ok(()),
        }
    }
}

/// What `execve` put in an address space, as `/proc/<pid>` shows it.
#[derive(Clone, Default)]
pub struct Image {
    /// The program file, `/proc/<pid>/exe`.
    pub exe: Option<vfs::Running>,
    /// Where the argument strings lie, `/proc/<pid>/cmdline`.
    pub args: Range<u64>,
    /// Where the environment strings lie, `/proc/<pid>/environ`.
    pub env: Range<u64>,
    /// The auxiliary vector, `/proc/<pid>/auxv`.
    pub auxv: Vec<u8>,
}

impl AddressSpace {
    /// An empty one, whose parts will go to the same places as in any other
    /// from here.
    pub fn new() -> Result<Self, Errno> {
        Self::with_layout(Layout::fixed(layout::STACK_LIMIT))
    }

    pub fn with_layout(layout: Layout) -> Result<Self, Errno> {
        Ok(Self {
            root: Arc::new(Root::new(paging::new_user_root().ok_or(Errno::ENOMEM)?)),
            layout,
            vmas: BTreeMap::new(),
            future: Traits::NONE,
            brk_start: 0,
            brk: 0,
            vdso: None,
            sigreturn: None,
            image: Image::default(),
            missing: None,
            counts: Counts::default(),
            gaps: Gaps::new(layout.mmap_top),
            pushed: Vec::new(),
            remains: Remains::default(),
            is_clear: false,
        })
    }

    /// Counts what the faults of a CPU that shared the address space did.
    #[inline]
    pub fn settle(&mut self, faulted: &Faulted) {
        self.counts.settle(faulted);
    }

    /// Takes the page the last fault returned [`Fault::Missing`] for, for
    /// [`Missing::resolve`].
    pub fn take_missing(&mut self) -> Option<Missing> {
        self.missing.take()
    }

    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    pub fn image(&self) -> &Image {
        &self.image
    }

    pub fn image_mut(&mut self) -> &mut Image {
        &mut self.image
    }

    /// Maps the vDSO's data page read-only at `placement`, with its image
    /// after it, read-only and executable.
    /// Page 0 of `pages` is the data page and the rest the image, which has
    /// `image_pages`;
    /// `sigreturn` is where in the image a signal handler whose action names
    /// no restorer returns. Returns the start of the image.
    pub fn map_vdso(
        &mut self,
        pages: Arc<dyn MemoryObject>,
        image_pages: u64,
        sigreturn: Option<u64>,
        placement: Placement,
    ) -> Result<VirtAddr, Errno> {
        let page = PAGE_SIZE as u64;
        let data = self.map(
            placement,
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

    /// Those that start at `addr` or after it.
    pub fn vmas_from(&self, addr: u64) -> impl Iterator<Item = &Vma> {
        self.vmas.range(addr..).map(|(_, vma)| vma)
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
        if let Backing::Object { first_page, .. } = &backing {
            // As in a file, so that no page's index can wrap, however much
            // the mapping grows.
            const MOST_PAGES: u64 = i64::MAX as u64 / PAGE_SIZE as u64;
            let end_page = first_page.checked_add(len / PAGE_SIZE as u64);
            if end_page.is_none_or(|end| end > MOST_PAGES) {
                return Err(Errno::EOVERFLOW);
            }
        }
        // Nothing can fail any more once the old mappings are gone.
        if self.vmas.len() > MAP_COUNT.load(Ordering::Relaxed) {
            return Err(Errno::ENOMEM);
        }
        let start = match placement {
            Placement::Fixed(addr) => {
                let start = checked_range(addr, len)?;
                self.check_unsealed(start, start + len)?;
                self.check_cut(start, start + len)?;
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
            Placement::Hint(addr) => self
                .free_at(addr, len)
                .or_else(|| match self.layout.is_of_translator(addr.as_u64()) {
                    true => self.find_gap_above(len),
                    false => self.find_gap(len),
                })
                .ok_or(Errno::ENOMEM)?,
            Placement::Anywhere => self.find_gap(len).ok_or(Errno::ENOMEM)?,
            Placement::ForTranslator => self.find_gap_above(len).ok_or(Errno::ENOMEM)?,
            Placement::Low(addr) => self
                .free_at(addr, len)
                .filter(|start| start + len <= LOW.end)
                .or_else(|| self.find_low_gap(len))
                .ok_or(Errno::ENOMEM)?,
        };
        let backing = match (sharing, backing) {
            (Sharing::Shared, Backing::Anonymous) => Backing::Object {
                object: Arc::new(SharedAnonymous::new(len / PAGE_SIZE as u64)),
                first_page: 0,
            },
            (_, backing) => backing,
        };
        if let (Backing::Object { object, .. }, true) =
            (&backing, protection.contains(Protection::EXEC))
        {
            object.will_run();
        }
        let new = Vma {
            start: VirtAddr::new(start),
            end: VirtAddr::new(start + len),
            protection,
            sharing,
            backing,
            traits: self.future,
            name,
        };
        self.counts.ask(new.asked() as i64);
        self.vmas.insert(start, new);
        self.counts.grow(len / PAGE_SIZE as u64);
        self.join(start, start + len);
        Ok(VirtAddr::new(start))
    }

    /// Shares the pages at `start`, as many as `spare` has, with the kernel,
    /// which keeps them for as long as it likes. Private memory moves to
    /// `spare`, which takes its place, so that no copy on write parts the
    /// two, and stays [private](Traits::PINNED) for a child; `spare` stays if
    /// that fails, for a try again. `EFAULT` unless the program may write to
    /// all of it.
    pub fn share(
        &mut self,
        start: VirtAddr,
        spare: &mut Option<KernelPages>,
    ) -> Result<Arc<KernelPages>, Errno> {
        let pages = spare.as_ref().map_or(0, KernelPages::len);
        let len = (pages * PAGE_SIZE) as u64;
        let start = checked_range(start, len).map_err(|_| Errno::EFAULT)?;
        let pages = (start..start + len).step_by(PAGE_SIZE);
        let mut shared = KernelPages::none();
        let mut sources = Vec::new();
        let mut private = 0;
        let mut first = None;
        for page in pages.clone() {
            let vma = self.vma_at(VirtAddr::new(page)).ok_or(Errno::EFAULT)?;
            if !vma.protection.contains(Protection::WRITE) || !vma.writable() {
                return Err(Errno::EFAULT);
            }
            match &vma.backing {
                Backing::Object { object, first_page } if vma.sharing == Sharing::Shared => {
                    if object.tracks_writes() {
                        return Err(Errno::EOPNOTSUPP);
                    }
                    let index = first_page + (page - vma.start.as_u64()) / PAGE_SIZE as u64;
                    let frame = object.frame(index, true).map_err(|_| Errno::EFAULT)?;
                    shared.push(frame);
                    Source::add(&mut sources, object, index);
                }
                _ => private += 1,
            }
            first.get_or_insert_with(|| (vma.protection, vma.traits, vma.name.clone()));
        }
        if private == 0 {
            shared.keep(sources);
            return Ok(Arc::new(shared));
        }
        if shared.len() > 0 {
            return Err(Errno::EFAULT);
        }
        let copies = spare.as_ref().ok_or(Errno::EFAULT)?;
        for (at, page) in pages.enumerate() {
            let to = copies.frame(at).to_virt().as_ptr::<u8>();
            // SAFETY: nobody else has the page yet.
            let to = unsafe { core::slice::from_raw_parts_mut(to, PAGE_SIZE) };
            self.copy_from_user(VirtAddr::new(page), to)?;
        }
        let pages = Arc::new(spare.take().ok_or(Errno::EFAULT)?);
        let (protection, traits, name) = first.expect("at least one page");
        self.map(
            Placement::Fixed(VirtAddr::new(start)),
            len as usize,
            protection,
            Sharing::Shared,
            Backing::Object {
                object: pages.clone(),
                first_page: 0,
            },
            name,
        )?;
        // The object ends with its pages, so a stack does not grow from it.
        let traits = traits.changed(Traits::PINNED, Traits::GROWS_DOWN);
        self.give_traits(start..start + len, traits, self.future);
        Ok(pages)
    }

    /// Removes every mapping in `start..start + len`, splitting the ones
    /// that straddle its ends. There need not be any, not even where nothing
    /// can be mapped.
    pub fn unmap(&mut self, start: VirtAddr, len: usize) -> Result<(), Errno> {
        let len = page_ceil(len as u64).ok_or(Errno::EINVAL)?;
        if len == 0 {
            return Err(Errno::EINVAL);
        }
        let end = start.as_u64().checked_add(len);
        let end = end.filter(|&end| end <= USER_END && start.is_page_aligned());
        let (start, end) = (start.as_u64(), end.ok_or(Errno::EINVAL)?);
        self.check_unsealed(start, end)?;
        self.check_cut(start, end)?;
        self.remove_range(start, end);
        Ok(())
    }

    /// `ENOMEM` if to take `start..end` out of the middle of a mapping would
    /// make one mapping too many.
    fn check_cut(&self, start: u64, end: u64) -> Result<(), Errno> {
        let cuts_out = |vma: &Vma| vma.start.as_u64() < start && end < vma.end.as_u64();
        let is_full = self.vmas.len() >= MAP_COUNT.load(Ordering::Relaxed);
        match is_full && self.vma_at(VirtAddr::new(start)).is_some_and(cuts_out) {
            true => Err(Errno::ENOMEM),
            false => Ok(()),
        }
    }

    /// `ENOMEM` if there would be too many mappings once those that `range`
    /// has a part of are cut at its ends. Only what `changes` counts, as the
    /// others go on in one piece.
    fn check_cuts(&self, range: Range<u64>, changes: impl Fn(&Vma) -> bool) -> Result<(), Errno> {
        let most = MAP_COUNT.load(Ordering::Relaxed);
        if self.vmas.len() + 2 <= most {
            return Ok(());
        }
        let is_cut = |at: u64| {
            let vma = self.vma_at(VirtAddr::new(at));
            vma.is_some_and(|vma| vma.start.as_u64() < at && changes(vma))
        };
        let cuts = [range.start, range.end].map(is_cut);
        let cuts = cuts.into_iter().filter(|&is_cut| is_cut).count();
        match cuts > 0 && self.vmas.len() + cuts > most {
            true => Err(Errno::ENOMEM),
            false => Ok(()),
        }
    }

    /// Changes the protection of `start..start + len`, up to the first hole
    /// or the first mapping that may not have `protection`, which is an error.
    /// If there may be no more mappings, nothing changes.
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
        let (end, outcome) = self.reach(start..end, |vma| vma.may_have(protection));
        if end == start {
            return outcome;
        }
        self.check_cuts(start..end, |vma| vma.protection != protection)?;

        self.split_at(start);
        self.split_at(end);
        let root = self.root.table();
        let mut batch = Batch::new(Scope::User(&self.root));
        let mut asked = 0;
        for vma in self.vmas.range_mut(start..end).map(|(_, vma)| vma) {
            asked -= vma.asked() as i64;
            vma.protection = protection;
            asked += vma.asked() as i64;
            // The first store to a page of a file that tracks them has to
            // fault, or nobody writes the page back or changes the times.
            let may_write = vma.sharing == Sharing::Shared
                && match &vma.backing {
                    Backing::Object { object, .. } => !object.tracks_writes(),
                    Backing::Anonymous => true,
                };
            paging::leaves(root, vma.start, vma.end, |mut leaf| {
                if is_guard(leaf.frame()) {
                    return;
                }
                // A private page keeps its write right only if it already has
                // it: a read-only private page may be shared copy-on-write.
                let writable = protection.contains(Protection::WRITE)
                    && (leaf.flags().contains(PageFlags::WRITE) || may_write);
                let flags = page_flags(protection, writable);
                if flags != leaf.flags() {
                    leaf.protect(flags);
                    batch.page(leaf.virt);
                }
            });
        }
        drop(batch);
        self.counts.ask(asked);
        self.join(start, end);
        outcome
    }

    /// How far mappings that `may` lets pass cover `range` from its start
    /// without a hole. Before its end, with the error of what is there.
    pub fn reach(
        &self,
        range: Range<u64>,
        may: impl Fn(&Vma) -> Result<(), Errno>,
    ) -> (u64, Result<(), Errno>) {
        let mut at = range.start;
        let first = self.vma_at(VirtAddr::new(at));
        let first = first.map_or(at, |vma| vma.start.as_u64());
        for (&start, vma) in self.vmas.range(first..range.end) {
            if start > at {
                break;
            }
            if let Err(error) = may(vma) {
                return (at, Err(error));
            }
            at = vma.end.as_u64().min(range.end);
        }
        match at < range.end {
            true => (at, Err(Errno::ENOMEM)),
            false => (at, Ok(())),
        }
    }

    /// `EPERM` if `mseal` sealed a mapping in `start..end`.
    fn check_unsealed(&self, start: u64, end: u64) -> Result<(), Errno> {
        let sealed = |vma: &Vma| vma.traits.contains(Traits::SEALED);
        match self.overlapping(start, end).any(sealed) {
            true => Err(Errno::EPERM),
            false => Ok(()),
        }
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
    /// stays where it was if the request is below the heap start, would run
    /// into another mapping or make one too many, or if no `exec` has placed
    /// the heap.
    pub fn set_brk(&mut self, requested: VirtAddr) -> VirtAddr {
        let requested = requested.as_u64();
        if self.brk_start == 0 || requested < self.brk_start {
            return self.brk();
        }
        let Some(new_end) = page_ceil(requested).filter(|&end| end < USER_END) else {
            return self.brk();
        };
        let old_end = page_ceil(self.brk).expect("break below the user end");
        if new_end < old_end {
            let free = self.check_unsealed(new_end, old_end);
            let free = free.and_then(|()| self.check_cut(new_end, old_end));
            if free.is_err() {
                return self.brk();
            }
            self.remove_range(new_end, old_end);
        } else if new_end > old_end {
            if !self.is_free(old_end, new_end + PAGE_SIZE as u64) {
                return self.brk();
            }
            if self.vmas.len() > MAP_COUNT.load(Ordering::Relaxed) {
                return self.brk();
            }
            let new = Vma {
                start: VirtAddr::new(old_end),
                end: VirtAddr::new(new_end),
                protection: Protection::READ.union(Protection::WRITE),
                sharing: Sharing::Private,
                backing: Backing::Anonymous,
                traits: self.future,
                name: VmaName::Heap,
            };
            self.counts.ask(new.asked() as i64);
            // The program may have changed what is there of the heap.
            let last = self.vmas.range_mut(..old_end).next_back();
            match last.map(|(_, vma)| vma) {
                Some(vma) if vma.end.as_u64() == old_end && vma.goes_on_in(&new) => {
                    vma.end = new.end;
                }
                _ => {
                    self.vmas.insert(old_end, new);
                }
            }
            self.counts.grow((new_end - old_end) / PAGE_SIZE as u64);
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
    /// Shared pages stay shared. Those that the kernel keeps too stay the
    /// parent's, and the child gets copies at once. A mapping that is wiped
    /// comes without its pages, so the child finds zeros.
    pub fn fork(&mut self) -> Result<AddressSpace, Errno> {
        let mut child = AddressSpace::with_layout(self.layout)?;
        child.vmas = self.vmas.clone();
        child.brk_start = self.brk_start;
        child.brk = self.brk;
        child.vdso = self.vdso;
        child.sigreturn = self.sigreturn;
        child.image = self.image.clone();
        child.gaps = self.gaps;
        let root = self.root.table();
        let mut result = Ok(());
        let mut table: Option<LeafTable> = None;
        let (mut mapped, mut asked) = (self.mapped(), self.asked());
        let mut pages = Resident::default();
        // Other threads of this process may still write through the old
        // entries until every CPU has flushed them.
        let mut batch = Batch::new(Scope::User(&self.root));
        for vma in self.vmas.values() {
            let private = vma.sharing == Sharing::Private;
            if vma.traits != Traits::NONE {
                if vma.traits.contains(Traits::DONT_FORK) {
                    child.vmas.remove(&vma.start.as_u64());
                    mapped -= vma.pages();
                    asked -= vma.asked();
                    continue;
                }
                if let Some(copy) = child.vmas.get_mut(&vma.start.as_u64()) {
                    copy.traits = copy.traits.changed(Traits::NONE, Traits::LOCK);
                    if vma.traits.contains(Traits::PINNED) {
                        copy.traits = copy.traits.changed(Traits::NONE, Traits::PINNED);
                        copy.sharing = Sharing::Private;
                        copy.backing = Backing::Anonymous;
                        asked += copy.asked();
                    }
                }
                if vma.traits.contains(Traits::WIPE_ON_FORK) {
                    continue;
                }
                if vma.traits.contains(Traits::PINNED) {
                    result = result.and_then(|()| child.copy_pinned(vma, &mut pages));
                    continue;
                }
            }
            paging::entries(root, vma.start, vma.end, |place| {
                if result.is_err() {
                    return;
                }
                let virt = match &place {
                    Place::Page(leaf) => leaf.virt,
                    Place::Swapped(swapped) => swapped.virt,
                };
                if !table.as_ref().is_some_and(|table| table.covers(virt)) {
                    table = LeafTable::make(&child.root, virt).ok();
                }
                let Some(table) = &mut table else {
                    result = Err(Errno::ENOMEM);
                    return;
                };
                match place {
                    Place::Page(mut leaf) => {
                        if private && leaf.flags().contains(PageFlags::WRITE) {
                            leaf.protect(page_flags(vma.protection, false));
                            batch.page(leaf.virt);
                        }
                        table.map(leaf.virt, shared_ref(leaf.frame()), leaf.flags());
                        pages.count(leaf.frame());
                    }
                    Place::Swapped(swapped) if swap_space::dup(swapped.entry) => {
                        table.place_swapped(swapped.virt, swapped.entry);
                    }
                    Place::Swapped(_) => result = Err(Errno::ENOMEM),
                }
            });
        }
        child.counts.grow(mapped);
        child.counts.ask(asked as i64);
        child.counts.bring(pages);
        result.map(|()| child)
    }

    /// Copies the pages of `pinned`, a mapping of the parent, for a child that
    /// has nothing there yet.
    fn copy_pinned(&mut self, pinned: &Vma, come: &mut Resident) -> Result<(), Errno> {
        let Backing::Object { object, first_page } = &pinned.backing else {
            return Ok(());
        };
        let flags = page_flags(
            pinned.protection,
            pinned.protection.contains(Protection::WRITE),
        );
        let mut table: Option<LeafTable> = None;
        let places = (pinned.start.as_u64()..pinned.end.as_u64()).step_by(PAGE_SIZE);
        for (index, place) in (*first_page..).zip(places) {
            // `mremap` makes a mapping longer than what it shows.
            let Ok(frame) = object.frame(index, false) else {
                break;
            };
            let copy = copy_frame(frame);
            frame::put_frames(frame);
            let copy = copy.ok_or(Errno::ENOMEM)?;
            let virt = VirtAddr::new(place);
            if !table.as_ref().is_some_and(|table| table.covers(virt)) {
                table = LeafTable::make(&self.root, virt).ok();
            }
            let Some(table) = &mut table else {
                frame::put_frames(copy);
                return Err(Errno::ENOMEM);
            };
            table.map(virt, copy, flags);
            come.count(copy);
        }
        Ok(())
    }

    /// Whether mappings cover `start..end` without a hole.
    pub fn covers(&self, start: u64, end: u64) -> bool {
        // From the last one, so that those below `start` cost nothing.
        let mut left = end;
        for vma in self.overlapping(start, end) {
            if vma.end.as_u64() < left {
                return false;
            }
            left = vma.start.as_u64();
        }
        left <= start
    }

    /// `mremap`: resizes the mapping at `old` from `old_len` to `new_len`
    /// bytes, growing it in place when the pages after it are free and
    /// otherwise moving it, with its pages, where `to` says. Whatever lies
    /// behind the part that stays may go, and a fixed place takes several
    /// mappings if none changes its size. With `leaves_old`, the old mapping
    /// stays without its pages. A shared mapping whose `old_len` is 0 gets
    /// another one like it.
    pub fn remap(
        &mut self,
        old: VirtAddr,
        old_len: usize,
        new_len: usize,
        to: Option<Placement>,
        leaves_old: bool,
    ) -> Result<VirtAddr, Errno> {
        if !old.is_page_aligned() {
            return Err(Errno::EINVAL);
        }
        let old_len = page_ceil(old_len as u64).ok_or(Errno::EINVAL)?;
        let new_len = page_ceil(new_len as u64).ok_or(Errno::EINVAL)?;
        if new_len == 0 || leaves_old && new_len != old_len {
            return Err(Errno::EINVAL);
        }
        let start = old.as_u64();
        let old_end = start.checked_add(old_len).ok_or(Errno::EFAULT)?;
        let fixed = match to {
            Some(Placement::Fixed(target)) => {
                let target = checked_range(target, new_len)?;
                if target < old_end && start < target + new_len {
                    return Err(Errno::EINVAL);
                }
                Some(target)
            }
            _ => None,
        };
        let vma = self.vma_at(old).ok_or(Errno::EFAULT)?;
        if vma.traits.contains(Traits::SEALED) {
            return Err(Errno::EPERM);
        }
        let end = vma.end.as_u64();
        let moves = fixed.is_some() || leaves_old;
        if new_len == old_len {
            return match (moves, fixed) {
                (false, _) => Ok(old),
                (true, Some(target)) => self.move_all(start..old_end, target, leaves_old),
                (true, None) if old_end > end => Err(Errno::EFAULT),
                (true, None) => self.move_range(start, old_end, new_len, to, leaves_old),
            };
        }
        if new_len < old_len {
            let kept = start + new_len;
            if moves && kept > end {
                return Err(Errno::EFAULT);
            }
            if let Some(target) = fixed {
                self.check_unsealed(target, target + new_len)?;
            }
            self.unmap(VirtAddr::new(kept), (old_end - kept) as usize)?;
            return match moves {
                true => self.move_range(start, kept, new_len, to, false),
                false => Ok(old),
            };
        }

        if old_end > end {
            return Err(Errno::EFAULT);
        }
        let grows = match &vma.backing {
            Backing::Anonymous => true,
            Backing::Object { object, .. } => object.grows(),
        };
        if !grows {
            return Err(Errno::EFAULT);
        }
        if old_len == 0 {
            return match vma.sharing {
                Sharing::Shared => self.double(old, new_len, to),
                Sharing::Private => Err(Errno::EINVAL),
            };
        }
        let new_end = start.checked_add(new_len).filter(|&end| end <= USER_END);
        if let Some(new_end) = new_end.filter(|&end| !moves && !self.overlaps(old_end, end)) {
            self.split_at(start);
            self.split_at(old_end);
            let vma = self.vmas.get_mut(&start).expect("split at the start");
            let asked = vma.asked();
            vma.end = VirtAddr::new(new_end);
            self.counts.ask((vma.asked() - asked) as i64);
            self.counts.grow((new_end - old_end) / PAGE_SIZE as u64);
            self.join(start, new_end);
            return Ok(old);
        }
        if let Some(target) = fixed {
            self.check_unsealed(target, target + new_len)?;
        }
        self.move_range(start, old_end, new_len, to, false)
    }

    /// Moves every mapping in `range`, whose start is mapped, to `target` and
    /// what follows, as far from each other as they are.
    fn move_all(
        &mut self,
        range: Range<u64>,
        target: u64,
        leaves_old: bool,
    ) -> Result<VirtAddr, Errno> {
        let mut parts: Vec<Range<u64>> = self
            .overlapping(range.start, range.end)
            .map(|vma| range.start.max(vma.start.as_u64())..range.end.min(vma.end.as_u64()))
            .collect();
        parts.sort_by_key(|part| part.start);
        for Range { start, end } in parts {
            let target = target + (start - range.start);
            self.check_unsealed(start, end)?;
            self.check_unsealed(target, target + (end - start))?;
            let to = Some(Placement::Fixed(VirtAddr::new(target)));
            self.move_range(start, end, end - start, to, leaves_old)?;
        }
        Ok(VirtAddr::new(target))
    }

    /// Where `new_len` bytes of what is at `start` go. Makes room at a fixed
    /// place. `ENOMEM` without `to`.
    fn new_place(&mut self, start: u64, new_len: u64, to: Option<Placement>) -> Result<u64, Errno> {
        // The mapping that moves may have to be cut twice, and then there is a
        // new one.
        if self.vmas.len() + 3 > MAP_COUNT.load(Ordering::Relaxed) {
            return Err(Errno::ENOMEM);
        }
        let hint = match to.ok_or(Errno::ENOMEM)? {
            Placement::Fixed(addr) => {
                let target = checked_range(addr, new_len)?;
                self.remove_range(target, target + new_len);
                return Ok(target);
            }
            Placement::Hint(addr) => self.free_at(addr, new_len),
            _ => None,
        };
        let gap = || match self.layout.is_of_translator(start) {
            true => self.find_gap_above(new_len),
            false => self.find_gap(new_len),
        };
        hint.or_else(gap).ok_or(Errno::ENOMEM)
    }

    /// Maps `len` bytes of the object behind the shared mapping at `old`, from
    /// there on, a second time.
    fn double(
        &mut self,
        old: VirtAddr,
        len: u64,
        to: Option<Placement>,
    ) -> Result<VirtAddr, Errno> {
        let target = self.new_place(old.as_u64(), len, to)?;
        let mut copy = self.vma_at(old).ok_or(Errno::EFAULT)?.clone();
        if let Backing::Object { first_page, .. } = &mut copy.backing {
            *first_page += (old.as_u64() - copy.start.as_u64()) / PAGE_SIZE as u64;
        }
        copy.start = VirtAddr::new(target);
        copy.end = VirtAddr::new(target + len);
        self.counts.ask(copy.asked() as i64);
        self.vmas.insert(target, copy);
        self.counts.grow(len / PAGE_SIZE as u64);
        self.join(target, target + len);
        Ok(VirtAddr::new(target))
    }

    /// Moves the mapping `start..end` and its pages to a place for
    /// `new_len` bytes, no fewer than it has, which `to` picks, and returns
    /// that place. With `leaves_old` a mapping like it stays, without pages.
    /// Nothing has moved after an error.
    fn move_range(
        &mut self,
        start: u64,
        end: u64,
        new_len: u64,
        to: Option<Placement>,
        leaves_old: bool,
    ) -> Result<VirtAddr, Errno> {
        debug_assert!(end - start <= new_len);
        let vma = self.vma_at(VirtAddr::new(start)).ok_or(Errno::EFAULT)?;
        if let (Backing::Object { object, .. }, true) = (&vma.backing, leaves_old) {
            if !object.grows() {
                return Err(Errno::EINVAL);
            }
        }
        let target = self.new_place(start, new_len, to)?;
        if !self.make_tables(start..end, target) {
            self.empty(target..target + (end - start));
            return Err(Errno::ENOMEM);
        }
        self.split_at(start);
        self.split_at(end);
        let mut moved = self.vmas.remove(&start).expect("split at the start");
        let root = self.root.table();
        let mut batch = Batch::new(Scope::User(&self.root));
        let mut table: Option<LeafTable> = None;
        let (from, to) = (VirtAddr::new(start), VirtAddr::new(end));
        // The two places have no page in common, so the walk does not come
        // across what it has moved.
        paging::entries(root, from, to, |place| {
            let virt = match &place {
                Place::Page(leaf) => leaf.virt,
                Place::Swapped(swapped) => swapped.virt,
            };
            let moved_to = VirtAddr::new(target + (virt.as_u64() - start));
            if !table.as_ref().is_some_and(|table| table.covers(moved_to)) {
                table = LeafTable::find(root, moved_to);
            }
            let table = table.as_mut().expect("made above");
            match place {
                Place::Page(leaf) => {
                    let flags = leaf.flags();
                    batch.page(virt);
                    let is_mapped = table.map(moved_to, leaf.unmap(), flags);
                    debug_assert!(is_mapped, "a page where nothing was mapped");
                }
                Place::Swapped(place) => table.place_swapped(moved_to, place.clear()),
            }
        });
        drop(batch);
        if leaves_old {
            let mut left = moved.clone();
            left.traits = left.traits.changed(Traits::NONE, Traits::LOCK);
            self.vmas.insert(start, left);
        } else {
            self.counts.ask(-(moved.asked() as i64));
            self.counts.shrink((end - start) / PAGE_SIZE as u64);
            self.note_free(start, end);
        }
        moved.start = VirtAddr::new(target);
        moved.end = VirtAddr::new(target + new_len);
        self.counts.ask(moved.asked() as i64);
        self.counts.grow(new_len / PAGE_SIZE as u64);
        self.vmas.insert(target, moved);
        self.join(target, target + new_len);
        Ok(VirtAddr::new(target))
    }

    /// Makes the tables that the pages of `range` need at `target`. `false` if
    /// there is no memory for all of them.
    fn make_tables(&self, range: Range<u64>, target: u64) -> bool {
        let mut at = range.start;
        while let Some(first) = paging::first_table(self.root.table(), at..range.end) {
            let first = first.as_u64();
            at = range.end.min((first / TABLE_SPAN + 1) * TABLE_SPAN);
            // A table's pages lie in two tables at most where they go.
            for page in [first, at - PAGE_SIZE as u64] {
                let moved_to = VirtAddr::new(target + (page - range.start));
                if LeafTable::make(&self.root, moved_to).is_err() {
                    return false;
                }
            }
            if at == range.end {
                break;
            }
        }
        true
    }

    /// `remap_file_pages`: has the shared mapping at `start` show `len` bytes
    /// of its object from `first_page` on there instead.
    pub fn show(&mut self, start: VirtAddr, len: usize, first_page: u64) -> Result<(), Errno> {
        let len = page_ceil(len as u64).ok_or(Errno::EINVAL)?;
        let end = start.as_u64().checked_add(len).ok_or(Errno::EINVAL)?;
        let vma = self.vma_at(start).ok_or(Errno::EINVAL)?;
        let Backing::Object { object, .. } = &vma.backing else {
            return Err(Errno::EINVAL);
        };
        let is_of_it = |vma: &Vma| {
            vma.sharing == Sharing::Shared
                && matches!(&vma.backing, Backing::Object { object: other, .. } if Arc::ptr_eq(object, other))
        };
        if !self.covers(start.as_u64(), end) || !self.overlapping(start.as_u64(), end).all(is_of_it)
        {
            return Err(Errno::EINVAL);
        }
        let backing = Backing::Object {
            object: object.clone(),
            first_page,
        };
        let (protection, name, traits) = (vma.protection, vma.name.clone(), vma.traits);
        self.map(
            Placement::Fixed(start),
            len as usize,
            protection,
            Sharing::Shared,
            backing,
            name,
        )?;
        self.give_traits(start.as_u64()..end, traits, Traits::NONE);
        Ok(())
    }

    /// The page of `addr`, if a mapping of `len` bytes may start there and
    /// they are free.
    fn free_at(&self, addr: VirtAddr, len: u64) -> Option<u64> {
        let start = checked_range(VirtAddr::new(page_floor(addr.as_u64())), len).ok()?;
        self.is_free(start, start + len).then_some(start)
    }

    /// Whether `start..end` is free and no stack above it needs it to stay
    /// so.
    fn is_free(&self, start: u64, end: u64) -> bool {
        let next = self.vmas.range(start..).next();
        !self.overlaps(start, end) && next.is_none_or(|(_, vma)| vma.needs_from() >= end)
    }

    fn overlaps(&self, start: u64, end: u64) -> bool {
        self.vmas
            .range(..end)
            .next_back()
            .is_some_and(|(_, vma)| vma.end.as_u64() > start)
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

    /// Makes one of every two mappings that meet in `start..=end` and go on
    /// in each other, which keeps their number down where a program changes
    /// a mapping piece by piece.
    fn join(&mut self, start: u64, end: u64) {
        let mut next = self.vmas.range(start..=end).next().map(|(&key, _)| key);
        while let Some(seam) = next {
            let after = (Bound::Excluded(seam), Bound::Included(end));
            next = (seam < end)
                .then(|| self.vmas.range(after).next().map(|(&key, _)| key))
                .flatten();
            let above = &self.vmas[&seam];
            let below = self.vmas.range(..seam).next_back().map(|(_, vma)| vma);
            if below.is_some_and(|below| below.end.as_u64() == seam && below.goes_on_in(above)) {
                let joined = above.end;
                self.vmas.remove(&seam);
                if let Some((_, below)) = self.vmas.range_mut(..seam).next_back() {
                    below.end = joined;
                }
            }
        }
    }

    fn remove_range(&mut self, start: u64, end: u64) {
        self.split_at(start);
        self.split_at(end);
        let starts: Vec<u64> = self.vmas.range(start..end).map(|(&key, _)| key).collect();
        if starts.is_empty() {
            return;
        }
        for key in starts {
            let vma = self.vmas.remove(&key).expect("listed mapping");
            self.counts.shrink(vma.pages());
            self.counts.ask(-(vma.asked() as i64));
            if matches!(vma.backing, Backing::Object { .. }) {
                self.remains.mappings.push(vma);
            }
        }
        self.empty(start..end);
        self.note_free(start, end);
    }

    /// Takes away all pages and tables of `range`, for as long as that is
    /// quick, and leaves it to the caller of [`AddressSpace::take_remains`]
    /// to free the rest.
    fn empty(&mut self, range: Range<u64>) {
        let mut gone = Resident::default();
        let mut batch = Batch::new(Scope::User(&self.root));
        let tables = &mut self.remains.tables;
        tables.take(self.root.table(), range.clone(), &mut |place| match place {
            Place::Page(leaf) => take_out(leaf, &mut batch, &mut gone),
            Place::Swapped(swapped) => swap_space::free(swapped.clear()),
        });
        if !tables.is_empty() {
            batch.everything(range);
        }
        drop(batch);
        self.counts.take(gone);
        self.free_some(TABLES_AT_ONCE);
    }

    /// Frees up to `tables` of the tables that are gone, with their pages.
    /// Whether more are left.
    fn free_some(&mut self, tables: usize) -> bool {
        let mut gone = Resident::default();
        let is_more = (0..tables).all(|_| self.remains.free_one(&self.root, &mut gone));
        self.counts.take(gone);
        is_more
    }

    /// What there is to free once the lock is let go of, for
    /// [`AddressSpace::went`] to hear of.
    pub fn take_remains(&mut self) -> Option<Remains> {
        let is_any = !self.remains.is_empty();
        is_any.then(|| core::mem::take(&mut self.remains))
    }

    /// Counts pages of what [`AddressSpace::take_remains`] gave that are free.
    pub fn went(&mut self, gone: Resident) {
        self.counts.take(gone);
    }

    /// Unmaps the pages from `start` to `end` whose frame `wanted` picks,
    /// and drops each frame once no CPU can reach it.
    fn unmap_where(&mut self, start: VirtAddr, end: VirtAddr, wanted: impl Fn(PhysAddr) -> bool) {
        let mut gone = Resident::default();
        let mut batch = Batch::new(Scope::User(&self.root));
        paging::leaves(self.root.table(), start, end, |leaf| {
            if wanted(leaf.frame()) {
                take_out(leaf, &mut batch, &mut gone);
            }
        });
        drop(batch);
        self.counts.take(gone);
    }

    /// Drops the entries of the pages from `start` to `end` that are in
    /// swap.
    fn forget_swapped(&mut self, start: VirtAddr, end: VirtAddr) {
        paging::entries(self.root.table(), start, end, |place| {
            if let Place::Swapped(swapped) = place {
                swap_space::free(swapped.clear());
            }
        });
    }
}

impl AddressSpace {
    /// Takes away every mapping, page and table but the root's, for
    /// [`AddressSpace::take_remains`]. No CPU translates through the root
    /// afterwards, so they go without a flush. Nothing maps anything here
    /// again.
    pub fn clear(&mut self) {
        if core::mem::replace(&mut self.is_clear, true) {
            return;
        }
        self.root.release();
        debug_assert_eq!(self.vmas().map(Vma::pages).sum::<u64>(), self.mapped());
        debug_assert_eq!(self.vmas().map(Vma::asked).sum::<u64>(), self.asked());
        let tables = &mut self.remains.tables;
        tables.take(self.root.table(), paging::USER_HALF, &mut |_| {
            unreachable!("the half ends where a table does")
        });
        self.remains.all = core::mem::take(&mut self.vmas);
        self.counts.clear();
        self.gaps = Gaps::new(self.layout.mmap_top);
    }
}

impl Drop for AddressSpace {
    fn drop(&mut self) {
        self.clear();
        while self.free_some(TABLES_AT_ONCE) {}
        debug_assert_eq!(self.resident(), Resident::default());
        debug_assert_eq!(self.root.tables(), 0, "tables that nobody freed");
        paging::free_user_root(self.root.table());
    }
}

/// Unmaps the page of `leaf`, whose frame goes with `batch`.
fn take_out(leaf: Leaf, batch: &mut Batch, gone: &mut Resident) {
    batch.page(leaf.virt);
    gone.count(leaf.frame());
    batch.release(leaf.unmap());
}

/// Leaves no user address mapped on this CPU.
pub fn deactivate() {
    tlb::deactivate();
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

pub(crate) fn page_ceil(addr: u64) -> Option<u64> {
    Some(addr.checked_add(PAGE_SIZE as u64 - 1)? & !(PAGE_SIZE as u64 - 1))
}
