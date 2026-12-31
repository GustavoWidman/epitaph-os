//! What of an address space is in memory, for the files in `/proc/<pid>`
//! and for picking what to end when memory runs out.

use core::{
    ops::{AddAssign, SubAssign},
    sync::atomic::{AtomicI64, Ordering},
};

use cgroup::memory::Kind;

use super::{
    object::{is_guard, zero_page},
    AddressSpace, Backing, Outcome, Traits, Vma,
};
use crate::{
    cgroup::memory,
    mm::{frame, paging, promise, PhysAddr, VirtAddr, PAGE_SIZE},
};

/// How many pages are in memory, by what they hold.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Resident {
    pub anonymous: u64,
    pub file: u64,
    /// Shared memory, and files that are only in memory.
    pub shared: u64,
}

impl Resident {
    pub fn total(&self) -> u64 {
        self.anonymous + self.file + self.shared
    }

    #[inline]
    fn each(&self) -> [u64; 3] {
        [self.anonymous, self.file, self.shared]
    }

    /// Counts the page at `frame`, which is mapped or goes out of a mapping.
    /// What it holds stays the same for as long as it is mapped.
    #[inline]
    pub(super) fn count(&mut self, frame: PhysAddr) {
        if is_memory(frame) {
            *match memory::kind_of(frame) {
                Some(Kind::Private) => &mut self.anonymous,
                Some(Kind::Shared) => &mut self.shared,
                _ => &mut self.file,
            } += 1;
        }
    }
}

impl AddAssign for Resident {
    fn add_assign(&mut self, other: Resident) {
        self.anonymous += other.anonymous;
        self.file += other.file;
        self.shared += other.shared;
    }
}

impl SubAssign for Resident {
    fn sub_assign(&mut self, other: Resident) {
        self.anonymous -= other.anonymous;
        self.file -= other.file;
        self.shared -= other.shared;
    }
}

/// The pages that the faults of one CPU brought, less those they took, while
/// they shared the address space. Only that CPU adds to it, with interrupts
/// masked. Whoever takes the address space alone counts it, and so does
/// whoever drops it.
#[derive(Default)]
pub struct Faulted {
    anonymous: AtomicI64,
    file: AtomicI64,
    shared: AtomicI64,
}

impl Faulted {
    #[inline]
    fn each(&self) -> [&AtomicI64; 3] {
        [&self.anonymous, &self.file, &self.shared]
    }

    /// Counts what a fault of the calling CPU did. Whether it has so many
    /// pages to count by now that the most there ever were may be higher than
    /// [`Counts`] knows.
    #[inline]
    pub fn add(&self, outcome: &Outcome) -> bool {
        let (come, gone) = (outcome.come.each(), outcome.gone.each());
        for ((count, come), gone) in self.each().into_iter().zip(come).zip(gone) {
            if come != gone {
                let pages = count.load(Ordering::Relaxed) + come as i64 - gone as i64;
                count.store(pages, Ordering::Relaxed);
            }
        }
        let is_many = |count: &AtomicI64| count.load(Ordering::Relaxed) >= MANY;
        outcome.come.total() > 0 && self.each().into_iter().any(is_many)
    }
}

/// How many pages the faults of a CPU may bring before they have to be
/// counted ahead of those that go.
const MANY: i64 = 256;

/// The size of an address space, which everything that changes it keeps up
/// to date, but for what is still in a [`Faulted`].
#[derive(Default)]
pub(super) struct Counts {
    /// The pages that mappings cover, and the most they ever did.
    mapped: u64,
    most_mapped: u64,
    /// Those of them that count in what programs asked for.
    asked: u64,
    resident: Resident,
    /// The most pages that were in memory when some of them went.
    most_resident: u64,
}

impl Counts {
    /// Those of an address space without its mappings, which had this many
    /// pages mapped and in memory at most.
    pub fn arrived([most_mapped, most_resident]: [u64; 2]) -> Self {
        Self {
            most_mapped,
            most_resident,
            ..Self::default()
        }
    }

    pub fn grow(&mut self, pages: u64) {
        self.mapped += pages;
        self.most_mapped = self.most_mapped.max(self.mapped);
    }

    pub fn shrink(&mut self, pages: u64) {
        self.mapped -= pages;
    }

    /// Counts `pages` more that the program asked for, fewer if negative,
    /// here and in what all programs asked for.
    pub fn ask(&mut self, pages: i64) {
        if pages != 0 {
            self.asked = self.asked.wrapping_add_signed(pages);
            promise::ask(pages);
        }
    }

    pub fn bring(&mut self, pages: Resident) {
        self.resident += pages;
    }

    /// Adds what the faults of one CPU left to count.
    #[inline]
    pub fn settle(&mut self, faulted: &Faulted) {
        let Resident {
            anonymous,
            file,
            shared,
        } = &mut self.resident;
        for (count, faulted) in [anonymous, file, shared].into_iter().zip(faulted.each()) {
            let pages = faulted.load(Ordering::Relaxed);
            if pages != 0 {
                *count = count.wrapping_add_signed(pages);
                faulted.store(0, Ordering::Relaxed);
            }
        }
    }

    /// Forgets what mappings covered, all of which are gone. Their pages stay
    /// counted until they are free.
    pub fn clear(&mut self) {
        self.ask(-(self.asked as i64));
        *self = Self {
            resident: self.resident,
            ..Self::default()
        };
    }

    pub fn take(&mut self, pages: Resident) {
        self.most_resident = self.most_resident.max(self.resident.total());
        self.resident -= pages;
    }
}

/// Pages in memory that mappings map. A page that nobody else has is
/// private, and the others are shared.
#[derive(Clone, Copy, Debug, Default)]
pub struct Usage {
    pub shared_clean: u64,
    pub shared_dirty: u64,
    pub private_clean: u64,
    pub private_dirty: u64,
    pub anonymous: Share,
    pub file: Share,
    /// Shared memory, and files that are only in memory.
    pub shared: Share,
    pub dirty: Share,
    /// What `mlock` keeps in memory.
    pub locked: Share,
    /// Pages in swap, and the bytes they come to when each is divided among
    /// the entries that name it.
    pub swap: u64,
    pub swap_pss: u64,
    /// How many mappings have the page that the most have.
    pub most_mappings: u64,
}

/// Pages, and what they come to when each is divided among the mappings
/// that have it.
#[derive(Clone, Copy, Debug, Default)]
pub struct Share {
    pub pages: u64,
    /// In bytes, times `PART`.
    parts: u64,
}

/// The fraction of a byte that [`Share`] counts in.
const PART: u64 = 1 << 12;

impl Share {
    pub fn kib(&self) -> u64 {
        self.parts / PART / 1024
    }

    fn add(&mut self, mappings: u64) {
        self.pages += 1;
        self.parts += PAGE_SIZE as u64 * PART / mappings;
    }
}

impl AddAssign for Share {
    fn add_assign(&mut self, other: Share) {
        self.pages += other.pages;
        self.parts += other.parts;
    }
}

impl AddAssign for Usage {
    fn add_assign(&mut self, other: Usage) {
        self.shared_clean += other.shared_clean;
        self.shared_dirty += other.shared_dirty;
        self.private_clean += other.private_clean;
        self.private_dirty += other.private_dirty;
        self.anonymous += other.anonymous;
        self.file += other.file;
        self.shared += other.shared;
        self.dirty += other.dirty;
        self.locked += other.locked;
        self.swap += other.swap;
        self.swap_pss += other.swap_pss;
        self.most_mappings = self.most_mappings.max(other.most_mappings);
    }
}

impl Usage {
    /// Every page.
    pub fn resident(&self) -> Share {
        let mut all = self.anonymous;
        all += self.file;
        all += self.shared;
        all
    }
}

impl AddressSpace {
    /// How many of the pages are in memory, whoever else has them.
    pub fn resident(&self) -> Resident {
        self.counts.resident
    }

    /// The most pages there ever were in memory.
    pub fn most_resident(&self) -> u64 {
        let counts = &self.counts;
        counts.most_resident.max(counts.resident.total())
    }

    /// The pages that mappings cover.
    pub fn mapped(&self) -> u64 {
        self.counts.mapped
    }

    /// The most pages that mappings ever covered.
    pub fn most_mapped(&self) -> u64 {
        self.counts.most_mapped
    }

    /// The pages that count in what programs asked for: the sum of
    /// [`Vma::asked`].
    pub fn asked(&self) -> u64 {
        self.counts.asked
    }

    /// The pages of private memory that the program may change, but for the
    /// stack, which is what `RLIMIT_DATA` is about.
    pub fn data(&self) -> u64 {
        let data = self.vmas().filter(|vma| vma.is_data());
        data.map(Vma::pages).sum()
    }

    /// How many pages the tables take that translate user addresses.
    pub fn table_pages(&self) -> u64 {
        1 + self.root().tables()
    }

    /// What of `vma`, one of the mappings here, is in memory.
    pub fn usage(&self, vma: &Vma) -> Usage {
        let mut usage = Usage::default();
        paging::leaves(self.root().table(), vma.start, vma.end, |leaf| {
            let frame = leaf.frame();
            if !is_memory(frame) {
                return;
            }
            let kind = memory::kind_of(frame);
            let mappings = mappings(frame, kind);
            usage.most_mappings = usage.most_mappings.max(mappings);
            let dirty = match (&vma.backing, kind) {
                (_, Some(Kind::Private | Kind::Shared)) => true,
                (_, None) | (Backing::Anonymous, _) => false,
                (Backing::Object { object, first_page }, _) => {
                    let page = (leaf.virt.as_u64() - vma.start.as_u64()) / PAGE_SIZE as u64;
                    object.tracks_writes() && object.page_writable(first_page + page)
                }
            };
            *match (mappings > 1, dirty) {
                (true, false) => &mut usage.shared_clean,
                (true, true) => &mut usage.shared_dirty,
                (false, false) => &mut usage.private_clean,
                (false, true) => &mut usage.private_dirty,
            } += 1;
            match kind {
                Some(Kind::Private) => usage.anonymous.add(mappings),
                Some(Kind::Shared) => usage.shared.add(mappings),
                _ => usage.file.add(mappings),
            }
            if dirty {
                usage.dirty.add(mappings);
            }
            if vma.traits.contains(Traits::LOCKED) {
                usage.locked.add(mappings);
            }
        });
        (usage.swap, usage.swap_pss) = self.swapped_in(vma);
        usage
    }
}

/// The entries of `/proc/<pid>/pagemap`: the frame in the lowest 55 bits,
/// and these.
mod page_map {
    /// No other mapping has the page.
    pub const EXCLUSIVE: u64 = 1 << 56;
    /// Not to be touched, as `MADV_GUARD_INSTALL` says. Such a page is also
    /// told as swapped out.
    pub const GUARD: u64 = 1 << 58;
    /// Of a file or shared memory.
    pub const FILE: u64 = 1 << 61;
    pub const SWAPPED: u64 = 1 << 62;
    pub const PRESENT: u64 = 1 << 63;
}

impl AddressSpace {
    /// Fills `entries` with what `/proc/<pid>/pagemap` says of the pages from
    /// `start` on, with the frames they are in if `shows_frames`.
    pub fn page_map(&self, start: VirtAddr, shows_frames: bool, entries: &mut [u64]) {
        entries.fill(0);
        let end = VirtAddr::new(start.as_u64() + (entries.len() * PAGE_SIZE) as u64);
        paging::entries(self.root().table(), start, end, |place| {
            let leaf = match place {
                paging::Entry::Page(leaf) => leaf,
                paging::Entry::Swapped(swapped) => {
                    let index = (swapped.virt.as_u64() - start.as_u64()) / PAGE_SIZE as u64;
                    entries[index as usize] = swapped_entry(swapped.entry, shows_frames);
                    return;
                }
            };
            // A translator is no part of its program.
            if self.layout().is_of_translator(leaf.virt.as_u64()) {
                return;
            }
            let frame = leaf.frame();
            let mut entry = page_map::PRESENT;
            if is_guard(frame) {
                entry = page_map::GUARD | page_map::SWAPPED;
            } else if shows_frames {
                entry |= frame.as_u64() / PAGE_SIZE as u64;
            }
            if let (true, Some(kind)) = (is_memory(frame), memory::kind_of(frame)) {
                if kind != Kind::Private {
                    entry |= page_map::FILE;
                }
                if mappings(frame, Some(kind)) == 1 {
                    entry |= page_map::EXCLUSIVE;
                }
            }
            let index = (leaf.virt.as_u64() - start.as_u64()) / PAGE_SIZE as u64;
            entries[index as usize] = entry;
        });
    }
}

/// What `/proc/<pid>/pagemap` says of a page in swap at `entry`: its area
/// in the lowest 5 bits and its slot above them, as Linux has them, for who
/// may see where pages are. Like Linux, it says nothing of how many map it.
fn swapped_entry(entry: ::swap::Entry, shows_where: bool) -> u64 {
    let place = (entry.area() as u64) | (u64::from(entry.slot()) << 5);
    let place = if shows_where { place } else { 0 };
    page_map::SWAPPED | place
}

/// How many mappings have the page of memory in `frame`. Who reads it for a
/// pipe has none.
fn mappings(frame: PhysAddr, kind: Option<Kind>) -> u64 {
    let page = frame::page_info(frame);
    let owners = u64::from(page.refcount().saturating_sub(page.lends()));
    // One owner of a page of an object is the object.
    let mappings = match kind {
        Some(Kind::Private) => owners,
        _ => owners.saturating_sub(1),
    };
    mappings.max(1)
}

/// Whether a mapped frame is memory that the mapping takes up, and not one
/// that stands for a page which has none.
pub(super) fn is_memory(frame: PhysAddr) -> bool {
    frame != zero_page() && !is_guard(frame)
}
