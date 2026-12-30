use core::{
    arch::{asm, x86_64::__cpuid},
    sync::atomic::{AtomicBool, Ordering},
};

use super::{
    control::{read_cr4, write_cr4, CR4_PCIDE, CR4_PGE},
    cpu::{self, write_msr},
    X86_64,
};
use crate::{
    arch::contract::paging::{Entries, Paging, Reach},
    mm::{
        paging::{allocate_table, kernel_root, release_boot_tables, table, PageFlags},
        PhysAddr,
    },
};

const PRESENT: u64 = 1 << 0;
const WRITABLE: u64 = 1 << 1;
const USER: u64 = 1 << 2;
const WRITE_THROUGH: u64 = 1 << 3;
const CACHE_DISABLE: u64 = 1 << 4;
/// The CPU sets it on the first access through the entry.
const ACCESSED: u64 = 1 << 5;
/// A store went through the entry. The kernel never reads this bit, and
/// `leaf_entry` sets it ahead of any store, so it says nothing about a page.
const DIRTY: u64 = 1 << 6;
const HUGE: u64 = 1 << 7;
/// `IA32_PAT`: the kinds of caching that the two bits before choose among, a
/// byte for each. With the first bit alone it is write-combining, which no
/// CPU starts with.
const IA32_PAT: u32 = 0x277;
const MEMORY_TYPES: u64 = 0x0007_0406_0007_0106;
/// The translation holds under every tag and outlives a switch.
const GLOBAL: u64 = 1 << 8;
/// Marks a leaf the CPU sees as not present that still maps a frame: a
/// `PROT_NONE` page, which no access may reach, but whose frame the
/// kernel's own walks still find.
const NO_ACCESS: u64 = 1 << 9;
const NO_EXECUTE: u64 = 1 << 63;
const ADDRESS_MASK: u64 = 0x000f_ffff_ffff_f000;
const KERNEL_FIRST_SLOT: usize = 256;

const CPUID_PCID: u32 = 1 << 17;
/// In a value written to CR3: keep what the TLB holds under the new tag.
const CR3_KEEP: u64 = 1 << 63;

/// Whether the CPUs tag their TLB entries. Set before the second one starts.
static TAGGED: AtomicBool = AtomicBool::new(false);

pub(super) fn has_tags() -> bool {
    TAGGED.load(Ordering::Relaxed)
}

/// Says what the bits of an entry mean for the cache. Runs on each CPU,
/// before it meets an entry with [`PageFlags::COMBINE`].
pub(super) fn set_memory_types() {
    write_msr(IA32_PAT, MEMORY_TYPES);
}

impl Paging for X86_64 {
    fn table_entry(table: PhysAddr) -> u64 {
        table.as_u64() | PRESENT | WRITABLE | USER
    }

    fn leaf_entry(frame: PhysAddr, flags: PageFlags) -> u64 {
        if flags.contains(PageFlags::NO_ACCESS) {
            return frame.as_u64() | NO_ACCESS | NO_EXECUTE;
        }
        // The CPU sets the bits of use and of a store with a locked write of
        // its own at the first of each, unless they are there from the start.
        let mut entry = frame.as_u64() | PRESENT;
        if !flags.contains(PageFlags::UNUSED) {
            entry |= ACCESSED;
        }
        if flags.contains(PageFlags::WRITE) {
            entry |= WRITABLE | DIRTY;
        }
        if flags.contains(PageFlags::USER) {
            entry |= USER;
        } else if !flags.contains(PageFlags::PRIVATE) {
            entry |= GLOBAL;
        }
        if !flags.contains(PageFlags::EXECUTE) {
            entry |= NO_EXECUTE;
        }
        if flags.contains(PageFlags::DEVICE) {
            entry |= WRITE_THROUGH | CACHE_DISABLE;
        } else if flags.contains(PageFlags::COMBINE) {
            entry |= WRITE_THROUGH;
        }
        entry
    }

    fn is_present(entry: u64) -> bool {
        entry & (PRESENT | NO_ACCESS) != 0
    }

    fn is_table(entry: u64) -> bool {
        entry & HUGE == 0
    }

    fn entry_address(entry: u64) -> PhysAddr {
        PhysAddr::new(entry & ADDRESS_MASK)
    }

    fn active_kernel_root() -> PhysAddr {
        PhysAddr::new(read_cr3() & ADDRESS_MASK)
    }

    const FLUSH_BROADCASTS: bool = false;

    fn publish_entries() {}

    fn user_tags() -> usize {
        match has_tags() {
            true => 1 << 12,
            false => 1,
        }
    }

    /// `invlpg` drops a global translation, and one under the current tag.
    fn flush_pages(_entries: Entries, pages: &[u64], _reach: Reach) {
        for page in pages {
            unsafe { asm!("invlpg [{}]", in(reg) *page, options(nostack, preserves_flags)) };
        }
    }

    /// Loading CR3 drops what is under its tag. Global translations go with
    /// all others whenever they are turned on or off. They are off until
    /// `init_kernel_address_space`, and by then the heap has used addresses
    /// again: for the record of the last kernel.
    fn flush_all(entries: Entries, _reach: Reach) {
        match entries {
            Entries::User(_) => unsafe {
                asm!("mov cr3, {}", in(reg) read_cr3(), options(nostack, preserves_flags));
            },
            Entries::Kernel => {
                let cr4 = read_cr4();
                unsafe {
                    write_cr4(cr4 ^ CR4_PGE);
                    write_cr4(cr4);
                }
            }
        }
    }

    fn code_follows_writes() -> bool {
        true
    }

    fn sync_code(_code: &[u8]) {}

    fn init_kernel_address_space() {
        set_memory_types();
        let root = kernel_root();
        let entries = table(root);
        for entry in &entries[KERNEL_FIRST_SLOT..] {
            if !Self::is_present(entry.load(Ordering::Relaxed)) {
                let next = allocate_table().expect("no memory for kernel page tables");
                entry.store(Self::table_entry(next), Ordering::Relaxed);
            }
        }
        let mut identity = [0u64; KERNEL_FIRST_SLOT];
        for (kept, entry) in identity.iter_mut().zip(entries) {
            *kept = entry.swap(0, Ordering::Relaxed);
        }
        unsafe { asm!("mov cr3, {}", in(reg) root.as_u64(), options(nostack, preserves_flags)) };
        // The firmware may have left global translations on, and with them the
        // identity map in the TLB: turning them off drops it.
        let tags = if __cpuid(1).ecx & CPUID_PCID != 0 && !invlpg_leaves_some() {
            TAGGED.store(true, Ordering::Relaxed);
            CR4_PCIDE
        } else {
            0
        };
        let cr4 = read_cr4();
        unsafe {
            write_cr4(cr4 & !CR4_PGE);
            write_cr4(cr4 | CR4_PGE | tags);
        }
        for entry in identity {
            if Self::is_present(entry) {
                release_boot_tables(Self::entry_address(entry), 3);
            }
        }
    }

    fn leaf_flags(entry: u64) -> PageFlags {
        if entry & PRESENT == 0 {
            return PageFlags::READ | PageFlags::NO_ACCESS;
        }
        let mut flags = PageFlags::READ;
        if entry & WRITABLE != 0 {
            flags = flags | PageFlags::WRITE;
        }
        if entry & USER != 0 {
            flags = flags | PageFlags::USER;
        }
        if entry & NO_EXECUTE == 0 {
            flags = flags | PageFlags::EXECUTE;
        }
        if entry & CACHE_DISABLE != 0 {
            flags = flags | PageFlags::DEVICE;
        } else if entry & WRITE_THROUGH != 0 {
            flags = flags | PageFlags::COMBINE;
        }
        flags
    }

    fn is_young(entry: u64) -> bool {
        entry & ACCESSED != 0
    }

    fn old(entry: u64) -> u64 {
        entry & !ACCESSED
    }

    fn young(entry: u64) -> u64 {
        entry | ACCESSED
    }

    fn init_user_root(root: PhysAddr) {
        let kernel = &table(kernel_root())[KERNEL_FIRST_SLOT..];
        for (entry, shared) in table(root)[KERNEL_FIRST_SLOT..].iter().zip(kernel) {
            entry.store(shared.load(Ordering::Relaxed), Ordering::Relaxed);
        }
    }

    fn switch_user_root(root: Option<PhysAddr>, tag: u16, keep: bool) {
        let mut value = root.unwrap_or_else(kernel_root).as_u64() | u64::from(tag);
        if keep {
            value |= CR3_KEEP;
        }
        unsafe { asm!("mov cr3, {}", in(reg) value, options(nostack, preserves_flags)) };
    }
}

/// Whether `invlpg` may leave the translation of a kernel page while there are
/// tags. The firmware's microcode is the one that runs, as the kernel loads
/// none.
fn invlpg_leaves_some() -> bool {
    let Some(least) = cpu::identity().microcode_for_invlpg() else {
        return false;
    };
    let is_old = cpu::microcode() < least;
    if is_old {
        crate::log!(
            Notice,
            "Incomplete global flushes, so address spaces have no tags; newer microcode has the fix"
        );
    }
    is_old
}

fn read_cr3() -> u64 {
    let value: u64;
    unsafe { asm!("mov {}, cr3", out(reg) value, options(nomem, nostack, preserves_flags)) };
    value
}
