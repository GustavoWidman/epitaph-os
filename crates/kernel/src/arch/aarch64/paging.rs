use core::{
    arch::asm,
    sync::atomic::{AtomicU64, Ordering},
};

use super::Aarch64;
use crate::{
    arch::contract::paging::{Entries, Paging, Reach},
    mm::{
        paging::{allocate_table, release_boot_tables, PageFlags},
        PhysAddr,
    },
};

const VALID: u64 = 1 << 0;
const TABLE_OR_PAGE: u64 = 1 << 1;
const ATTR_INDEX_NORMAL: u64 = 0 << 2;
const ATTR_INDEX_DEVICE: u64 = 1 << 2;
const ATTR_INDEX_UNCACHED: u64 = 2 << 2;
const ATTR_INDEX: u64 = 0b111 << 2;
const AP_EL0: u64 = 1 << 6;
const AP_READ_ONLY: u64 = 1 << 7;
const SH_INNER: u64 = 0b11 << 8;
const ACCESS_FLAG: u64 = 1 << 10;
const NOT_GLOBAL: u64 = 1 << 11;
const PXN: u64 = 1 << 53;
const UXN: u64 = 1 << 54;
const ADDRESS_MASK: u64 = 0x0000_ffff_ffff_f000;

/// `CTR_EL0.DIC` and `CTR_EL0.IDC`: the instruction caches see every store,
/// and the data caches need no cleaning for them.
const CTR_DIC: u64 = 1 << 29;
const CTR_IDC: u64 = 1 << 28;
/// `CTR_EL0.L1Ip` for instruction caches that find a line by its physical
/// address, whatever address it was read through.
const CTR_PHYSICAL: u64 = 0b11 << 14;

/// `TCR_EL1.AS`: `TTBR0_EL1` holds a tag of 16 bits and not 8.
const TCR_WIDE_TAGS: u64 = 1 << 36;
/// `TCR_EL1.HA`: the CPU sets the access flag of an entry itself, rather
/// than fault on an entry without it.
const TCR_HARDWARE_ACCESS: u64 = 1 << 39;
/// `TCR_EL1.TBI0`: an address of a program means the same whatever its top byte
/// is, so a program may keep something there.
const TCR_IGNORES_TOP: u64 = 1 << 37;
/// Where a tag goes in `TTBR0_EL1` and in what a TLB instruction takes.
const TAG_SHIFT: u64 = 48;

/// `CTR_EL0`, which describes the caches. A hypervisor may trap reads of the
/// register. Until it is read, this stands for caches that need everything
/// done, in steps of four bytes.
static CTR: AtomicU64 = AtomicU64::new(0);

/// The table `TTBR0_EL1` holds while no user address space is active.
static EMPTY_USER_ROOT: AtomicU64 = AtomicU64::new(0);

impl Paging for Aarch64 {
    fn table_entry(table: PhysAddr) -> u64 {
        table.as_u64() | VALID | TABLE_OR_PAGE
    }

    fn leaf_entry(frame: PhysAddr, flags: PageFlags) -> u64 {
        let mut entry = frame.as_u64() | VALID | TABLE_OR_PAGE | ACCESS_FLAG;
        entry |= if flags.contains(PageFlags::DEVICE) {
            ATTR_INDEX_DEVICE
        } else if flags.contains(PageFlags::COMBINE) {
            ATTR_INDEX_UNCACHED
        } else {
            ATTR_INDEX_NORMAL | SH_INNER
        };
        if !flags.contains(PageFlags::WRITE) {
            entry |= AP_READ_ONLY;
        }
        if flags.contains(PageFlags::USER) {
            entry |= AP_EL0 | NOT_GLOBAL | PXN;
            if !flags.contains(PageFlags::EXECUTE) {
                entry |= UXN;
            }
        } else if flags.contains(PageFlags::NO_ACCESS) {
            entry |= NOT_GLOBAL | PXN | UXN;
        } else {
            entry |= UXN;
            if !flags.contains(PageFlags::EXECUTE) {
                entry |= PXN;
            }
            if flags.contains(PageFlags::PRIVATE) {
                entry |= NOT_GLOBAL;
            }
        }
        entry
    }

    fn is_present(entry: u64) -> bool {
        entry & VALID != 0
    }

    fn is_table(entry: u64) -> bool {
        entry & TABLE_OR_PAGE != 0
    }

    fn entry_address(entry: u64) -> PhysAddr {
        PhysAddr::new(entry & ADDRESS_MASK)
    }

    fn active_kernel_root() -> PhysAddr {
        let ttbr1: u64;
        unsafe {
            asm!("mrs {}, ttbr1_el1", out(reg) ttbr1, options(nomem, nostack, preserves_flags))
        };
        PhysAddr::new(ttbr1 & ADDRESS_MASK)
    }

    const FLUSH_BROADCASTS: bool = true;

    fn publish_entries() {
        unsafe { asm!("dsb ishst", "isb", options(nostack, preserves_flags)) };
    }

    fn user_tags() -> usize {
        match read_tcr() & TCR_WIDE_TAGS {
            0 => 1 << 8,
            _ => 1 << 16,
        }
    }

    /// Only last-level entries ever change while a CPU may walk their table,
    /// so the tables above them stay cached.
    fn flush_pages(entries: Entries, pages: &[u64], reach: Reach) {
        let tag = match entries {
            Entries::Kernel => 0,
            Entries::User(tag) => u64::from(tag) << TAG_SHIFT,
        };
        before_flush(reach);
        for page in pages {
            let page = tag | (page >> 12) & ((1 << 44) - 1);
            // SAFETY: dropping a translation is always sound.
            unsafe {
                match (entries, reach) {
                    (Entries::Kernel, _) => {
                        asm!("tlbi vaale1is, {}", in(reg) page, options(nostack, preserves_flags));
                    }
                    (Entries::User(_), Reach::EveryCpu) => {
                        asm!("tlbi vale1is, {}", in(reg) page, options(nostack, preserves_flags));
                    }
                    (Entries::User(_), Reach::ThisCpu) => {
                        asm!("tlbi vale1, {}", in(reg) page, options(nostack, preserves_flags));
                    }
                }
            }
        }
        after_flush(reach);
    }

    fn flush_all(entries: Entries, reach: Reach) {
        before_flush(reach);
        // SAFETY: dropping translations is always sound.
        unsafe {
            match (entries, reach) {
                (Entries::Kernel, _) => {
                    asm!("tlbi vmalle1is", options(nostack, preserves_flags));
                }
                (Entries::User(tag), Reach::EveryCpu) => asm!(
                    "tlbi aside1is, {}",
                    in(reg) u64::from(tag) << TAG_SHIFT,
                    options(nostack, preserves_flags)
                ),
                (Entries::User(tag), Reach::ThisCpu) => asm!(
                    "tlbi aside1, {}",
                    in(reg) u64::from(tag) << TAG_SHIFT,
                    options(nostack, preserves_flags)
                ),
            }
        }
        after_flush(reach);
    }

    fn code_follows_writes() -> bool {
        CTR.load(Ordering::Relaxed) & (CTR_DIC | CTR_IDC) == CTR_DIC | CTR_IDC
    }

    fn sync_code(code: &[u8]) {
        let ctr = CTR.load(Ordering::Relaxed);
        let range = code.as_ptr_range();
        let lines = |log2_words: u64| {
            let line = 4usize << log2_words;
            (range.start.addr() & !(line - 1)..range.end.addr()).step_by(line)
        };
        // SAFETY: cache maintenance on memory that `code` borrows.
        unsafe {
            if ctr & CTR_IDC == 0 {
                for line in lines(ctr >> 16 & 0xf) {
                    asm!("dc cvau, {}", in(reg) line, options(nostack, preserves_flags));
                }
            }
            asm!("dsb ish", options(nostack, preserves_flags));
            if ctr & CTR_DIC != 0 {
                // They have seen it.
            } else if ctr & CTR_PHYSICAL == CTR_PHYSICAL {
                for line in lines(ctr & 0xf) {
                    asm!("ic ivau, {}", in(reg) line, options(nostack, preserves_flags));
                }
            } else {
                // The program's address may lead to another line.
                asm!("ic ialluis", options(nostack, preserves_flags));
            }
            asm!("dsb ish", "isb", options(nostack, preserves_flags));
        }
    }

    fn init_kernel_address_space() {
        let ctr: u64;
        // SAFETY: the register only describes the caches.
        unsafe { asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack, preserves_flags)) };
        CTR.store(ctr, Ordering::Relaxed);
        let empty = allocate_table().expect("no memory for the empty user table");
        EMPTY_USER_ROOT.store(empty.as_u64(), Ordering::Relaxed);
        let identity: u64;
        unsafe {
            asm!("mrs {}, ttbr0_el1", out(reg) identity, options(nomem, nostack, preserves_flags))
        };
        let features: u64;
        unsafe {
            asm!(
                "mrs {}, id_aa64mmfr0_el1",
                out(reg) features,
                options(nomem, nostack, preserves_flags)
            )
        };
        let wide_tags = if (features >> 4) & 0xf == 2 {
            TCR_WIDE_TAGS
        } else {
            0
        };
        let more_features: u64;
        // SAFETY: the register only describes the CPU.
        unsafe {
            asm!(
                "mrs {}, id_aa64mmfr1_el1",
                out(reg) more_features,
                options(nomem, nostack, preserves_flags)
            )
        };
        // `HAFDBS`, of which a CPU has as many as the boot CPU.
        let hardware_access = match more_features & 0xf {
            0 => 0,
            _ => TCR_HARDWARE_ACCESS,
        };
        unsafe {
            asm!(
                "msr ttbr0_el1, {}",
                "msr tcr_el1, {}",
                "isb",
                "tlbi vmalle1is",
                "dsb ish",
                "isb",
                in(reg) empty.as_u64(),
                in(reg) read_tcr() | wide_tags | hardware_access | TCR_IGNORES_TOP,
                options(nostack, preserves_flags)
            );
        }
        release_boot_tables(PhysAddr::new(identity & ADDRESS_MASK), 4);
    }

    fn leaf_flags(entry: u64) -> PageFlags {
        let mut flags = PageFlags::READ;
        if entry & AP_READ_ONLY == 0 {
            flags = flags | PageFlags::WRITE;
        }
        let user = entry & AP_EL0 != 0;
        if user {
            flags = flags | PageFlags::USER;
        } else if entry & NOT_GLOBAL != 0 {
            return flags | PageFlags::NO_ACCESS;
        }
        if entry & (if user { UXN } else { PXN }) == 0 {
            flags = flags | PageFlags::EXECUTE;
        }
        match entry & ATTR_INDEX {
            ATTR_INDEX_DEVICE => flags = flags | PageFlags::DEVICE,
            ATTR_INDEX_UNCACHED => flags = flags | PageFlags::COMBINE,
            _ => {}
        }
        flags
    }

    fn is_young(entry: u64) -> bool {
        entry & ACCESS_FLAG != 0
    }

    /// An access through the entry then faults, and the fault sets the flag
    /// again, unless the CPU does it itself (`TCR_EL1.HA`).
    fn old(entry: u64) -> u64 {
        entry & !ACCESS_FLAG
    }

    fn young(entry: u64) -> u64 {
        entry | ACCESS_FLAG
    }

    fn init_user_root(_root: PhysAddr) {}

    /// The flush comes after the switch, so that nothing walks the previous
    /// root under the same tag once the tag is clean.
    fn switch_user_root(root: Option<PhysAddr>, tag: u16, keep: bool) {
        let root = root.map_or(EMPTY_USER_ROOT.load(Ordering::Relaxed), PhysAddr::as_u64);
        unsafe {
            asm!(
                "dsb ishst",
                "msr ttbr0_el1, {}",
                "isb",
                in(reg) root | u64::from(tag) << TAG_SHIFT,
                options(nostack, preserves_flags)
            );
        }
        if !keep {
            Self::flush_all(Entries::User(tag), Reach::ThisCpu);
        }
    }
}

/// Lets the table walkers the flush is for see the entries written so far.
fn before_flush(reach: Reach) {
    unsafe {
        match reach {
            Reach::ThisCpu => asm!("dsb nshst", options(nostack, preserves_flags)),
            Reach::EveryCpu => asm!("dsb ishst", options(nostack, preserves_flags)),
        }
    }
}

/// Waits until no CPU the flush is for uses what it dropped.
fn after_flush(reach: Reach) {
    unsafe {
        match reach {
            Reach::ThisCpu => asm!("dsb nsh", "isb", options(nostack, preserves_flags)),
            Reach::EveryCpu => asm!("dsb ish", "isb", options(nostack, preserves_flags)),
        }
    }
}

fn read_tcr() -> u64 {
    let value: u64;
    unsafe { asm!("mrs {}, tcr_el1", out(reg) value, options(nomem, nostack, preserves_flags)) };
    value
}
