use core::{
    arch::asm,
    sync::atomic::{AtomicU64, Ordering},
};

use super::Aarch64;
use crate::{
    arch::contract::paging::Paging,
    mm::{
        paging::{allocate_table, release_boot_tables, PageFlags},
        PhysAddr, VirtAddr,
    },
};

const VALID: u64 = 1 << 0;
const TABLE_OR_PAGE: u64 = 1 << 1;
const ATTR_INDEX_NORMAL: u64 = 0 << 2;
const ATTR_INDEX_DEVICE: u64 = 1 << 2;
const AP_EL0: u64 = 1 << 6;
const AP_READ_ONLY: u64 = 1 << 7;
const SH_INNER: u64 = 0b11 << 8;
const ACCESS_FLAG: u64 = 1 << 10;
const NOT_GLOBAL: u64 = 1 << 11;
const PXN: u64 = 1 << 53;
const UXN: u64 = 1 << 54;
const ADDRESS_MASK: u64 = 0x0000_ffff_ffff_f000;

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

    fn flush_all() {
        unsafe {
            asm!(
                "dsb ishst",
                "tlbi vmalle1is",
                "dsb ish",
                "isb",
                options(nostack, preserves_flags)
            )
        };
    }

    fn flush_page(virt: VirtAddr) {
        unsafe {
            asm!(
                "dsb ishst",
                "tlbi vaae1is, {}",
                "dsb ish",
                "isb",
                in(reg) (virt.as_u64() >> 12) & ((1 << 44) - 1),
                options(nostack, preserves_flags)
            );
        }
    }

    fn init_kernel_address_space() {
        let empty = allocate_table().expect("no memory for the empty user table");
        EMPTY_USER_ROOT.store(empty.as_u64(), Ordering::Relaxed);
        let identity: u64;
        unsafe {
            asm!("mrs {}, ttbr0_el1", out(reg) identity, options(nomem, nostack, preserves_flags))
        };
        unsafe {
            asm!(
                "msr ttbr0_el1, {}",
                "isb",
                "tlbi vmalle1is",
                "dsb ish",
                "isb",
                in(reg) empty.as_u64(),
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
        if entry & ATTR_INDEX_DEVICE != 0 {
            flags = flags | PageFlags::DEVICE;
        }
        flags
    }

    fn init_user_root(_root: PhysAddr) {}

    /// Every user entry is non-global under ASID 0, so dropping that ASID's
    /// entries forgets the previous address space and keeps the kernel's.
    fn switch_user_root(root: Option<PhysAddr>) {
        let root = root.map_or(EMPTY_USER_ROOT.load(Ordering::Relaxed), PhysAddr::as_u64);
        unsafe {
            asm!(
                "dsb ishst",
                "msr ttbr0_el1, {}",
                "isb",
                "tlbi aside1, xzr",
                "dsb nsh",
                "isb",
                in(reg) root,
                options(nostack, preserves_flags)
            );
        }
    }
}
