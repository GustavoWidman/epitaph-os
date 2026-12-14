use core::arch::asm;

use super::X86_64;
use crate::{
    arch::contract::paging::Paging,
    mm::{
        paging::{allocate_table, kernel_root, release_boot_tables, table, PageFlags},
        PhysAddr, VirtAddr,
    },
};

const PRESENT: u64 = 1 << 0;
const WRITABLE: u64 = 1 << 1;
const USER: u64 = 1 << 2;
const WRITE_THROUGH: u64 = 1 << 3;
const CACHE_DISABLE: u64 = 1 << 4;
const HUGE: u64 = 1 << 7;
/// Marks a leaf the CPU sees as not present that still maps a frame: a
/// `PROT_NONE` page, which no access may reach, but whose frame the
/// kernel's own walks still find.
const NO_ACCESS: u64 = 1 << 9;
const NO_EXECUTE: u64 = 1 << 63;
const ADDRESS_MASK: u64 = 0x000f_ffff_ffff_f000;
const KERNEL_FIRST_SLOT: usize = 256;

impl Paging for X86_64 {
    fn table_entry(table: PhysAddr) -> u64 {
        table.as_u64() | PRESENT | WRITABLE | USER
    }

    fn leaf_entry(frame: PhysAddr, flags: PageFlags) -> u64 {
        if flags.contains(PageFlags::NO_ACCESS) {
            return frame.as_u64() | NO_ACCESS | NO_EXECUTE;
        }
        let mut entry = frame.as_u64() | PRESENT;
        if flags.contains(PageFlags::WRITE) {
            entry |= WRITABLE;
        }
        if flags.contains(PageFlags::USER) {
            entry |= USER;
        }
        if !flags.contains(PageFlags::EXECUTE) {
            entry |= NO_EXECUTE;
        }
        if flags.contains(PageFlags::DEVICE) {
            entry |= WRITE_THROUGH | CACHE_DISABLE;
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

    fn flush_page(virt: VirtAddr) {
        unsafe { asm!("invlpg [{}]", in(reg) virt.as_u64(), options(nostack, preserves_flags)) };
    }

    /// No entry is global, so reloading CR3 drops them all.
    fn flush_all() {
        let root = read_cr3();
        unsafe { asm!("mov cr3, {}", in(reg) root, options(nostack, preserves_flags)) };
    }

    fn init_kernel_address_space() {
        let root = kernel_root();
        let entries = table(root);
        for entry in &mut entries[KERNEL_FIRST_SLOT..] {
            if !Self::is_present(*entry) {
                let next = allocate_table().expect("no memory for kernel page tables");
                *entry = Self::table_entry(next);
            }
        }
        let mut identity = [0u64; KERNEL_FIRST_SLOT];
        identity.copy_from_slice(&entries[..KERNEL_FIRST_SLOT]);
        entries[..KERNEL_FIRST_SLOT].fill(0);
        unsafe { asm!("mov cr3, {}", in(reg) root.as_u64(), options(nostack, preserves_flags)) };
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
        }
        flags
    }

    fn init_user_root(root: PhysAddr) {
        table(root)[KERNEL_FIRST_SLOT..]
            .copy_from_slice(&table(kernel_root())[KERNEL_FIRST_SLOT..]);
    }

    fn switch_user_root(root: Option<PhysAddr>) {
        let root = root.unwrap_or_else(kernel_root);
        unsafe { asm!("mov cr3, {}", in(reg) root.as_u64(), options(nostack, preserves_flags)) };
    }
}

fn read_cr3() -> u64 {
    let value: u64;
    unsafe { asm!("mov {}, cr3", out(reg) value, options(nomem, nostack, preserves_flags)) };
    value
}
