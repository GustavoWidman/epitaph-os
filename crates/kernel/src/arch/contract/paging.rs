use crate::mm::{paging::PageFlags, PhysAddr, VirtAddr};

/// The per-architecture page-table entry encoding. Both architectures use
/// four levels of 512 eight-byte entries over 4 KiB pages, so the walker in
/// `mm::paging` is shared and only the bits differ.
pub trait Paging {
    fn table_entry(table: PhysAddr) -> u64;
    fn leaf_entry(frame: PhysAddr, flags: PageFlags) -> u64;
    fn is_present(entry: u64) -> bool;
    /// Whether a present entry above the last level points at a table rather
    /// than mapping a block.
    fn is_table(entry: u64) -> bool;
    fn entry_address(entry: u64) -> PhysAddr;

    /// The root that translates kernel addresses on the boot CPU.
    fn active_kernel_root() -> PhysAddr;

    /// Whether `flush_page` and `flush_all` reach every CPU by
    /// themselves; otherwise they act on this CPU only.
    const FLUSH_BROADCASTS: bool;

    /// Orders new entries before any access that may walk them.
    fn publish_entries();
    fn flush_page(virt: VirtAddr);
    /// Drops every non-global translation.
    fn flush_all();

    /// Leaves the kernel half fully populated at the root level and the user
    /// half empty, dropping the loader's identity map.
    fn init_kernel_address_space();

    /// The access rights a present leaf entry grants.
    fn leaf_flags(entry: u64) -> PageFlags;

    /// Turns a zeroed table into the root of a user address space, giving it
    /// whatever the kernel half needs at the root level.
    fn init_user_root(root: PhysAddr);

    /// Makes `root` translate user addresses on this CPU, or, with `None`,
    /// leaves no user address mapped.
    fn switch_user_root(root: Option<PhysAddr>);
}
