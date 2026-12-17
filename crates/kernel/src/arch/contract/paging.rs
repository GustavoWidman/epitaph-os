use crate::mm::{paging::PageFlags, PhysAddr};

/// The TLB entries a flush is for.
#[derive(Clone, Copy)]
pub enum Entries {
    /// Those of the kernel half, which are global.
    Kernel,
    /// Those that carry this tag.
    User(u16),
}

/// The CPUs a flush reaches.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    ThisCpu,
    EveryCpu,
}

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

    /// Whether a flush can reach every CPU by itself. Where it cannot, each
    /// CPU flushes for itself, and user entries only while it translates
    /// through their root.
    const FLUSH_BROADCASTS: bool;

    /// How many tags user entries can carry, 0 among them, on every CPU.
    fn user_tags() -> usize;

    /// Orders new entries before any access that may walk them.
    fn publish_entries();
    /// Drops the translations of the pages at the addresses `pages`.
    fn flush_pages(entries: Entries, pages: &[u64], reach: Reach);
    fn flush_all(entries: Entries, reach: Reach);

    /// Whether the CPUs run what was last written to memory without being
    /// told, so that [`Paging::sync_code`] has nothing to do.
    fn code_follows_writes() -> bool;
    /// Has every CPU run the instructions that were written to `code`, in the
    /// kernel's own map of memory.
    fn sync_code(code: &[u8]);

    /// Leaves the kernel half fully populated at the root level and the user
    /// half empty, dropping the loader's identity map.
    fn init_kernel_address_space();

    /// The access rights a present leaf entry grants.
    fn leaf_flags(entry: u64) -> PageFlags;

    /// Whether a present leaf entry notes that its page was used.
    fn is_young(entry: u64) -> bool;
    /// The leaf entry without that note, and with it.
    fn old(entry: u64) -> u64;
    fn young(entry: u64) -> u64;

    /// Turns a zeroed table into the root of a user address space, giving it
    /// whatever the kernel half needs at the root level.
    fn init_user_root(root: PhysAddr);

    /// Makes `root` translate user addresses on this CPU, or, with `None`,
    /// leaves no user address mapped. Its entries carry `tag`. Unless `keep`
    /// is set, whatever the TLB already holds under the tag goes.
    fn switch_user_root(root: Option<PhysAddr>, tag: u16, keep: bool);
}
