//! Memory management: the virtual layout, the frame allocator, the kernel
//! heap and the page-table mapper.

mod cache;
pub mod frame;
mod heap;
pub mod paging;
mod row;
pub mod stack;
pub mod tlb;
pub mod user;

pub use cache::{drain_if_asked, CpuCaches};
pub use row::Row;

use epitaph_boot::{BootInfo, EfiMemoryDescriptor};

pub const PAGE_SIZE: usize = 4096;

pub const USER_END: u64 = 0x0000_8000_0000_0000;
pub const PHYS_OFFSET: u64 = epitaph_boot::PHYS_OFFSET;
pub const KERNEL_DYNAMIC_START: u64 = 0xffff_c000_0000_0000;
pub const KERNEL_DYNAMIC_END: u64 = 0xffff_e000_0000_0000;
pub const KERNEL_IMAGE_BASE: u64 = 0xffff_ffff_8000_0000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PhysAddr(u64);

impl PhysAddr {
    pub const fn new(address: u64) -> Self {
        Self(address)
    }

    pub const fn from_pfn(pfn: usize) -> Self {
        Self((pfn * PAGE_SIZE) as u64)
    }

    pub const fn as_u64(self) -> u64 {
        self.0
    }

    pub const fn pfn(self) -> usize {
        (self.0 / PAGE_SIZE as u64) as usize
    }

    /// The address of this byte in the direct map.
    pub const fn to_virt(self) -> VirtAddr {
        VirtAddr(self.0 + PHYS_OFFSET)
    }

    /// The physical address of the byte at `virt` in the direct map, where
    /// the heap and the frame allocator hand out memory.
    pub fn from_direct(virt: u64) -> Self {
        debug_assert!((PHYS_OFFSET..KERNEL_DYNAMIC_START).contains(&virt));
        Self(virt - PHYS_OFFSET)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct VirtAddr(u64);

impl VirtAddr {
    pub const fn new(address: u64) -> Self {
        Self(address)
    }

    pub const fn as_u64(self) -> u64 {
        self.0
    }

    pub const fn as_ptr<T>(self) -> *mut T {
        self.0 as *mut T
    }

    pub const fn is_page_aligned(self) -> bool {
        self.0.is_multiple_of(PAGE_SIZE as u64)
    }
}

pub const fn phys_to_virt(phys: PhysAddr) -> VirtAddr {
    phys.to_virt()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryStats {
    pub total_bytes: u64,
    pub free_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitError {
    BadBootInfo,
    NoMemoryForPageInfo,
}

/// Brings up frame allocation over the firmware memory map. Afterwards the
/// heap, the mapper and `frame` work.
pub fn init(boot_info: &BootInfo) -> Result<(), InitError> {
    if boot_info.phys_offset != PHYS_OFFSET
        || (boot_info.memory_map_desc_size as usize) < size_of::<EfiMemoryDescriptor>()
    {
        return Err(InitError::BadBootInfo);
    }
    frame::init(memory_map(boot_info))?;
    paging::init();
    user::init();
    Ok(())
}

pub fn stats() -> MemoryStats {
    frame::stats()
}

/// `stats` after every CPU has emptied its allocation caches, for a
/// caller that compares free memory before and after some work.
pub fn settled_stats() -> MemoryStats {
    cache::drain_all();
    frame::stats()
}

fn memory_map(boot_info: &BootInfo) -> impl Iterator<Item = EfiMemoryDescriptor> + Clone {
    let base = PhysAddr::new(boot_info.memory_map_phys).to_virt().as_u64();
    let stride = boot_info.memory_map_desc_size;
    let count = boot_info.memory_map_len / stride;
    (0..count).map(move |index| unsafe {
        ((base + index * stride) as *const EfiMemoryDescriptor).read_unaligned()
    })
}
