//! Memory management: the virtual layout, the frame allocator, the kernel
//! heap and the page-table mapper.

pub mod asked;
mod cache;
pub mod code;
pub mod contents;
pub mod frame;
mod heap;
#[cfg(feature = "check-heap")]
mod heap_check;
pub(crate) mod left;
pub mod lent;
#[cfg(feature = "kvm")]
pub mod nested;
#[cfg(not(feature = "kvm"))]
#[path = "nested_none.rs"]
mod nested;
pub mod paging;
pub mod promise;
mod report;
mod row;
mod scattered;
pub mod stack;
pub mod swap;
#[cfg(feature = "handover")]
pub mod taken;
pub mod tally;
pub mod tlb;
pub mod user;

#[cfg(feature = "ktest")]
pub use cache::with_bytes;
pub use cache::{drain_if_asked, empty_bytes, CpuCaches};
#[cfg(feature = "ktest")]
pub(crate) use heap::{alloc_at_hand, object_if_left, slabs, Slabs, SLAB_SIZES};
pub use heap::{bytes_taken, room_if_spare, shared_size, slab_share, zeroes_if_spare};
use left::Left;
pub(crate) use report::Report;
pub use row::{kept_page, page_of, Row};

use core::{
    fmt, ptr,
    sync::atomic::{AtomicPtr, Ordering},
};

use epitaph_boot::{BootInfo, EfiMemoryDescriptor};

use crate::kexec::steps;

pub const PAGE_SIZE: usize = 4096;

/// Where the addresses of programs end. The last page of the lower half stays
/// free on `x86_64`: a `syscall` at its end would return to an address that is
/// not canonical, for which the CPU faults in the kernel.
#[cfg(target_arch = "x86_64")]
pub const USER_END: u64 = 0x0000_7fff_ffff_f000;
#[cfg(target_arch = "aarch64")]
pub const USER_END: u64 = 0x0000_8000_0000_0000;
pub const PHYS_OFFSET: u64 = epitaph_boot::PHYS_OFFSET;
pub const KERNEL_DYNAMIC_START: u64 = 0xffff_c000_0000_0000;
pub const KERNEL_DYNAMIC_END: u64 = SCATTERED_START;
/// The kernel's large buffers made of single frames. One entry of the root
/// table covers them and the dynamic region, which every address space on
/// `x86_64` has a copy of.
pub const SCATTERED_START: u64 = 0xffff_c040_0000_0000;
pub const SCATTERED_END: u64 = SCATTERED_START + (32 << 30);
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
    /// the frame allocator hands out memory, and the heap for anything of up
    /// to a page.
    pub fn from_direct(virt: u64) -> Self {
        assert!((PHYS_OFFSET..KERNEL_DYNAMIC_START).contains(&virt));
        Self(virt - PHYS_OFFSET)
    }
}

/// Whether memory of the heap is in pieces, so that a device cannot reach
/// all of it from one address.
#[inline]
pub fn is_scattered(bytes: &[u8]) -> bool {
    scattered::contains(bytes.as_ptr() as u64)
}

/// The physical address of `byte`, which is on the heap. The bytes after it
/// in the same page follow it there too, and those of the next page may not.
pub fn physical_address(byte: &u8) -> PhysAddr {
    let at = ptr::from_ref(byte) as u64;
    match scattered::contains(at) {
        false => PhysAddr::from_direct(at),
        true => paging::translate(paging::kernel_root(), VirtAddr::new(at))
            .expect("a buffer is mapped as long as it lives"),
    }
}

/// The physical memory behind `bytes`, which are on the heap: each piece's
/// address and length, in order.
pub fn physical_runs(bytes: &[u8]) -> impl Iterator<Item = (PhysAddr, usize)> + '_ {
    let scattered = is_scattered(bytes);
    let mut done = 0;
    core::iter::from_fn(move || {
        let left = &bytes[done..];
        let phys = physical_address(left.first()?);
        let in_page = PAGE_SIZE - phys.as_u64() as usize % PAGE_SIZE;
        let len = match scattered {
            false => left.len(),
            true => left.len().min(in_page),
        };
        done += len;
        Some((phys, len))
    })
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
    /// What the last kernel left of its programs is not to be read.
    Left(handover::Error),
}

impl fmt::Display for InitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadBootInfo => f.write_str("boot info does not describe this kernel's layout"),
            Self::NoMemoryForPageInfo => f.write_str("no memory for the page info array"),
            Self::Left(why) => write!(f, "the last kernel left something else: {why}"),
        }
    }
}

static BOOT_INFO: AtomicPtr<BootInfo> = AtomicPtr::new(ptr::null_mut());

/// What whoever started the kernel told it. Only after [`init`].
pub fn boot_info() -> &'static BootInfo {
    // SAFETY: `init` left a pointer to it, in frames that the allocator never
    // gets.
    unsafe { BOOT_INFO.load(Ordering::Relaxed).as_ref() }.expect("no boot info yet")
}

/// Brings up frame allocation over the firmware memory map. Afterwards the
/// heap, the mapper and `frame` work. Returns how many bytes of RAM lie past
/// `RAM_END`, which the kernel leaves alone.
pub fn init(boot_info: &BootInfo) -> Result<u64, InitError> {
    if boot_info.phys_offset != PHYS_OFFSET
        || (boot_info.memory_map_desc_size as usize) < size_of::<EfiMemoryDescriptor>()
    {
        return Err(InitError::BadBootInfo);
    }
    // Nothing is written before all of it has been checked: if the bitmap is
    // damaged, any page may be a program's.
    let left = Left::find(boot_info).map_err(InitError::Left)?;
    let skipped = frame::init(memory_map(boot_info), left.as_ref())?;
    steps::end("notes on frames");
    BOOT_INFO.store(ptr::from_ref(boot_info).cast_mut(), Ordering::Relaxed);
    paging::init();
    user::init();
    asked::init();
    steps::end("page tables");
    if let Some(left) = left {
        left.take_over().map_err(InitError::Left)?;
    }
    Ok(skipped)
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

/// What the machine's memory is, and what was loaded into it.
pub fn memory_map(boot_info: &BootInfo) -> impl Iterator<Item = EfiMemoryDescriptor> + Clone {
    descriptors(
        boot_info,
        boot_info.memory_map_phys,
        boot_info.memory_map_len,
    )
}

/// What the machine's memory is, whatever kernels were loaded into it. The
/// ranges of the first one may still have the types of what it consists of.
pub fn firmware_map(boot_info: &BootInfo) -> impl Iterator<Item = EfiMemoryDescriptor> + Clone {
    descriptors(
        boot_info,
        boot_info.firmware_map_phys,
        boot_info.firmware_map_len,
    )
}

fn descriptors(
    boot_info: &BootInfo,
    phys: u64,
    len: u64,
) -> impl Iterator<Item = EfiMemoryDescriptor> + Clone {
    let base = PhysAddr::new(phys).to_virt().as_u64();
    let stride = boot_info.memory_map_desc_size;
    let count = len / stride;
    (0..count).map(move |index| unsafe {
        ((base + index * stride) as *const EfiMemoryDescriptor).read_unaligned()
    })
}
