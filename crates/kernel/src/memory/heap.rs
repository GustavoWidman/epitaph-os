use core::{
    alloc::{GlobalAlloc, Layout},
    ptr::null_mut,
};

use epitaph_boot::BootInfo;

use crate::{
    arch::Arch,
    memory::{
        page_table::{BootPageTables, KernelPageTables, MapError, MapFlags},
        pmm,
        vm::{PageSize, VirtualAddress, VirtualPage},
    },
    sync::KernelLock,
};

#[cfg(target_arch = "x86_64")]
pub const HEAP_BASE: u64 = 0xffff_9000_0000_0000;
#[cfg(target_arch = "aarch64")]
pub const HEAP_BASE: u64 = 0x0000_0060_0000_0000;
pub const HEAP_SIZE: usize = 64 * 1024;
pub const HEAP_PAGE_COUNT: usize = HEAP_SIZE / crate::memory::physical::PAGE_SIZE;

#[cfg(not(test))]
#[global_allocator]
static GLOBAL_ALLOCATOR: LockedHeap = LockedHeap::new();

#[cfg(test)]
static GLOBAL_ALLOCATOR: LockedHeap = LockedHeap::new();

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeapInitError {
    AlreadyInitialized,
    InitializationFailed,
    AddressOverflow,
    PageTablesUnavailable,
    PhysicalMemoryUnavailable,
    OutOfMemory,
    AllocationFailed,
    MappingFailed(MapError),
}

impl HeapInitError {
    pub const fn label(self) -> &'static str {
        match self {
            Self::AlreadyInitialized => "already-initialized",
            Self::InitializationFailed => "initialization-failed",
            Self::AddressOverflow => "address-overflow",
            Self::PageTablesUnavailable => "page-tables-unavailable",
            Self::PhysicalMemoryUnavailable => "physical-memory-unavailable",
            Self::OutOfMemory => "out-of-memory",
            Self::AllocationFailed => "allocation-failed",
            Self::MappingFailed(err) => match err {
                MapError::UnsupportedPageSize => "map-unsupported-page-size",
                MapError::UnalignedFrame => "map-unaligned-frame",
                MapError::AlreadyMapped => "map-already-mapped",
                MapError::UnsupportedAddress => "map-unsupported-address",
                MapError::PhysicalMemoryUnavailable => "map-physical-memory-unavailable",
                MapError::OutOfMemory => "map-out-of-memory",
                MapError::AllocationFailed => "map-allocation-failed",
            },
        }
    }
}

pub fn init(boot_info: &BootInfo) -> Result<(), HeapInitError> {
    GLOBAL_ALLOCATOR.begin_init()?;
    let result = map_heap_pages(boot_info).and_then(|()| {
        let heap_start = usize::try_from(HEAP_BASE).map_err(|_| HeapInitError::AddressOverflow)?;
        let heap_end = heap_start
            .checked_add(HEAP_SIZE)
            .ok_or(HeapInitError::AddressOverflow)?;
        GLOBAL_ALLOCATOR.finish_init(heap_start, heap_end)
    });
    if result.is_err() {
        GLOBAL_ALLOCATOR.fail_init();
    }
    result
}

fn map_heap_pages(boot_info: &BootInfo) -> Result<(), HeapInitError> {
    let translation_state = crate::arch::CurrentArch::mmu().translation_state();
    let tables = BootPageTables::from_boot_info(boot_info, translation_state);
    let mut page_tables = KernelPageTables::try_from_boot(tables)
        .map_err(|_| HeapInitError::PageTablesUnavailable)?;
    let physical_memory = pmm::global().ok_or(HeapInitError::PhysicalMemoryUnavailable)?;

    for page_index in 0..HEAP_PAGE_COUNT {
        let page = heap_page(page_index)?;
        let frame = match physical_memory.allocate_one() {
            Ok(Some(frame)) => frame,
            Ok(None) => return Err(HeapInitError::OutOfMemory),
            Err(_) => return Err(HeapInitError::AllocationFailed),
        };
        let flush = unsafe { page_tables.map_page(page, frame, MapFlags::WRITABLE) }
            .map_err(HeapInitError::MappingFailed)?;
        flush.flush();
    }

    Ok(())
}

pub fn is_initialized() -> bool {
    GLOBAL_ALLOCATOR.is_initialized()
}

fn heap_page(page_index: usize) -> Result<VirtualPage, HeapInitError> {
    let offset = page_index
        .checked_mul(crate::memory::physical::PAGE_SIZE)
        .ok_or(HeapInitError::AddressOverflow)?;
    let address = HEAP_BASE
        .checked_add(u64::try_from(offset).map_err(|_| HeapInitError::AddressOverflow)?)
        .ok_or(HeapInitError::AddressOverflow)?;
    VirtualPage::new(VirtualAddress::new(address), PageSize::Size4KiB)
        .ok_or(HeapInitError::AddressOverflow)
}

struct LockedHeap {
    state: KernelLock<HeapState>,
}

impl LockedHeap {
    const fn new() -> Self {
        Self {
            state: KernelLock::new(HeapState::Uninitialized),
        }
    }

    fn begin_init(&self) -> Result<(), HeapInitError> {
        let mut state = self.state.lock();
        match *state {
            HeapState::Uninitialized => {
                *state = HeapState::Initializing;
                Ok(())
            }
            HeapState::Initializing | HeapState::Ready(_) => Err(HeapInitError::AlreadyInitialized),
            HeapState::Failed => Err(HeapInitError::InitializationFailed),
        }
    }

    fn finish_init(&self, start: usize, end: usize) -> Result<(), HeapInitError> {
        let mut state = self.state.lock();
        match *state {
            HeapState::Initializing => {
                *state = HeapState::Ready(BumpAllocator::new(start, end)?);
                Ok(())
            }
            HeapState::Uninitialized | HeapState::Ready(_) => {
                Err(HeapInitError::AlreadyInitialized)
            }
            HeapState::Failed => Err(HeapInitError::InitializationFailed),
        }
    }

    fn fail_init(&self) {
        let mut state = self.state.lock();
        if matches!(*state, HeapState::Initializing) {
            *state = HeapState::Failed;
        }
    }

    fn is_initialized(&self) -> bool {
        matches!(*self.state.lock(), HeapState::Ready(_))
    }
}

unsafe impl GlobalAlloc for LockedHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let mut state = self.state.lock();
        match &mut *state {
            HeapState::Ready(allocator) => allocator.allocate(layout),
            HeapState::Uninitialized | HeapState::Initializing | HeapState::Failed => null_mut(),
        }
    }

    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}

#[derive(Clone, Copy)]
enum HeapState {
    Uninitialized,
    Initializing,
    Ready(BumpAllocator),
    Failed,
}

#[derive(Clone, Copy)]
struct BumpAllocator {
    next: usize,
    end: usize,
}

impl BumpAllocator {
    fn new(start: usize, end: usize) -> Result<Self, HeapInitError> {
        if start > end {
            return Err(HeapInitError::AddressOverflow);
        }
        Ok(Self { next: start, end })
    }

    fn allocate(&mut self, layout: Layout) -> *mut u8 {
        let size = layout.size().max(1);
        let Some(start) = align_up(self.next, layout.align()) else {
            return null_mut();
        };
        let Some(end) = start.checked_add(size) else {
            return null_mut();
        };
        if end > self.end {
            return null_mut();
        }
        self.next = end;
        start as *mut u8
    }
}

fn align_up(value: usize, align: usize) -> Option<usize> {
    let mask = align.checked_sub(1)?;
    value.checked_add(mask).map(|value| value & !mask)
}

#[cfg(test)]
mod tests {
    use super::{align_up, BumpAllocator};
    use core::alloc::Layout;

    #[test]
    fn aligns_addresses_up() {
        assert_eq!(align_up(0x1003, 0x1000), Some(0x2000));
    }

    #[test]
    fn bump_allocator_returns_null_when_exhausted() {
        let mut allocator = BumpAllocator::new(0x1000, 0x1008).unwrap();
        let layout = Layout::from_size_align(16, 1).unwrap();

        assert!(allocator.allocate(layout).is_null());
    }
}
