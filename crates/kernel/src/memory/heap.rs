use core::{
    alloc::{GlobalAlloc, Layout},
    ptr::null_mut,
};

use epitaph_boot::BootInfo;

use crate::{
    arch::Arch,
    memory::{
        allocation_context,
        page_table::{BootPageTables, KernelPageTables, MapError, MapFlags, UnmapError},
        physical::{FreeError, PhysicalAddress},
        pmm::{self, AccessError, AllocateError, PmmFreeError},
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

static KERNEL_HEAP: KernelHeap = KernelHeap::new(kernel_heap_geometry());

#[cfg(not(test))]
#[global_allocator]
static GLOBAL_ALLOCATOR: GlobalKernelAllocator = GlobalKernelAllocator::new();

#[cfg(test)]
#[allow(dead_code)]
static GLOBAL_ALLOCATOR: GlobalKernelAllocator = GlobalKernelAllocator::new();

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeapInitError {
    AlreadyInitialized,
    InitializationFailed,
    AddressOverflow,
    InvalidGeometry,
    PageTablesUnavailable,
    PhysicalMemoryUnavailable,
    PhysicalMemoryAccessFailed(AccessError),
    OutOfMemory,
    AllocationFailed,
    HeapPageRunCapacityExceeded,
    MappingFailed(MapError),
    RollbackFreeFailed(FreeError),
    RollbackPmmAccessFailed(AccessError),
    RollbackUnmappingFailed(UnmapError),
}

impl HeapInitError {
    pub const fn label(self) -> &'static str {
        match self {
            Self::AlreadyInitialized => "already-initialized",
            Self::InitializationFailed => "initialization-failed",
            Self::AddressOverflow => "address-overflow",
            Self::InvalidGeometry => "invalid-geometry",
            Self::PageTablesUnavailable => "page-tables-unavailable",
            Self::PhysicalMemoryUnavailable => "physical-memory-unavailable",
            Self::PhysicalMemoryAccessFailed(err) => match err {
                AccessError::ForbiddenContext => "physical-memory-forbidden-context",
                AccessError::Busy => "physical-memory-busy",
                AccessError::Uninitialized => "physical-memory-uninitialized",
            },
            Self::OutOfMemory => "out-of-memory",
            Self::AllocationFailed => "allocation-failed",
            Self::HeapPageRunCapacityExceeded => "heap-page-run-capacity-exceeded",
            Self::MappingFailed(err) => match err {
                MapError::UnsupportedPageSize => "map-unsupported-page-size",
                MapError::UnalignedFrame => "map-unaligned-frame",
                MapError::AlreadyMapped => "map-already-mapped",
                MapError::UnsupportedAddress => "map-unsupported-address",
                MapError::PhysicalMemoryUnavailable => "map-physical-memory-unavailable",
                MapError::OutOfMemory => "map-out-of-memory",
                MapError::AllocationFailed => "map-allocation-failed",
            },
            Self::RollbackFreeFailed(err) => match err {
                FreeError::Unaligned => "rollback-free-unaligned",
                FreeError::NotOwned => "rollback-free-not-owned",
                FreeError::NotAllocated => "rollback-free-not-allocated",
                FreeError::TooManyRanges => "rollback-free-too-many-ranges",
            },
            Self::RollbackPmmAccessFailed(err) => match err {
                AccessError::ForbiddenContext => "rollback-pmm-forbidden-context",
                AccessError::Busy => "rollback-pmm-busy",
                AccessError::Uninitialized => "rollback-pmm-uninitialized",
            },
            Self::RollbackUnmappingFailed(err) => match err {
                UnmapError::UnsupportedPageSize => "rollback-unmap-unsupported-page-size",
                UnmapError::UnsupportedAddress => "rollback-unmap-unsupported-address",
                UnmapError::NotMapped => "rollback-unmap-not-mapped",
                UnmapError::NotLeaf => "rollback-unmap-not-leaf",
                UnmapError::PhysicalMemoryUnavailable => {
                    "rollback-unmap-physical-memory-unavailable"
                }
            },
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HeapGeometry {
    start: usize,
    end: usize,
    page_count: usize,
}

impl HeapGeometry {
    const fn new(base: u64, size: usize) -> Result<Self, HeapInitError> {
        if size == 0 || !size.is_multiple_of(crate::memory::physical::PAGE_SIZE) {
            return Err(HeapInitError::InvalidGeometry);
        }

        if !base.is_multiple_of(crate::memory::physical::PAGE_SIZE as u64) {
            return Err(HeapInitError::InvalidGeometry);
        }

        if base > usize::MAX as u64 {
            return Err(HeapInitError::AddressOverflow);
        }
        let start = base as usize;
        let end = match start.checked_add(size) {
            Some(end) => end,
            None => return Err(HeapInitError::AddressOverflow),
        };
        let page_count = size / crate::memory::physical::PAGE_SIZE;
        if page_count == 0 {
            return Err(HeapInitError::InvalidGeometry);
        }

        Ok(Self {
            start,
            end,
            page_count,
        })
    }

    const fn start(self) -> usize {
        self.start
    }

    const fn end(self) -> usize {
        self.end
    }

    const fn page_count(self) -> usize {
        self.page_count
    }

    fn page(self, page_index: usize) -> Result<VirtualPage, HeapInitError> {
        if page_index >= self.page_count {
            return Err(HeapInitError::AddressOverflow);
        }

        let offset = page_index
            .checked_mul(crate::memory::physical::PAGE_SIZE)
            .ok_or(HeapInitError::AddressOverflow)?;
        let address = self
            .start
            .checked_add(offset)
            .ok_or(HeapInitError::AddressOverflow)?;
        let address = u64::try_from(address).map_err(|_| HeapInitError::AddressOverflow)?;
        VirtualPage::new(VirtualAddress::new(address), PageSize::Size4KiB)
            .ok_or(HeapInitError::AddressOverflow)
    }
}

const fn kernel_heap_geometry() -> HeapGeometry {
    match HeapGeometry::new(HEAP_BASE, HEAP_SIZE) {
        Ok(geometry) => geometry,
        Err(_) => panic!("invalid kernel heap geometry"),
    }
}

pub fn init(boot_info: &BootInfo) -> Result<(), HeapInitError> {
    KERNEL_HEAP.begin_init()?;
    let result = map_heap_pages(boot_info).and_then(|()| KERNEL_HEAP.finish_init());
    if result.is_err() {
        KERNEL_HEAP.fail_init();
    }
    result
}

fn map_heap_pages(boot_info: &BootInfo) -> Result<(), HeapInitError> {
    let translation_state = crate::arch::CurrentArch::mmu().translation_state();
    let tables = BootPageTables::from_boot_info(boot_info, translation_state);
    let page_tables = KernelPageTables::try_from_boot(tables)
        .map_err(|_| HeapInitError::PageTablesUnavailable)?;
    let physical_memory = pmm::try_global().map_err(map_physical_memory_access_error)?;
    let geometry = KERNEL_HEAP.geometry();

    let mut mapping = HeapPageRunMapping {
        page_tables,
        physical_memory,
    };
    map_heap_page_run(geometry, &mut mapping)
}

pub fn is_initialized() -> bool {
    KERNEL_HEAP.is_initialized()
}

fn map_heap_page_run(
    geometry: HeapGeometry,
    mapping: &mut impl HeapPageRunMappingOps,
) -> Result<(), HeapInitError> {
    let mut transaction = HeapPageRunTransaction::new(geometry)?;

    for page_index in 0..geometry.page_count() {
        let page = match heap_page(geometry, page_index) {
            Ok(page) => page,
            Err(err) => {
                transaction.rollback(mapping)?;
                return Err(err);
            }
        };

        let frame = match mapping.allocate_frame() {
            Ok(frame) => frame,
            Err(err) => {
                transaction.rollback(mapping)?;
                return Err(map_allocate_error(err));
            }
        };

        match mapping.map_page(page, frame) {
            Ok(()) => {
                if let Err(err) = transaction.record(page, frame) {
                    cleanup_unrecorded_mapping(&mut transaction, mapping, page, frame)?;
                    return Err(err);
                }
            }
            Err(err) => {
                let rollback_result = transaction.rollback(mapping);
                let free_result = mapping.free_frame(frame);
                rollback_result?;
                free_result.map_err(map_rollback_free_error)?;
                return Err(HeapInitError::MappingFailed(err));
            }
        }
    }

    transaction.commit();
    Ok(())
}

trait HeapPageRunMappingOps {
    fn allocate_frame(&mut self) -> Result<PhysicalAddress, AllocateError>;
    fn free_frame(&mut self, frame: PhysicalAddress) -> Result<(), PmmFreeError>;
    fn map_page(&mut self, page: VirtualPage, frame: PhysicalAddress) -> Result<(), MapError>;
    fn unmap_page(&mut self, page: VirtualPage) -> Result<PhysicalAddress, UnmapError>;
}

const fn map_physical_memory_access_error(err: AccessError) -> HeapInitError {
    match err {
        AccessError::Uninitialized => HeapInitError::PhysicalMemoryUnavailable,
        err => HeapInitError::PhysicalMemoryAccessFailed(err),
    }
}

const fn map_allocate_error(err: AllocateError) -> HeapInitError {
    match err {
        AllocateError::Access(err) => HeapInitError::PhysicalMemoryAccessFailed(err),
        AllocateError::OutOfMemory => HeapInitError::OutOfMemory,
    }
}

const fn map_rollback_free_error(err: PmmFreeError) -> HeapInitError {
    match err {
        PmmFreeError::Access(err) => HeapInitError::RollbackPmmAccessFailed(err),
        PmmFreeError::Free(err) => HeapInitError::RollbackFreeFailed(err),
    }
}

fn cleanup_unrecorded_mapping(
    transaction: &mut HeapPageRunTransaction,
    mapping: &mut impl HeapPageRunMappingOps,
    page: VirtualPage,
    frame: PhysicalAddress,
) -> Result<(), HeapInitError> {
    let current_cleanup_error = match mapping.unmap_page(page) {
        Ok(mapped_frame) => {
            debug_assert_eq!(mapped_frame, frame);
            mapping
                .free_frame(mapped_frame)
                .err()
                .map(map_rollback_free_error)
        }
        Err(err) => Some(HeapInitError::RollbackUnmappingFailed(err)),
    };
    let rollback_result = transaction.rollback(mapping);

    rollback_result?;
    match current_cleanup_error {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

struct HeapPageRunMapping {
    page_tables: KernelPageTables,
    physical_memory: pmm::PhysicalMemory,
}

impl HeapPageRunMappingOps for HeapPageRunMapping {
    fn allocate_frame(&mut self) -> Result<PhysicalAddress, AllocateError> {
        self.physical_memory.try_allocate_one()
    }

    fn free_frame(&mut self, frame: PhysicalAddress) -> Result<(), PmmFreeError> {
        self.physical_memory.free(frame)
    }

    fn map_page(&mut self, page: VirtualPage, frame: PhysicalAddress) -> Result<(), MapError> {
        unsafe { self.page_tables.map_page(page, frame, MapFlags::WRITABLE) }?.flush();
        Ok(())
    }

    fn unmap_page(&mut self, page: VirtualPage) -> Result<PhysicalAddress, UnmapError> {
        let (frame, flush) = unsafe { self.page_tables.unmap_page(page) }?;
        flush.flush();
        Ok(frame)
    }
}

fn heap_page(geometry: HeapGeometry, page_index: usize) -> Result<VirtualPage, HeapInitError> {
    geometry.page(page_index)
}

#[derive(Clone, Copy)]
struct HeapPageRunTransaction {
    entries: [HeapPageRunEntry; HEAP_PAGE_COUNT],
    capacity: usize,
    len: usize,
}

impl HeapPageRunTransaction {
    const fn new(geometry: HeapGeometry) -> Result<Self, HeapInitError> {
        let capacity = geometry.page_count();
        if capacity > HEAP_PAGE_COUNT {
            return Err(HeapInitError::InvalidGeometry);
        }

        Ok(Self {
            entries: [HeapPageRunEntry::EMPTY; HEAP_PAGE_COUNT],
            capacity,
            len: 0,
        })
    }

    fn record(&mut self, page: VirtualPage, frame: PhysicalAddress) -> Result<(), HeapInitError> {
        if self.len >= self.capacity {
            return Err(HeapInitError::HeapPageRunCapacityExceeded);
        }

        self.entries[self.len] = HeapPageRunEntry { page, frame };
        self.len += 1;
        Ok(())
    }

    fn rollback(&mut self, mapping: &mut impl HeapPageRunMappingOps) -> Result<(), HeapInitError> {
        while self.len > 0 {
            self.len -= 1;
            let entry = self.entries[self.len];
            let frame = mapping
                .unmap_page(entry.page)
                .map_err(HeapInitError::RollbackUnmappingFailed)?;
            debug_assert_eq!(frame, entry.frame);
            mapping.free_frame(frame).map_err(map_rollback_free_error)?;
        }

        Ok(())
    }

    fn commit(self) {}
}

#[derive(Clone, Copy)]
struct HeapPageRunEntry {
    page: VirtualPage,
    frame: PhysicalAddress,
}

impl HeapPageRunEntry {
    const EMPTY: Self = Self {
        page: match VirtualPage::new(VirtualAddress::new(0), PageSize::Size4KiB) {
            Some(page) => page,
            None => unreachable!(),
        },
        frame: PhysicalAddress::new(0),
    };
}

struct GlobalKernelAllocator;

impl GlobalKernelAllocator {
    const fn new() -> Self {
        Self
    }

    fn alloc_from(&self, heap: &KernelHeap, layout: Layout) -> *mut u8 {
        heap.allocate(layout)
    }

    fn dealloc_from(&self, heap: &KernelHeap, ptr: *mut u8, layout: Layout) {
        heap.deallocate(ptr, layout)
    }
}

unsafe impl GlobalAlloc for GlobalKernelAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.alloc_from(&KERNEL_HEAP, layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        self.dealloc_from(&KERNEL_HEAP, ptr, layout)
    }
}

struct KernelHeap {
    geometry: HeapGeometry,
    state: KernelLock<HeapState>,
}

impl KernelHeap {
    const fn new(geometry: HeapGeometry) -> Self {
        Self {
            geometry,
            state: KernelLock::new(HeapState::Uninitialized),
        }
    }

    const fn geometry(&self) -> HeapGeometry {
        self.geometry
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

    fn finish_init(&self) -> Result<(), HeapInitError> {
        let mut state = self.state.lock();
        match *state {
            HeapState::Initializing => {
                *state = HeapState::Ready(HeapMetadata::new(self.geometry)?);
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

    fn allocate(&self, layout: Layout) -> *mut u8 {
        if !allocation_context::current_context().may_acquire_kernel_lock() {
            return null_mut();
        }

        let mut state = self.state.lock();
        match &mut *state {
            HeapState::Ready(metadata) => metadata.allocate(layout),
            HeapState::Uninitialized | HeapState::Initializing | HeapState::Failed => null_mut(),
        }
    }

    fn deallocate(&self, _ptr: *mut u8, _layout: Layout) {}
}

#[derive(Clone, Copy)]
enum HeapState {
    Uninitialized,
    Initializing,
    Ready(HeapMetadata),
    Failed,
}

#[derive(Clone, Copy)]
struct HeapMetadata {
    geometry: HeapGeometry,
    allocator: BumpAllocator,
}

impl HeapMetadata {
    fn new(geometry: HeapGeometry) -> Result<Self, HeapInitError> {
        Ok(Self {
            allocator: BumpAllocator::new(geometry.start())?,
            geometry,
        })
    }

    fn allocate(&mut self, layout: Layout) -> *mut u8 {
        self.allocator.allocate(layout, self.geometry)
    }
}

#[derive(Clone, Copy)]
struct BumpAllocator {
    next: usize,
}

impl BumpAllocator {
    fn new(start: usize) -> Result<Self, HeapInitError> {
        Ok(Self { next: start })
    }

    fn allocate(&mut self, layout: Layout, geometry: HeapGeometry) -> *mut u8 {
        let size = layout.size().max(1);
        let Some(start) = align_up(self.next, layout.align()) else {
            return null_mut();
        };
        let Some(end) = start.checked_add(size) else {
            return null_mut();
        };
        if end > geometry.end() {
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
    use super::{
        align_up, cleanup_unrecorded_mapping, heap_page, kernel_heap_geometry, map_heap_page_run,
        BumpAllocator, GlobalKernelAllocator, HeapGeometry, HeapInitError, HeapPageRunMappingOps,
        HeapPageRunTransaction, KernelHeap, HEAP_BASE, HEAP_PAGE_COUNT, HEAP_SIZE,
    };
    use crate::memory::{
        allocation_context::{self, AllocationContext},
        page_table::{MapError, UnmapError},
        physical::{FreeError, PhysicalAddress, PhysicalPageAllocator},
        pmm::{AllocateError, PmmFreeError},
        vm::{PageSize, VirtualAddress, VirtualPage},
    };
    use core::alloc::{GlobalAlloc, Layout};
    use epitaph_boot::{
        BootInfo, EfiMemoryDescriptor, UEFI_MEMORY_DESCRIPTOR_VERSION,
        UEFI_MEMORY_TYPE_CONVENTIONAL,
    };

    struct TestHeapPageRunMapping {
        allocator: PhysicalPageAllocator,
        mapped_pages: [Option<VirtualPage>; HEAP_PAGE_COUNT],
        mapped_frames: [PhysicalAddress; HEAP_PAGE_COUNT],
        mapped_count: usize,
        fail_after_maps: Option<usize>,
        fail_after_allocations: Option<usize>,
        allocation_count: usize,
        fail_after_frees: Option<usize>,
        free_count: usize,
    }

    impl TestHeapPageRunMapping {
        fn new(page_count: u64) -> Self {
            Self {
                allocator: conventional_allocator(0x1000, page_count),
                mapped_pages: [None; HEAP_PAGE_COUNT],
                mapped_frames: [PhysicalAddress::new(0); HEAP_PAGE_COUNT],
                mapped_count: 0,
                fail_after_maps: None,
                fail_after_allocations: None,
                allocation_count: 0,
                fail_after_frees: None,
                free_count: 0,
            }
        }

        fn with_mapping_failure(page_count: u64, fail_after_maps: usize) -> Self {
            let mut mapping = Self::new(page_count);
            mapping.fail_after_maps = Some(fail_after_maps);
            mapping
        }

        fn with_allocation_failure(page_count: u64, fail_after_allocations: usize) -> Self {
            let mut mapping = Self::new(page_count);
            mapping.fail_after_allocations = Some(fail_after_allocations);
            mapping
        }

        fn with_mapping_and_free_failure(
            page_count: u64,
            fail_after_maps: usize,
            fail_after_frees: usize,
        ) -> Self {
            let mut mapping = Self::with_mapping_failure(page_count, fail_after_maps);
            mapping.fail_after_frees = Some(fail_after_frees);
            mapping
        }
    }

    impl HeapPageRunMappingOps for TestHeapPageRunMapping {
        fn allocate_frame(&mut self) -> Result<PhysicalAddress, AllocateError> {
            if self.fail_after_allocations == Some(self.allocation_count) {
                return Err(AllocateError::OutOfMemory);
            }
            let frame = self
                .allocator
                .allocate_one()
                .ok_or(AllocateError::OutOfMemory)?;
            self.allocation_count += 1;
            Ok(frame)
        }

        fn free_frame(&mut self, frame: PhysicalAddress) -> Result<(), PmmFreeError> {
            if self.fail_after_frees == Some(self.free_count) {
                return Err(PmmFreeError::Free(FreeError::NotAllocated));
            }
            self.free_count += 1;
            self.allocator.free(frame).map_err(PmmFreeError::Free)
        }

        fn map_page(&mut self, page: VirtualPage, frame: PhysicalAddress) -> Result<(), MapError> {
            if self.fail_after_maps == Some(self.mapped_count) {
                return Err(MapError::OutOfMemory);
            }
            self.mapped_pages[self.mapped_count] = Some(page);
            self.mapped_frames[self.mapped_count] = frame;
            self.mapped_count += 1;
            Ok(())
        }

        fn unmap_page(&mut self, page: VirtualPage) -> Result<PhysicalAddress, UnmapError> {
            let index = self.mapped_pages[..self.mapped_count]
                .iter()
                .position(|mapped_page| *mapped_page == Some(page))
                .ok_or(UnmapError::NotMapped)?;
            let frame = self.mapped_frames[index];
            self.mapped_count -= 1;
            self.mapped_pages[index] = self.mapped_pages[self.mapped_count];
            self.mapped_frames[index] = self.mapped_frames[self.mapped_count];
            self.mapped_pages[self.mapped_count] = None;
            self.mapped_frames[self.mapped_count] = PhysicalAddress::new(0);
            Ok(frame)
        }
    }

    fn descriptor(memory_type: u32, physical_start: u64, page_count: u64) -> EfiMemoryDescriptor {
        EfiMemoryDescriptor {
            memory_type,
            physical_start,
            page_count,
            ..EfiMemoryDescriptor::default()
        }
    }

    fn boot_info_for_slice<T>(descriptors: &[T], desc_size: usize) -> BootInfo {
        BootInfo {
            version: epitaph_boot::BOOT_INFO_VERSION,
            memory_map_desc_version: UEFI_MEMORY_DESCRIPTOR_VERSION,
            memory_map_ptr: descriptors.as_ptr() as usize,
            memory_map_len: core::mem::size_of_val(descriptors),
            memory_map_desc_size: desc_size,
            ..BootInfo::default()
        }
    }

    fn conventional_allocator(start: u64, page_count: u64) -> PhysicalPageAllocator {
        let descriptors = [descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, start, page_count)];
        let boot_info =
            boot_info_for_slice(&descriptors, core::mem::size_of::<EfiMemoryDescriptor>());
        PhysicalPageAllocator::from_boot_info(&boot_info, &[]).unwrap()
    }

    #[test]
    fn aligns_addresses_up() {
        assert_eq!(align_up(0x1003, 0x1000), Some(0x2000));
    }

    #[test]
    fn heap_geometry_matches_static_kernel_heap() {
        let geometry = kernel_heap_geometry();

        assert_eq!(geometry.start(), usize::try_from(HEAP_BASE).unwrap());
        assert_eq!(
            geometry.end(),
            usize::try_from(HEAP_BASE).unwrap() + HEAP_SIZE
        );
        assert_eq!(geometry.page_count(), HEAP_PAGE_COUNT);
    }

    #[test]
    fn heap_geometry_rejects_invalid_inputs() {
        assert_eq!(
            HeapGeometry::new(HEAP_BASE, 0),
            Err(HeapInitError::InvalidGeometry)
        );
        assert_eq!(
            HeapGeometry::new(HEAP_BASE, crate::memory::physical::PAGE_SIZE - 1),
            Err(HeapInitError::InvalidGeometry)
        );
        let overflowing_base = (usize::MAX & !(crate::memory::physical::PAGE_SIZE - 1)) as u64;
        assert_eq!(
            HeapGeometry::new(overflowing_base, crate::memory::physical::PAGE_SIZE),
            Err(HeapInitError::AddressOverflow)
        );
    }

    #[test]
    fn heap_geometry_rejects_unaligned_base() {
        assert_eq!(
            HeapGeometry::new(HEAP_BASE + 1, crate::memory::physical::PAGE_SIZE),
            Err(HeapInitError::InvalidGeometry)
        );
    }

    #[test]
    fn bump_allocator_returns_null_when_exhausted() {
        let mut allocator = BumpAllocator::new(0x1000).unwrap();
        let geometry = HeapGeometry::new(0x1000, 0x1000).unwrap();
        let layout = Layout::from_size_align(0x1001, 1).unwrap();

        assert!(allocator.allocate(layout, geometry).is_null());
    }

    #[test]
    fn kernel_heap_allocates_without_being_global_allocator() {
        allocation_context::with_test_context(|| {
            let heap = KernelHeap::new(HeapGeometry::new(0x1000, 0x1000).unwrap());
            let layout = Layout::from_size_align(16, 8).unwrap();

            heap.begin_init().unwrap();
            heap.finish_init().unwrap();

            let ptr = heap.allocate(layout);

            assert!(!ptr.is_null());
        });
    }

    #[test]
    fn global_allocator_wrapper_returns_null_before_heap_init() {
        allocation_context::with_test_context(|| {
            let allocator = GlobalKernelAllocator::new();
            let layout = Layout::from_size_align(16, 8).unwrap();

            let ptr = unsafe { allocator.alloc(layout) };

            assert!(ptr.is_null());
        });
    }

    #[test]
    fn global_allocator_wrapper_delegates_to_initialized_heap() {
        allocation_context::with_test_context(|| {
            let geometry = HeapGeometry::new(0x2000, 0x2000).unwrap();
            let heap = KernelHeap::new(geometry);
            let allocator = GlobalKernelAllocator::new();
            let layout = Layout::from_size_align(16, 8).unwrap();

            heap.begin_init().unwrap();
            heap.finish_init().unwrap();

            let ptr = allocator.alloc_from(&heap, layout);

            assert!(!ptr.is_null());
        });
    }

    #[test]
    fn mapping_failure_rolls_back_allocated_heap_frames() {
        let mut mapping =
            TestHeapPageRunMapping::with_mapping_failure(HEAP_PAGE_COUNT as u64 + 4, 3);
        let before_pages = mapping.allocator.available_pages().unwrap();

        let result = map_heap_page_run(kernel_heap_geometry(), &mut mapping);

        assert_eq!(
            result,
            Err(HeapInitError::MappingFailed(MapError::OutOfMemory))
        );
        assert_eq!(mapping.allocator.available_pages().unwrap(), before_pages);
        assert_eq!(mapping.mapped_count, 0);
    }

    #[test]
    fn allocation_failure_rolls_back_mapped_heap_frames() {
        let mut mapping =
            TestHeapPageRunMapping::with_allocation_failure(HEAP_PAGE_COUNT as u64 + 4, 3);
        let before_pages = mapping.allocator.available_pages().unwrap();

        let result = map_heap_page_run(kernel_heap_geometry(), &mut mapping);

        assert_eq!(result, Err(HeapInitError::OutOfMemory));
        assert_eq!(mapping.allocator.available_pages().unwrap(), before_pages);
        assert_eq!(mapping.mapped_count, 0);
    }

    #[test]
    fn mapping_failure_rolls_back_mapped_frames_before_reporting_current_free_failure() {
        let mut mapping =
            TestHeapPageRunMapping::with_mapping_and_free_failure(HEAP_PAGE_COUNT as u64 + 4, 3, 3);
        let before_pages = mapping.allocator.available_pages().unwrap();

        let result = map_heap_page_run(kernel_heap_geometry(), &mut mapping);

        assert_eq!(
            result,
            Err(HeapInitError::RollbackFreeFailed(FreeError::NotAllocated))
        );
        assert_eq!(
            mapping.allocator.available_pages().unwrap(),
            before_pages - 1
        );
        assert_eq!(mapping.mapped_count, 0);
    }

    #[test]
    fn rollback_helper_restores_available_frames() {
        let mut mapping = TestHeapPageRunMapping::new(HEAP_PAGE_COUNT as u64 + 4);
        let before_pages = mapping.allocator.available_pages().unwrap();
        let geometry = kernel_heap_geometry();
        let mut transaction = HeapPageRunTransaction::new(geometry).unwrap();

        for page_index in 0..2 {
            let page = heap_page(geometry, page_index).unwrap();
            let frame = mapping.allocate_frame().unwrap();
            mapping.mapped_pages[page_index] = Some(page);
            mapping.mapped_frames[page_index] = frame;
            mapping.mapped_count += 1;
            transaction.record(page, frame).unwrap();
        }

        assert_eq!(
            mapping.allocator.available_pages().unwrap(),
            before_pages - 2
        );

        transaction.rollback(&mut mapping).unwrap();

        assert_eq!(mapping.allocator.available_pages().unwrap(), before_pages);
        assert_eq!(mapping.mapped_count, 0);
    }

    #[test]
    fn record_failure_cleanup_unmaps_current_page_and_rolls_back_prior_entries() {
        let mut mapping = TestHeapPageRunMapping::new(HEAP_PAGE_COUNT as u64 + 4);
        let before_pages = mapping.allocator.available_pages().unwrap();
        let geometry = HeapGeometry::new(0x4000, crate::memory::physical::PAGE_SIZE).unwrap();
        let mut transaction = HeapPageRunTransaction::new(geometry).unwrap();
        let recorded_page = heap_page(geometry, 0).unwrap();
        let recorded_frame = mapping.allocate_frame().unwrap();
        mapping.map_page(recorded_page, recorded_frame).unwrap();
        transaction.record(recorded_page, recorded_frame).unwrap();
        let current_page =
            VirtualPage::new(VirtualAddress::new(0x8000), PageSize::Size4KiB).unwrap();
        let current_frame = mapping.allocate_frame().unwrap();
        mapping.map_page(current_page, current_frame).unwrap();

        cleanup_unrecorded_mapping(&mut transaction, &mut mapping, current_page, current_frame)
            .unwrap();

        assert_eq!(mapping.allocator.available_pages().unwrap(), before_pages);
        assert_eq!(mapping.mapped_count, 0);
    }

    #[test]
    fn rollback_transaction_capacity_uses_supplied_geometry() {
        let geometry = HeapGeometry::new(0x4000, crate::memory::physical::PAGE_SIZE * 2).unwrap();
        let mut transaction = HeapPageRunTransaction::new(geometry).unwrap();

        for page_index in 0..geometry.page_count() {
            let page = heap_page(geometry, page_index).unwrap();
            let frame = PhysicalAddress::new(
                ((page_index + 1) * crate::memory::physical::PAGE_SIZE) as u64,
            );
            transaction.record(page, frame).unwrap();
        }

        let page = heap_page(geometry, 0).unwrap();
        let frame = PhysicalAddress::new((3 * crate::memory::physical::PAGE_SIZE) as u64);
        assert_eq!(
            transaction.record(page, frame),
            Err(HeapInitError::HeapPageRunCapacityExceeded)
        );
    }

    #[test]
    fn rollback_transaction_rejects_geometry_larger_than_static_storage() {
        let geometry = HeapGeometry::new(
            0x8000,
            crate::memory::physical::PAGE_SIZE * (HEAP_PAGE_COUNT + 1),
        )
        .unwrap();

        assert!(matches!(
            HeapPageRunTransaction::new(geometry),
            Err(HeapInitError::InvalidGeometry)
        ));
    }

    #[test]
    fn kernel_heap_allocates_in_normal_kernel_context() {
        allocation_context::with_test_context(|| {
            let heap = KernelHeap::new(HeapGeometry::new(0x1000, 0x1000).unwrap());
            heap.begin_init().unwrap();
            heap.finish_init().unwrap();
            let layout = Layout::from_size_align(16, 8).unwrap();

            let ptr = heap.allocate(layout);

            assert!(!ptr.is_null());
        });
    }

    #[test]
    fn kernel_heap_returns_null_when_context_forbids_kernel_lock() {
        allocation_context::with_test_context(|| {
            let heap = KernelHeap::new(HeapGeometry::new(0x1000, 0x1000).unwrap());
            heap.begin_init().unwrap();
            heap.finish_init().unwrap();
            let layout = Layout::from_size_align(16, 8).unwrap();

            for context in [
                AllocationContext::AllocatorInternal,
                AllocationContext::NoKernelLock,
                AllocationContext::PanicOrHalt,
            ] {
                let _guard = allocation_context::enter(context);
                let ptr = heap.allocate(layout);
                assert!(ptr.is_null(), "expected null allocation in {context:?}");
            }
        });
    }
}
