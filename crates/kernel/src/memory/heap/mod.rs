mod core;

use ::core::{
    alloc::{GlobalAlloc, Layout},
    ptr::null_mut,
};

use epitaph_boot::BootInfo;

pub use self::core::HeapCoreStats;
use self::core::{AllocError, ArenaBounds, HeapCore};

const INITIAL_HEAP_PAGE_COUNT: usize = 1;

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

    const fn initial_page_count(self) -> usize {
        if self.page_count < INITIAL_HEAP_PAGE_COUNT {
            self.page_count
        } else {
            INITIAL_HEAP_PAGE_COUNT
        }
    }

    fn mapped_end_for_pages(self, page_count: usize) -> Result<usize, HeapInitError> {
        if page_count > self.page_count {
            return Err(HeapInitError::InvalidGeometry);
        }

        let byte_count = page_count
            .checked_mul(crate::memory::physical::PAGE_SIZE)
            .ok_or(HeapInitError::AddressOverflow)?;
        self.start
            .checked_add(byte_count)
            .ok_or(HeapInitError::AddressOverflow)
    }

    fn page_index_for_address(self, address: usize) -> Result<usize, HeapInitError> {
        if address < self.start || address > self.end {
            return Err(HeapInitError::AddressOverflow);
        }
        let offset = address - self.start;
        if !offset.is_multiple_of(crate::memory::physical::PAGE_SIZE) {
            return Err(HeapInitError::InvalidGeometry);
        }
        Ok(offset / crate::memory::physical::PAGE_SIZE)
    }

    fn page_rounded_end(self, required_end: usize) -> Result<usize, HeapInitError> {
        if required_end < self.start || required_end > self.end {
            return Err(HeapInitError::AddressOverflow);
        }
        let rounded = round_up(required_end, crate::memory::physical::PAGE_SIZE)
            .ok_or(HeapInitError::AddressOverflow)?;
        if rounded > self.end {
            return Err(HeapInitError::AddressOverflow);
        }
        Ok(rounded)
    }

    #[cfg(test)]
    const fn start(self) -> usize {
        self.start
    }

    #[cfg(test)]
    const fn end(self) -> usize {
        self.end
    }

    const fn page_count(self) -> usize {
        self.page_count
    }

    const fn bounds(self) -> ArenaBounds {
        ArenaBounds {
            start: self.start,
            end: self.end,
        }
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
    let result = prepare_heap_runtime(boot_info).and_then(|runtime| {
        let geometry = KERNEL_HEAP.geometry();
        let initial_page_count = geometry.initial_page_count();
        let mut mapping = HeapPageRunMapping::new(runtime.page_tables, runtime.physical_memory);
        map_heap_page_run(geometry, 0, initial_page_count, &mut mapping)?;
        KERNEL_HEAP.finish_init(runtime, initial_page_count)
    });
    if result.is_err() {
        KERNEL_HEAP.fail_init();
    }
    result
}

fn prepare_heap_runtime(boot_info: &BootInfo) -> Result<HeapRuntime, HeapInitError> {
    let translation_state = crate::arch::CurrentArch::mmu().translation_state();
    let tables = BootPageTables::from_boot_info(boot_info, translation_state);
    let page_tables = KernelPageTables::try_from_boot(tables)
        .map_err(|_| HeapInitError::PageTablesUnavailable)?;
    let physical_memory = pmm::try_global().map_err(map_physical_memory_access_error)?;
    Ok(HeapRuntime {
        page_tables,
        physical_memory,
        mapped_end: 0,
    })
}

pub fn is_initialized() -> bool {
    KERNEL_HEAP.is_initialized()
}

pub fn stats() -> Option<HeapCoreStats> {
    KERNEL_HEAP.stats()
}

#[derive(Clone, Copy)]
struct HeapRuntime {
    page_tables: KernelPageTables,
    physical_memory: pmm::PhysicalMemory,
    mapped_end: usize,
}

impl HeapRuntime {
    const fn mapped_end(self) -> usize {
        self.mapped_end
    }

    const fn with_mapped_end(self, mapped_end: usize) -> Self {
        Self {
            page_tables: self.page_tables,
            physical_memory: self.physical_memory,
            mapped_end,
        }
    }

    #[cfg(test)]
    fn for_tests(mapped_end: usize) -> Self {
        Self {
            page_tables: unsafe { ::core::mem::MaybeUninit::zeroed().assume_init() },
            physical_memory: unsafe { ::core::mem::MaybeUninit::zeroed().assume_init() },
            mapped_end,
        }
    }
}

fn map_heap_page_run(
    geometry: HeapGeometry,
    start_page_index: usize,
    end_page_index: usize,
    mapping: &mut impl HeapPageRunMappingOps,
) -> Result<(), HeapInitError> {
    if start_page_index > end_page_index || end_page_index > geometry.page_count() {
        return Err(HeapInitError::InvalidGeometry);
    }

    let mut transaction = HeapPageRunTransaction::new(end_page_index - start_page_index)?;

    for page_index in start_page_index..end_page_index {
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

impl HeapPageRunMapping {
    const fn new(page_tables: KernelPageTables, physical_memory: pmm::PhysicalMemory) -> Self {
        Self {
            page_tables,
            physical_memory,
        }
    }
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

fn round_up(value: usize, align: usize) -> Option<usize> {
    let mask = align.checked_sub(1)?;
    value.checked_add(mask).map(|value| value & !mask)
}

#[derive(Clone, Copy)]
struct HeapPageRunTransaction {
    entries: [HeapPageRunEntry; HEAP_PAGE_COUNT],
    capacity: usize,
    len: usize,
}

impl HeapPageRunTransaction {
    const fn new(capacity: usize) -> Result<Self, HeapInitError> {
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
            state: KernelLock::new(HeapState::new()),
        }
    }

    const fn geometry(&self) -> HeapGeometry {
        self.geometry
    }

    fn begin_init(&self) -> Result<(), HeapInitError> {
        let mut state = self.state.lock();
        match state.phase {
            HeapPhase::Uninitialized => {
                state.phase = HeapPhase::Initializing;
                Ok(())
            }
            HeapPhase::Initializing | HeapPhase::Ready => Err(HeapInitError::AlreadyInitialized),
            HeapPhase::Failed => Err(HeapInitError::InitializationFailed),
        }
    }

    fn finish_init(
        &self,
        runtime: HeapRuntime,
        initial_page_count: usize,
    ) -> Result<(), HeapInitError> {
        let mut state = self.state.lock();
        match state.phase {
            HeapPhase::Initializing => {
                let metadata = HeapMetadata::new(self.geometry, runtime, initial_page_count)?;
                state.metadata = Some(metadata);
                state.phase = HeapPhase::Ready;
                Ok(())
            }
            HeapPhase::Uninitialized | HeapPhase::Ready => Err(HeapInitError::AlreadyInitialized),
            HeapPhase::Failed => Err(HeapInitError::InitializationFailed),
        }
    }

    #[cfg(test)]
    fn finish_init_for_tests(&self) -> Result<(), HeapInitError> {
        let mut state = self.state.lock();
        match state.phase {
            HeapPhase::Initializing => {
                state.metadata = Some(HeapMetadata::new_for_tests(self.geometry)?);
                state.phase = HeapPhase::Ready;
                Ok(())
            }
            HeapPhase::Uninitialized | HeapPhase::Ready => Err(HeapInitError::AlreadyInitialized),
            HeapPhase::Failed => Err(HeapInitError::InitializationFailed),
        }
    }

    fn fail_init(&self) {
        let mut state = self.state.lock();
        if matches!(state.phase, HeapPhase::Initializing) {
            state.phase = HeapPhase::Failed;
        }
    }

    fn is_initialized(&self) -> bool {
        matches!(self.state.lock().phase, HeapPhase::Ready)
    }

    fn stats(&self) -> Option<HeapCoreStats> {
        if !allocation_context::current_context().may_acquire_kernel_lock() {
            return None;
        }

        let state = self.state.lock();
        match (state.metadata, state.phase) {
            (Some(metadata), HeapPhase::Ready) => Some(metadata.allocator.stats()),
            _ => None,
        }
    }

    fn allocate(&self, layout: Layout) -> *mut u8 {
        if !allocation_context::current_context().may_allocate_from_global_heap() {
            return null_mut();
        }

        let mut state = self.state.lock();
        let phase = state.phase;
        match (&mut state.metadata, phase) {
            (Some(metadata), HeapPhase::Ready) => metadata.allocate(self.geometry, layout),
            _ => null_mut(),
        }
    }

    fn deallocate(&self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() {
            return;
        }
        let context = allocation_context::current_context();
        if !context.may_acquire_kernel_lock() {
            panic!(
                "kernel heap deallocation requires kernel lock context for ptr={ptr:p}, layout={layout:?}, context={context:?}"
            );
        }

        let Some(ptr) = ::core::ptr::NonNull::new(ptr) else {
            return;
        };
        let mut state = self.state.lock();
        let phase = state.phase;
        if let (Some(metadata), HeapPhase::Ready) = (&mut state.metadata, phase) {
            if let Err(err) = metadata.deallocate(ptr, layout) {
                panic!(
                    "kernel heap deallocation failed for ptr={ptr:p}, layout={layout:?}: {err:?}"
                );
            }
        }
    }
}

#[derive(Clone, Copy)]
struct HeapState {
    phase: HeapPhase,
    metadata: Option<HeapMetadata>,
}

impl HeapState {
    const fn new() -> Self {
        Self {
            phase: HeapPhase::Uninitialized,
            metadata: None,
        }
    }
}

#[derive(Clone, Copy)]
enum HeapPhase {
    Uninitialized,
    Initializing,
    Ready,
    Failed,
}

#[derive(Clone, Copy)]
struct HeapMetadata {
    allocator: HeapCore,
    runtime: HeapRuntime,
}

impl HeapMetadata {
    fn new(
        geometry: HeapGeometry,
        runtime: HeapRuntime,
        initial_page_count: usize,
    ) -> Result<Self, HeapInitError> {
        let mapped_end = geometry.mapped_end_for_pages(initial_page_count)?;
        let allocator =
            HeapCore::new(geometry.bounds(), mapped_end).map_err(map_core_alloc_error)?;
        Ok(Self {
            allocator,
            runtime: runtime.with_mapped_end(mapped_end),
        })
    }

    #[cfg(test)]
    fn new_for_tests(geometry: HeapGeometry) -> Result<Self, HeapInitError> {
        let mapped_end = geometry.mapped_end_for_pages(geometry.initial_page_count())?;
        let allocator =
            HeapCore::new(geometry.bounds(), mapped_end).map_err(map_core_alloc_error)?;
        Ok(Self {
            allocator,
            runtime: HeapRuntime::for_tests(mapped_end),
        })
    }

    fn allocate(&mut self, geometry: HeapGeometry, layout: Layout) -> *mut u8 {
        self.allocate_with_growth(geometry, layout, |metadata, geometry, required_end| {
            metadata.grow(geometry, required_end)
        })
    }

    fn deallocate(
        &mut self,
        ptr: ::core::ptr::NonNull<u8>,
        layout: Layout,
    ) -> Result<(), AllocError> {
        self.allocator.deallocate(ptr, layout)
    }

    #[cfg(test)]
    fn allocate_with_mapping_for_tests(
        &mut self,
        geometry: HeapGeometry,
        layout: Layout,
        mapping: &mut impl HeapPageRunMappingOps,
    ) -> *mut u8 {
        self.allocate_with_growth(geometry, layout, |metadata, geometry, required_end| {
            metadata.grow_with_mapping(geometry, required_end, mapping)
        })
    }

    fn allocate_with_growth<F>(
        &mut self,
        geometry: HeapGeometry,
        layout: Layout,
        mut grow: F,
    ) -> *mut u8
    where
        F: FnMut(&mut Self, HeapGeometry, usize) -> Result<(), HeapInitError>,
    {
        match self.allocator.allocate(layout) {
            Ok(allocation) => allocation.ptr.as_ptr(),
            Err(AllocError::NeedsGrowth { required_end }) => {
                if grow(self, geometry, required_end).is_err() {
                    return null_mut();
                }
                match self.allocator.allocate(layout) {
                    Ok(allocation) => allocation.ptr.as_ptr(),
                    Err(_) => null_mut(),
                }
            }
            Err(_) => null_mut(),
        }
    }

    fn grow(&mut self, geometry: HeapGeometry, required_end: usize) -> Result<(), HeapInitError> {
        let mut mapping =
            HeapPageRunMapping::new(self.runtime.page_tables, self.runtime.physical_memory);
        self.grow_with_mapping(geometry, required_end, &mut mapping)
    }

    fn grow_with_mapping(
        &mut self,
        geometry: HeapGeometry,
        required_end: usize,
        mapping: &mut impl HeapPageRunMappingOps,
    ) -> Result<(), HeapInitError> {
        let _context =
            allocation_context::enter(allocation_context::AllocationContext::AllocatorGrowth);
        let mapped_end = geometry.page_rounded_end(required_end)?;
        self.allocator
            .validate_growth(mapped_end)
            .map_err(map_core_alloc_error)?;
        let start_page_index = geometry.page_index_for_address(self.runtime.mapped_end())?;
        let end_page_index = geometry.page_index_for_address(mapped_end)?;
        if start_page_index != end_page_index {
            map_heap_page_run(geometry, start_page_index, end_page_index, mapping)?;
        }
        self.allocator
            .commit_growth(mapped_end)
            .map_err(map_core_alloc_error)?;
        self.runtime = self.runtime.with_mapped_end(mapped_end);
        Ok(())
    }
}

const fn map_core_alloc_error(err: AllocError) -> HeapInitError {
    if matches!(
        err,
        AllocError::InvalidArena | AllocError::InvalidMappedExtent
    ) {
        HeapInitError::InvalidGeometry
    } else if matches!(err, AllocError::AddressOverflow) {
        HeapInitError::AddressOverflow
    } else {
        HeapInitError::OutOfMemory
    }
}

#[cfg(test)]
mod tests {
    use super::{
        cleanup_unrecorded_mapping,
        core::{FREE_LIST_CAPACITY, SLAB_RUN_SIZE},
        heap_page, kernel_heap_geometry, map_heap_page_run, GlobalKernelAllocator, HeapGeometry,
        HeapInitError, HeapMetadata, HeapPageRunMappingOps, HeapPageRunTransaction, KernelHeap,
        HEAP_BASE, HEAP_PAGE_COUNT, HEAP_SIZE,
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
    fn kernel_heap_allocates_without_being_global_allocator() {
        allocation_context::with_test_context(|| {
            let heap = KernelHeap::new(HeapGeometry::new(0x1000, 0x1000).unwrap());
            let layout = Layout::from_size_align(16, 8).unwrap();

            heap.begin_init().unwrap();
            heap.finish_init_for_tests().unwrap();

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
            heap.finish_init_for_tests().unwrap();

            let ptr = allocator.alloc_from(&heap, layout);

            assert!(!ptr.is_null());
        });
    }

    #[test]
    fn kernel_heap_reuses_freed_allocation() {
        allocation_context::with_test_context(|| {
            let heap = KernelHeap::new(HeapGeometry::new(0x1000, 0x1000).unwrap());
            let layout = Layout::from_size_align(32, 8).unwrap();

            heap.begin_init().unwrap();
            heap.finish_init_for_tests().unwrap();

            let first = heap.allocate(layout);
            heap.deallocate(first, layout);
            let second = heap.allocate(layout);

            assert_eq!(second, first);
        });
    }

    #[test]
    fn global_allocator_wrapper_deallocates_from_initialized_heap() {
        allocation_context::with_test_context(|| {
            let geometry = HeapGeometry::new(0x2000, 0x2000).unwrap();
            let heap = KernelHeap::new(geometry);
            let allocator = GlobalKernelAllocator::new();
            let layout = Layout::from_size_align(16, 8).unwrap();

            heap.begin_init().unwrap();
            heap.finish_init_for_tests().unwrap();

            let first = allocator.alloc_from(&heap, layout);
            allocator.dealloc_from(&heap, first, layout);
            let second = allocator.alloc_from(&heap, layout);

            assert_eq!(second, first);
        });
    }

    #[test]
    fn deallocate_before_init_and_null_pointer_are_noops() {
        allocation_context::with_test_context(|| {
            let heap = KernelHeap::new(HeapGeometry::new(0x1000, 0x1000).unwrap());
            let layout = Layout::from_size_align(16, 8).unwrap();

            heap.deallocate(::core::ptr::null_mut(), layout);
            heap.deallocate(0x1000 as *mut u8, layout);

            heap.begin_init().unwrap();
            heap.finish_init_for_tests().unwrap();
            let ptr = heap.allocate(layout);

            assert_eq!(ptr as usize, 0x1000);
        });
    }

    #[test]
    #[should_panic(expected = "kernel heap deallocation requires kernel lock context")]
    fn deallocate_panics_in_forbidden_contexts() {
        allocation_context::with_test_context(|| {
            let heap = KernelHeap::new(HeapGeometry::new(0x1000, 0x1000).unwrap());
            let layout = Layout::from_size_align(16, 8).unwrap();

            heap.begin_init().unwrap();
            heap.finish_init_for_tests().unwrap();

            let first = heap.allocate(layout);
            let _guard = allocation_context::enter(AllocationContext::NoKernelLock);
            heap.deallocate(first, layout);
        });
    }

    #[test]
    fn deallocate_null_pointer_is_noop_in_forbidden_contexts() {
        allocation_context::with_test_context(|| {
            let heap = KernelHeap::new(HeapGeometry::new(0x1000, 0x1000).unwrap());
            let layout = Layout::from_size_align(16, 8).unwrap();

            heap.begin_init().unwrap();
            heap.finish_init_for_tests().unwrap();

            let _guard = allocation_context::enter(AllocationContext::NoKernelLock);
            heap.deallocate(::core::ptr::null_mut(), layout);
        });
    }

    #[test]
    fn deallocate_in_allocator_growth_context_reuses_memory() {
        allocation_context::with_test_context(|| {
            let heap = KernelHeap::new(HeapGeometry::new(0x1000, 0x1000).unwrap());
            let layout = Layout::from_size_align(16, 8).unwrap();

            heap.begin_init().unwrap();
            heap.finish_init_for_tests().unwrap();

            let first = heap.allocate(layout);
            {
                let _guard = allocation_context::enter(AllocationContext::AllocatorGrowth);
                heap.deallocate(first, layout);
            }
            let second = heap.allocate(layout);

            assert_eq!(second, first);
        });
    }

    #[test]
    #[should_panic(expected = "kernel heap deallocation failed")]
    fn global_allocator_deallocate_panics_when_free_list_is_full() {
        allocation_context::with_test_context(|| {
            let heap = KernelHeap::new(HeapGeometry::new(0x1000, 0x1_f000).unwrap());
            let geometry = heap.geometry();
            let allocator = GlobalKernelAllocator::new();
            let layout = Layout::from_size_align(1, 512).unwrap();
            let mut allocations = [::core::ptr::null_mut(); FREE_LIST_CAPACITY * 2 + 1];

            heap.begin_init().unwrap();
            heap.finish_init_for_tests().unwrap();
            {
                let mut state = heap.state.lock();
                let metadata = state.metadata.as_mut().unwrap();
                metadata.allocator.commit_growth(geometry.end()).unwrap();
            }

            for slot in &mut allocations {
                *slot = allocator.alloc_from(&heap, layout);
                assert!(!slot.is_null());
            }

            for ptr in allocations.iter().step_by(2).take(FREE_LIST_CAPACITY) {
                allocator.dealloc_from(&heap, *ptr, layout);
            }

            allocator.dealloc_from(&heap, allocations[FREE_LIST_CAPACITY * 2], layout);
        });
    }

    #[test]
    fn mapping_failure_rolls_back_allocated_heap_frames() {
        let mut mapping =
            TestHeapPageRunMapping::with_mapping_failure(HEAP_PAGE_COUNT as u64 + 4, 3);
        let before_pages = mapping.allocator.available_pages().unwrap();

        let result = map_heap_page_run(
            kernel_heap_geometry(),
            0,
            kernel_heap_geometry().page_count(),
            &mut mapping,
        );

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

        let result = map_heap_page_run(
            kernel_heap_geometry(),
            0,
            kernel_heap_geometry().page_count(),
            &mut mapping,
        );

        assert_eq!(result, Err(HeapInitError::OutOfMemory));
        assert_eq!(mapping.allocator.available_pages().unwrap(), before_pages);
        assert_eq!(mapping.mapped_count, 0);
    }

    #[test]
    fn mapping_failure_rolls_back_mapped_frames_before_reporting_current_free_failure() {
        let mut mapping =
            TestHeapPageRunMapping::with_mapping_and_free_failure(HEAP_PAGE_COUNT as u64 + 4, 3, 3);
        let before_pages = mapping.allocator.available_pages().unwrap();

        let result = map_heap_page_run(
            kernel_heap_geometry(),
            0,
            kernel_heap_geometry().page_count(),
            &mut mapping,
        );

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
        let mut transaction = HeapPageRunTransaction::new(geometry.page_count()).unwrap();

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
        let mut transaction = HeapPageRunTransaction::new(geometry.page_count()).unwrap();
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
        let mut transaction = HeapPageRunTransaction::new(geometry.page_count()).unwrap();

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
            HeapPageRunTransaction::new(geometry.page_count()),
            Err(HeapInitError::InvalidGeometry)
        ));
    }

    #[test]
    fn kernel_heap_allocates_in_normal_kernel_context() {
        allocation_context::with_test_context(|| {
            let heap = KernelHeap::new(HeapGeometry::new(0x1000, 0x1000).unwrap());
            heap.begin_init().unwrap();
            heap.finish_init_for_tests().unwrap();
            let layout = Layout::from_size_align(16, 8).unwrap();

            let ptr = heap.allocate(layout);

            assert!(!ptr.is_null());
        });
    }

    #[test]
    fn kernel_heap_returns_null_when_context_forbids_global_heap() {
        allocation_context::with_test_context(|| {
            let heap = KernelHeap::new(HeapGeometry::new(0x1000, 0x1000).unwrap());
            heap.begin_init().unwrap();
            heap.finish_init_for_tests().unwrap();
            let layout = Layout::from_size_align(16, 8).unwrap();

            for context in [
                AllocationContext::AllocatorInternal,
                AllocationContext::AllocatorGrowth,
                AllocationContext::NoKernelLock,
                AllocationContext::PanicOrHalt,
            ] {
                let _guard = allocation_context::enter(context);
                let ptr = heap.allocate(layout);
                assert!(ptr.is_null(), "expected null allocation in {context:?}");
            }
        });
    }

    #[test]
    fn small_slab_allocation_triggers_runtime_page_growth() {
        allocation_context::with_test_context(|| {
            let geometry = HeapGeometry::new(HEAP_BASE, HEAP_SIZE).unwrap();
            let mut metadata = HeapMetadata::new_for_tests(geometry).unwrap();
            let mut mapping = TestHeapPageRunMapping::new(HEAP_PAGE_COUNT as u64 + 4);
            let layout = Layout::from_size_align(16, 8).unwrap();
            let initial_pages = mapping.allocator.available_pages().unwrap();

            let ptr = metadata.allocate_with_mapping_for_tests(geometry, layout, &mut mapping);

            assert!(!ptr.is_null());
            assert_eq!(ptr as usize, HEAP_BASE as usize);
            assert_eq!(mapping.mapped_count, 0);

            for _ in 1..(SLAB_RUN_SIZE / 16) {
                assert!(!metadata
                    .allocate_with_mapping_for_tests(geometry, layout, &mut mapping)
                    .is_null());
            }

            let grown = metadata.allocate_with_mapping_for_tests(geometry, layout, &mut mapping);
            assert_eq!(grown as usize, HEAP_BASE as usize + SLAB_RUN_SIZE);
            assert_eq!(mapping.mapped_count, 1);
            assert_eq!(
                mapping.allocator.available_pages().unwrap(),
                initial_pages - 1
            );
            let expected_page = heap_page(geometry, geometry.initial_page_count()).unwrap();
            assert_eq!(mapping.mapped_pages[0], Some(expected_page));
        });
    }

    #[test]
    fn failed_small_slab_growth_does_not_register_or_reuse_unmapped_page() {
        allocation_context::with_test_context(|| {
            let geometry = HeapGeometry::new(HEAP_BASE, HEAP_SIZE).unwrap();
            let mut metadata = HeapMetadata::new_for_tests(geometry).unwrap();
            let mut failing_mapping =
                TestHeapPageRunMapping::with_allocation_failure(HEAP_PAGE_COUNT as u64 + 4, 0);
            let layout = Layout::from_size_align(16, 8).unwrap();

            for _ in 0..(SLAB_RUN_SIZE / 16) {
                assert!(!metadata
                    .allocate_with_mapping_for_tests(geometry, layout, &mut failing_mapping)
                    .is_null());
            }

            let failed =
                metadata.allocate_with_mapping_for_tests(geometry, layout, &mut failing_mapping);
            assert!(failed.is_null());
            assert_eq!(failing_mapping.mapped_count, 0);

            let mut mapping = TestHeapPageRunMapping::new(HEAP_PAGE_COUNT as u64 + 4);
            let grown = metadata.allocate_with_mapping_for_tests(geometry, layout, &mut mapping);
            assert_eq!(grown as usize, HEAP_BASE as usize + SLAB_RUN_SIZE);
            assert_eq!(mapping.mapped_count, 1);
        });
    }

    #[test]
    fn growth_prevalidation_avoids_mapping_when_commit_would_fail() {
        allocation_context::with_test_context(|| {
            let geometry = HeapGeometry::new(HEAP_BASE, HEAP_SIZE).unwrap();
            let mut metadata = HeapMetadata::new_for_tests(geometry).unwrap();
            let before_runtime_end = metadata.runtime.mapped_end();
            metadata.allocator.commit_growth(geometry.end()).unwrap();
            let mut mapping = TestHeapPageRunMapping::new(HEAP_PAGE_COUNT as u64 + 4);
            let before_available = mapping.allocator.available_pages().unwrap();

            let result = metadata.grow_with_mapping(
                geometry,
                before_runtime_end + crate::memory::physical::PAGE_SIZE,
                &mut mapping,
            );

            assert_eq!(result, Err(HeapInitError::InvalidGeometry));
            assert_eq!(mapping.mapped_count, 0);
            assert_eq!(
                mapping.allocator.available_pages().unwrap(),
                before_available
            );
            assert_eq!(metadata.runtime.mapped_end(), before_runtime_end);
        });
    }

    #[test]
    fn runtime_growth_maps_additional_pages_without_global_heap_recursion() {
        allocation_context::with_test_context(|| {
            let geometry = HeapGeometry::new(HEAP_BASE, HEAP_SIZE).unwrap();
            let heap = KernelHeap::new(geometry);
            let layout =
                Layout::from_size_align(crate::memory::physical::PAGE_SIZE + 16, 8).unwrap();

            heap.begin_init().unwrap();
            heap.finish_init_for_tests().unwrap();

            let _guard = allocation_context::enter(AllocationContext::AllocatorGrowth);
            let ptr = heap.allocate(layout);

            assert!(ptr.is_null());
        });

        allocation_context::with_test_context(|| {
            let geometry = HeapGeometry::new(HEAP_BASE, HEAP_SIZE).unwrap();
            let mut metadata = HeapMetadata::new_for_tests(geometry).unwrap();
            let mut mapping = TestHeapPageRunMapping::new(HEAP_PAGE_COUNT as u64 + 4);
            let layout =
                Layout::from_size_align(crate::memory::physical::PAGE_SIZE + 16, 8).unwrap();
            let initial_pages = mapping.allocator.available_pages().unwrap();

            let ptr = metadata.allocate_with_mapping_for_tests(geometry, layout, &mut mapping);

            assert!(!ptr.is_null());
            assert_eq!(mapping.mapped_count, 1);
            assert_eq!(
                mapping.allocator.available_pages().unwrap(),
                initial_pages - 1
            );
            let expected_page = heap_page(geometry, geometry.initial_page_count()).unwrap();
            assert_eq!(mapping.mapped_pages[0], Some(expected_page));
        });
    }
}
