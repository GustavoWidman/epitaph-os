use epitaph_boot::BootInfo;

use crate::{
    memory::{
        allocation_context,
        physical::{FreeError, InitError, PhysicalAddress, PhysicalPageAllocator},
    },
    sync::KernelLock,
};

struct PhysicalMemoryState {
    initialized: bool,
    allocator: PhysicalPageAllocator,
}

impl PhysicalMemoryState {
    const fn new() -> Self {
        Self {
            initialized: false,
            allocator: PhysicalPageAllocator::empty(),
        }
    }
}

static PHYSICAL_MEMORY: KernelLock<PhysicalMemoryState> =
    KernelLock::new(PhysicalMemoryState::new());

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PhysicalMemory {
    _private: (),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GlobalInitError {
    AlreadyInitialized,
    InvalidMemoryMap,
    AddressOverflow,
    TooManyRanges,
    TrackingCapacityExceeded,
    AccessFailed(AccessError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessError {
    ForbiddenContext,
    Busy,
    Uninitialized,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AllocateError {
    Access(AccessError),
    OutOfMemory,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PmmFreeError {
    Access(AccessError),
    Free(FreeError),
}

impl From<InitError> for GlobalInitError {
    fn from(value: InitError) -> Self {
        match value {
            InitError::InvalidMemoryMap => Self::InvalidMemoryMap,
            InitError::AddressOverflow => Self::AddressOverflow,
            InitError::TooManyRanges => Self::TooManyRanges,
            InitError::TrackingCapacityExceeded => Self::TrackingCapacityExceeded,
        }
    }
}

pub fn init(
    boot_info: &BootInfo,
    reserved_frames: &'static [u64],
) -> Result<PhysicalMemory, GlobalInitError> {
    let mut global = lock_physical_memory().map_err(GlobalInitError::AccessFailed)?;
    if global.initialized {
        return Err(GlobalInitError::AlreadyInitialized);
    }

    global
        .allocator
        .init_from_boot_info(boot_info, reserved_frames)?;
    global.initialized = true;
    Ok(PhysicalMemory { _private: () })
}

pub fn global() -> Option<PhysicalMemory> {
    try_global().ok()
}

pub fn try_global() -> Result<PhysicalMemory, AccessError> {
    let global = lock_physical_memory()?;
    if global.initialized {
        Ok(PhysicalMemory { _private: () })
    } else {
        Err(AccessError::Uninitialized)
    }
}

fn lock_physical_memory(
) -> Result<crate::sync::KernelLockGuard<'static, PhysicalMemoryState>, AccessError> {
    if !allocation_context::current_context().may_acquire_kernel_lock() {
        return Err(AccessError::ForbiddenContext);
    }
    Ok(PHYSICAL_MEMORY.lock())
}

impl PhysicalMemory {
    pub fn allocate_one(self) -> Option<PhysicalAddress> {
        self.try_allocate_one().ok()
    }

    pub fn try_allocate_one(self) -> Result<PhysicalAddress, AllocateError> {
        self.try_with_allocator(|allocator| allocator.allocate_one())
            .map_err(AllocateError::Access)
            .and_then(|page| page.ok_or(AllocateError::OutOfMemory))
    }

    pub fn free(self, page: PhysicalAddress) -> Result<(), PmmFreeError> {
        self.try_free(page)
    }

    pub fn try_free(self, page: PhysicalAddress) -> Result<(), PmmFreeError> {
        self.try_with_allocator(|allocator| allocator.free(page))
            .map_err(PmmFreeError::Access)
            .and_then(|result| result.map_err(PmmFreeError::Free))
    }

    pub fn range_count(self) -> usize {
        self.try_with_allocator(|allocator| allocator.range_count())
            .expect("physical memory manager must be accessible before use")
    }

    pub fn available_pages(self) -> Result<usize, InitError> {
        self.try_with_allocator(|allocator| allocator.available_pages())
            .expect("physical memory manager must be accessible before use")
    }

    fn try_with_allocator<R>(
        self,
        f: impl FnOnce(&mut PhysicalPageAllocator) -> R,
    ) -> Result<R, AccessError> {
        let mut global = lock_physical_memory()?;
        if !global.initialized {
            return Err(AccessError::Uninitialized);
        }
        Ok(f(&mut global.allocator))
    }
}

#[cfg(test)]
mod tests {
    use super::{AccessError, AllocateError, GlobalInitError, PhysicalMemory, PmmFreeError};
    use crate::memory::{
        allocation_context::{self, AllocationContext},
        physical::{InitError, PhysicalAddress},
    };

    #[test]
    fn global_init_error_maps_invalid_memory_map() {
        assert_eq!(
            GlobalInitError::from(InitError::InvalidMemoryMap),
            GlobalInitError::InvalidMemoryMap
        );
    }

    #[test]
    fn global_init_error_maps_address_overflow() {
        assert_eq!(
            GlobalInitError::from(InitError::AddressOverflow),
            GlobalInitError::AddressOverflow
        );
    }

    #[test]
    fn global_init_error_maps_too_many_ranges() {
        assert_eq!(
            GlobalInitError::from(InitError::TooManyRanges),
            GlobalInitError::TooManyRanges
        );
    }

    #[test]
    fn global_init_error_maps_tracking_capacity_exceeded() {
        assert_eq!(
            GlobalInitError::from(InitError::TrackingCapacityExceeded),
            GlobalInitError::TrackingCapacityExceeded
        );
    }

    #[test]
    fn global_init_error_can_report_access_failure() {
        assert_eq!(
            GlobalInitError::AccessFailed(AccessError::ForbiddenContext),
            GlobalInitError::AccessFailed(AccessError::ForbiddenContext)
        );
    }

    #[test]
    fn try_global_rejects_forbidden_context_before_locking() {
        allocation_context::with_test_context(|| {
            let _guard = allocation_context::enter(AllocationContext::NoKernelLock);

            assert_eq!(super::try_global(), Err(AccessError::ForbiddenContext));
        });
    }

    #[test]
    fn frame_operations_reject_forbidden_context_before_locking() {
        allocation_context::with_test_context(|| {
            let physical_memory = PhysicalMemory { _private: () };
            let _guard = allocation_context::enter(AllocationContext::NoKernelLock);

            assert_eq!(
                physical_memory.try_allocate_one(),
                Err(AllocateError::Access(AccessError::ForbiddenContext))
            );
            assert_eq!(
                physical_memory.try_free(PhysicalAddress::new(0x1000)),
                Err(PmmFreeError::Access(AccessError::ForbiddenContext))
            );
        });
    }
}
