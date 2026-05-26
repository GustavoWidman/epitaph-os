use epitaph_boot::BootInfo;

use crate::{
    memory::physical::{FreeError, InitError, PhysicalAddress, PhysicalPageAllocator},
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
    let mut global = PHYSICAL_MEMORY.lock();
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
    let global = PHYSICAL_MEMORY.lock();
    if global.initialized {
        Some(PhysicalMemory { _private: () })
    } else {
        None
    }
}

impl PhysicalMemory {
    pub fn allocate_one(self) -> Option<PhysicalAddress> {
        self.with_allocator(|allocator| allocator.allocate_one())
    }

    pub fn free(self, page: PhysicalAddress) -> Result<(), FreeError> {
        self.with_allocator(|allocator| allocator.free(page))
    }

    pub fn range_count(self) -> usize {
        self.with_allocator(|allocator| allocator.range_count())
    }

    pub fn available_pages(self) -> Result<usize, InitError> {
        self.with_allocator(|allocator| allocator.available_pages())
    }

    fn with_allocator<R>(self, f: impl FnOnce(&mut PhysicalPageAllocator) -> R) -> R {
        let mut global = PHYSICAL_MEMORY.lock();
        assert!(
            global.initialized,
            "physical memory manager must be initialized before use"
        );
        f(&mut global.allocator)
    }
}

#[cfg(test)]
mod tests {
    use super::GlobalInitError;
    use crate::memory::physical::InitError;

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
}
