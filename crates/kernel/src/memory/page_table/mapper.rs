use core::ops::{BitOr, BitOrAssign};

use crate::{
    arch::{
        contract::{page_table::PageTable as _, Arch},
        CurrentArch,
    },
    memory::{
        physical::PhysicalAddress,
        pmm,
        vm::{PageSize, VirtualPage},
    },
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapFlags(u8);

impl MapFlags {
    pub const WRITABLE: Self = Self(1 << 0);
    pub const EXECUTABLE: Self = Self(1 << 1);

    pub const fn empty() -> Self {
        Self(0)
    }

    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    pub const fn writable(self) -> bool {
        self.contains(Self::WRITABLE)
    }

    pub const fn executable(self) -> bool {
        self.contains(Self::EXECUTABLE)
    }
}

impl BitOr for MapFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for MapFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapError {
    UnsupportedPageSize,
    UnalignedFrame,
    AlreadyMapped,
    UnsupportedAddress,
    PhysicalMemoryUnavailable,
    OutOfMemory,
    AllocationFailed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnmapError {
    UnsupportedPageSize,
    UnsupportedAddress,
    NotMapped,
    NotLeaf,
    PhysicalMemoryUnavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapFlush {
    page: VirtualPage,
}

impl MapFlush {
    // Flush before reusing the mapped virtual page.
    pub(crate) const fn new(page: VirtualPage) -> Self {
        Self { page }
    }

    pub fn page(self) -> VirtualPage {
        self.page
    }

    pub fn flush_for<A: Arch>(self) {
        <A as Arch>::page_table().flush_page(self.page)
    }

    pub fn flush(self) {
        self.flush_for::<CurrentArch>()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnmapFlush {
    page: VirtualPage,
}

impl UnmapFlush {
    // Flush before reusing the unmapped virtual page or returned frame.
    pub(crate) const fn new(page: VirtualPage) -> Self {
        Self { page }
    }

    pub fn page(self) -> VirtualPage {
        self.page
    }

    pub fn flush_for<A: Arch>(self) {
        <A as Arch>::page_table().flush_page(self.page)
    }

    pub fn flush(self) {
        self.flush_for::<CurrentArch>()
    }
}

pub(crate) unsafe fn map_page_for_arch<A: Arch>(
    root: crate::memory::vm::PageTableRoot,
    page: VirtualPage,
    frame: PhysicalAddress,
    flags: MapFlags,
) -> Result<MapFlush, MapError> {
    if page.size() != PageSize::Size4KiB {
        return Err(MapError::UnsupportedPageSize);
    }
    if !frame.is_page_aligned() {
        return Err(MapError::UnalignedFrame);
    }

    let pmm = pmm::global().ok_or(MapError::PhysicalMemoryUnavailable)?;
    unsafe {
        <A as Arch>::page_table().map_page(root, page, frame, flags, pmm)?;
    }
    Ok(MapFlush::new(page))
}

pub(crate) unsafe fn unmap_page_for_arch<A: Arch>(
    root: crate::memory::vm::PageTableRoot,
    page: VirtualPage,
) -> Result<(PhysicalAddress, UnmapFlush), UnmapError> {
    if page.size() != PageSize::Size4KiB {
        return Err(UnmapError::UnsupportedPageSize);
    }

    let _ = pmm::global().ok_or(UnmapError::PhysicalMemoryUnavailable)?;
    let frame = unsafe { <A as Arch>::page_table().unmap_page(root, page)? };
    Ok((frame, UnmapFlush::new(page)))
}

#[cfg(test)]
mod tests {
    use super::MapFlags;

    #[test]
    fn combines_mapping_flags() {
        let flags = MapFlags::WRITABLE | MapFlags::EXECUTABLE;

        assert!(flags.writable());
        assert!(flags.executable());
    }

    #[test]
    fn empty_mapping_flags_clear_optional_bits() {
        let flags = MapFlags::empty();

        assert!(!flags.writable());
        assert!(!flags.executable());
    }
}
