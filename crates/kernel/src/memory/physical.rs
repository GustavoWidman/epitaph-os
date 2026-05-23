use core::mem;

use epitaph_boot::{
    BootInfo, EfiMemoryDescriptor, PAGE_TABLE_OWNERSHIP_FIRMWARE_ACTIVE_RESERVED,
    UEFI_MEMORY_DESCRIPTOR_VERSION, UEFI_MEMORY_TYPE_CONVENTIONAL,
};

pub const PAGE_SIZE: usize = 4096;
const PAGE_SIZE_U64: u64 = PAGE_SIZE as u64;
const MAX_PAGE_RANGES: usize = 128;
const MAX_TRACKED_ALLOCATIONS: usize = 256;
const MAX_EXCLUSION_RANGES: usize = 32;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct PhysicalAddress(u64);

impl PhysicalAddress {
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    pub const fn as_u64(self) -> u64 {
        self.0
    }

    pub const fn is_page_aligned(self) -> bool {
        self.0 & (PAGE_SIZE_U64 - 1) == 0
    }

    pub const fn align_down(self) -> Self {
        Self(self.0 & !(PAGE_SIZE_U64 - 1))
    }

    pub fn align_up(self) -> Option<Self> {
        self.0
            .checked_add(PAGE_SIZE_U64 - 1)
            .map(|value| Self(value & !(PAGE_SIZE_U64 - 1)))
    }

    pub fn checked_add(self, bytes: u64) -> Option<Self> {
        self.0.checked_add(bytes).map(Self)
    }
}

#[derive(Clone, Copy, Debug)]
struct PageTablePages {
    ptr: usize,
    len: usize,
}

impl PageTablePages {
    const fn empty() -> Self {
        Self { ptr: 0, len: 0 }
    }

    fn from_boot_info(boot_info: &BootInfo) -> Result<Self, InitError> {
        if (boot_info.page_table_pages_ptr == 0) != (boot_info.page_table_pages_len == 0) {
            return Err(InitError::InvalidMemoryMap);
        }

        if boot_info.page_table_pages_ptr == 0 {
            if boot_info.page_table_root != 0
                || boot_info.page_table_ownership == PAGE_TABLE_OWNERSHIP_FIRMWARE_ACTIVE_RESERVED
            {
                return Err(InitError::InvalidMemoryMap);
            }
            return Ok(Self::empty());
        }

        if boot_info.page_table_root == 0
            || !PhysicalAddress::new(boot_info.page_table_root).is_page_aligned()
        {
            return Err(InitError::InvalidMemoryMap);
        }

        if boot_info.page_table_page_size != PAGE_SIZE_U64
            || !boot_info
                .page_table_pages_ptr
                .is_multiple_of(mem::align_of::<u64>())
        {
            return Err(InitError::InvalidMemoryMap);
        }

        let bytes = boot_info
            .page_table_pages_len
            .checked_mul(mem::size_of::<u64>())
            .ok_or(InitError::AddressOverflow)?;
        let end = boot_info
            .page_table_pages_ptr
            .checked_add(bytes)
            .ok_or(InitError::AddressOverflow)?;
        if end <= boot_info.page_table_pages_ptr {
            return Err(InitError::InvalidMemoryMap);
        }

        let pages = Self {
            ptr: boot_info.page_table_pages_ptr,
            len: boot_info.page_table_pages_len,
        };
        let page_slice = pages.as_slice();
        if !page_slice.contains(&boot_info.page_table_root) {
            return Err(InitError::InvalidMemoryMap);
        }
        for (index, page) in page_slice.iter().enumerate() {
            if !PhysicalAddress::new(*page).is_page_aligned() {
                return Err(InitError::InvalidMemoryMap);
            }
            if page_slice[index + 1..].contains(page) {
                return Err(InitError::InvalidMemoryMap);
            }
        }
        Ok(pages)
    }

    fn contains(self, page: PhysicalAddress) -> bool {
        self.as_slice().contains(&page.as_u64())
    }

    fn count_in_range(self, range: PageRange) -> Result<usize, InitError> {
        self.as_slice().iter().try_fold(0usize, |count, page| {
            let page = PhysicalAddress::new(*page);
            if range.contains(page) {
                count.checked_add(1).ok_or(InitError::AddressOverflow)
            } else {
                Ok(count)
            }
        })
    }

    fn as_slice(self) -> &'static [u64] {
        if self.len == 0 {
            &[]
        } else {
            unsafe { core::slice::from_raw_parts(self.ptr as *const u64, self.len) }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PageRange {
    start: PhysicalAddress,
    end: PhysicalAddress,
}

impl PageRange {
    pub const fn empty() -> Self {
        Self {
            start: PhysicalAddress::new(0),
            end: PhysicalAddress::new(0),
        }
    }

    pub const fn start(self) -> PhysicalAddress {
        self.start
    }

    pub const fn end(self) -> PhysicalAddress {
        self.end
    }

    pub const fn is_empty(self) -> bool {
        self.start.as_u64() >= self.end.as_u64()
    }

    pub fn page_count(self) -> Result<usize, InitError> {
        let bytes = self
            .end
            .as_u64()
            .checked_sub(self.start.as_u64())
            .ok_or(InitError::AddressOverflow)?;
        usize::try_from(bytes / PAGE_SIZE_U64).map_err(|_| InitError::AddressOverflow)
    }

    fn contains(self, page: PhysicalAddress) -> bool {
        self.start.as_u64() <= page.as_u64() && page.as_u64() < self.end.as_u64()
    }

    fn from_aligned_bounds(start: PhysicalAddress, end: PhysicalAddress) -> Self {
        if start.as_u64() >= end.as_u64() {
            Self::empty()
        } else {
            Self { start, end }
        }
    }

    fn split_excluding(self, exclusion: Self) -> [Self; 2] {
        if self.is_empty()
            || exclusion.is_empty()
            || self.end.as_u64() <= exclusion.start.as_u64()
            || exclusion.end.as_u64() <= self.start.as_u64()
        {
            return [self, Self::empty()];
        }

        let left_end = self.end.as_u64().min(exclusion.start.as_u64());
        let right_start = self.start.as_u64().max(exclusion.end.as_u64());

        [
            Self::from_aligned_bounds(self.start, PhysicalAddress::new(left_end)),
            Self::from_aligned_bounds(PhysicalAddress::new(right_start), self.end),
        ]
    }

    fn can_merge(self, other: Self) -> bool {
        !self.is_empty()
            && !other.is_empty()
            && self.start.as_u64() <= other.end.as_u64()
            && other.start.as_u64() <= self.end.as_u64()
    }

    fn merge(self, other: Self) -> Self {
        let start = self.start.as_u64().min(other.start.as_u64());
        let end = self.end.as_u64().max(other.end.as_u64());
        Self::from_aligned_bounds(PhysicalAddress::new(start), PhysicalAddress::new(end))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitError {
    InvalidMemoryMap,
    AddressOverflow,
    TooManyRanges,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AllocateError {
    TrackingCapacityExceeded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FreeError {
    Unaligned,
    NotOwned,
    NotAllocated,
    TooManyRanges,
}

#[derive(Clone, Copy, Debug)]
pub struct BootMemoryMap {
    ptr: *const u8,
    len: usize,
    desc_size: usize,
}

impl BootMemoryMap {
    pub fn from_boot_info(boot_info: &BootInfo) -> Result<Self, InitError> {
        if boot_info.memory_map_desc_version != UEFI_MEMORY_DESCRIPTOR_VERSION
            || boot_info.memory_map_ptr == 0
            || boot_info.memory_map_len == 0
            || boot_info.memory_map_desc_size < mem::size_of::<EfiMemoryDescriptor>()
            || !boot_info
                .memory_map_len
                .is_multiple_of(boot_info.memory_map_desc_size)
        {
            return Err(InitError::InvalidMemoryMap);
        }

        let end = boot_info
            .memory_map_ptr
            .checked_add(boot_info.memory_map_len)
            .ok_or(InitError::AddressOverflow)?;
        if end <= boot_info.memory_map_ptr {
            return Err(InitError::InvalidMemoryMap);
        }

        Ok(Self {
            ptr: boot_info.memory_map_ptr as *const u8,
            len: boot_info.memory_map_len,
            desc_size: boot_info.memory_map_desc_size,
        })
    }

    pub fn descriptor_count(self) -> usize {
        self.len / self.desc_size
    }

    pub fn descriptors(self) -> BootMemoryMapIter {
        BootMemoryMapIter {
            map: self,
            index: 0,
        }
    }
}

pub struct BootMemoryMapIter {
    map: BootMemoryMap,
    index: usize,
}

impl Iterator for BootMemoryMapIter {
    type Item = Result<EfiMemoryDescriptor, InitError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.index == self.map.descriptor_count() {
            return None;
        }

        let offset = match self.index.checked_mul(self.map.desc_size) {
            Some(offset) => offset,
            None => return Some(Err(InitError::AddressOverflow)),
        };
        self.index += 1;

        let ptr = unsafe { self.map.ptr.add(offset).cast::<EfiMemoryDescriptor>() };
        Some(Ok(unsafe { ptr.read_unaligned() }))
    }
}

#[derive(Debug)]
pub struct PhysicalPageAllocator {
    free_ranges: [PageRange; MAX_PAGE_RANGES],
    free_range_count: usize,
    managed_ranges: [PageRange; MAX_PAGE_RANGES],
    managed_range_count: usize,
    allocated_pages: [PhysicalAddress; MAX_TRACKED_ALLOCATIONS],
    allocated_count: usize,
    page_table_pages: PageTablePages,
}

impl PhysicalPageAllocator {
    pub fn from_boot_info(boot_info: &BootInfo) -> Result<Self, InitError> {
        let memory_map = BootMemoryMap::from_boot_info(boot_info)?;
        let page_table_pages = PageTablePages::from_boot_info(boot_info)?;
        let exclusions = exclusion_ranges(boot_info)?;

        let mut allocator = Self {
            free_ranges: [PageRange::empty(); MAX_PAGE_RANGES],
            free_range_count: 0,
            managed_ranges: [PageRange::empty(); MAX_PAGE_RANGES],
            managed_range_count: 0,
            allocated_pages: [PhysicalAddress::new(0); MAX_TRACKED_ALLOCATIONS],
            allocated_count: 0,
            page_table_pages,
        };

        for descriptor in memory_map.descriptors() {
            let descriptor = descriptor?;
            if descriptor.memory_type != UEFI_MEMORY_TYPE_CONVENTIONAL {
                continue;
            }

            let Some(range) = conventional_range(descriptor)? else {
                continue;
            };
            allocator.push_split_range(range, &exclusions)?;
        }

        allocator.managed_ranges = allocator.free_ranges;
        allocator.managed_range_count = allocator.free_range_count;
        Ok(allocator)
    }

    pub fn range_count(&self) -> usize {
        self.free_range_count
    }

    pub fn available_pages(&self) -> Result<usize, InitError> {
        self.free_ranges[..self.free_range_count]
            .iter()
            .try_fold(0usize, |pages, range| {
                let range_pages = range.page_count()?;
                let page_table_pages = self.page_table_pages.count_in_range(*range)?;
                pages
                    .checked_add(range_pages.saturating_sub(page_table_pages))
                    .ok_or(InitError::AddressOverflow)
            })
    }

    pub fn allocate_one(&mut self) -> Result<Option<PhysicalAddress>, AllocateError> {
        if self.free_range_count == 0 {
            return Ok(None);
        }

        while self.free_range_count > 0 && self.page_table_pages.contains(self.free_ranges[0].start)
        {
            let Some(next) = self.free_ranges[0].start.checked_add(PAGE_SIZE_U64) else {
                return Ok(None);
            };
            self.free_ranges[0].start = next;
            if self.free_ranges[0].is_empty() {
                self.remove_free_range(0);
            }
        }

        if self.free_range_count == 0 {
            return Ok(None);
        }

        if self.allocated_count == MAX_TRACKED_ALLOCATIONS {
            return Err(AllocateError::TrackingCapacityExceeded);
        }

        let page = self.free_ranges[0].start;
        let Some(next) = self.free_ranges[0].start.checked_add(PAGE_SIZE_U64) else {
            return Ok(None);
        };
        self.free_ranges[0].start = next;
        let range_empty = self.free_ranges[0].is_empty();

        self.track_allocation(page);
        if range_empty {
            self.remove_free_range(0);
        }
        Ok(Some(page))
    }

    pub fn free(&mut self, page: PhysicalAddress) -> Result<(), FreeError> {
        if !page.is_page_aligned() {
            return Err(FreeError::Unaligned);
        }

        if !self.is_managed_page(page) || self.page_table_pages.contains(page) {
            return Err(FreeError::NotOwned);
        }

        let Some(index) = self.allocated_pages[..self.allocated_count]
            .iter()
            .position(|allocated| *allocated == page)
        else {
            return Err(FreeError::NotAllocated);
        };

        self.preflight_insert_free_page(page)?;
        self.remove_tracked_allocation(index);
        self.insert_free_page(page)
    }

    fn push_split_range(
        &mut self,
        range: PageRange,
        exclusions: &[PageRange],
    ) -> Result<(), InitError> {
        let mut pending = [PageRange::empty(); MAX_EXCLUSION_RANGES + 1];
        let mut pending_count = 1usize;
        pending[0] = range;

        for exclusion in exclusions {
            if exclusion.is_empty() {
                continue;
            }

            let mut next = [PageRange::empty(); MAX_EXCLUSION_RANGES + 1];
            let mut next_count = 0usize;

            for current in &pending[..pending_count] {
                for piece in current.split_excluding(*exclusion) {
                    if piece.is_empty() {
                        continue;
                    }
                    if next_count == next.len() {
                        return Err(InitError::TooManyRanges);
                    }
                    next[next_count] = piece;
                    next_count += 1;
                }
            }

            pending = next;
            pending_count = next_count;
        }

        for piece in &pending[..pending_count] {
            self.push_free_range(*piece)?;
        }

        Ok(())
    }

    fn push_free_range(&mut self, range: PageRange) -> Result<(), InitError> {
        if range.is_empty() {
            return Ok(());
        }

        if self.free_range_count > 0 {
            let previous = &mut self.free_ranges[self.free_range_count - 1];
            if previous.end == range.start {
                previous.end = range.end;
                return Ok(());
            }
        }

        if self.free_range_count == MAX_PAGE_RANGES {
            return Err(InitError::TooManyRanges);
        }

        self.free_ranges[self.free_range_count] = range;
        self.free_range_count += 1;
        Ok(())
    }

    fn track_allocation(&mut self, page: PhysicalAddress) {
        let mut index = self.allocated_count;
        while index > 0 && self.allocated_pages[index - 1] > page {
            self.allocated_pages[index] = self.allocated_pages[index - 1];
            index -= 1;
        }
        self.allocated_pages[index] = page;
        self.allocated_count += 1;
    }

    fn remove_tracked_allocation(&mut self, index: usize) {
        self.allocated_pages
            .copy_within(index + 1..self.allocated_count, index);
        self.allocated_count -= 1;
        self.allocated_pages[self.allocated_count] = PhysicalAddress::new(0);
    }

    fn remove_free_range(&mut self, index: usize) {
        self.free_ranges
            .copy_within(index + 1..self.free_range_count, index);
        self.free_range_count -= 1;
        self.free_ranges[self.free_range_count] = PageRange::empty();
    }

    fn preflight_insert_free_page(&self, page: PhysicalAddress) -> Result<(), FreeError> {
        let Some(page_end) = page.checked_add(PAGE_SIZE_U64) else {
            return Err(FreeError::NotOwned);
        };
        let index = self.free_page_insert_index(page);
        let merge_prev = index > 0 && self.free_ranges[index - 1].end() == page;
        let merge_next =
            index < self.free_range_count && self.free_ranges[index].start() == page_end;

        if !merge_prev && !merge_next && self.free_range_count == MAX_PAGE_RANGES {
            return Err(FreeError::TooManyRanges);
        }

        Ok(())
    }

    fn insert_free_page(&mut self, page: PhysicalAddress) -> Result<(), FreeError> {
        let Some(page_end) = page.checked_add(PAGE_SIZE_U64) else {
            return Err(FreeError::NotOwned);
        };
        let index = self.free_page_insert_index(page);

        let merge_prev = index > 0 && self.free_ranges[index - 1].end() == page;
        let merge_next =
            index < self.free_range_count && self.free_ranges[index].start() == page_end;

        match (merge_prev, merge_next) {
            (true, true) => {
                self.free_ranges[index - 1].end = self.free_ranges[index].end();
                self.remove_free_range(index);
                Ok(())
            }
            (true, false) => {
                self.free_ranges[index - 1].end = page_end;
                Ok(())
            }
            (false, true) => {
                self.free_ranges[index].start = page;
                Ok(())
            }
            (false, false) => {
                if self.free_range_count == MAX_PAGE_RANGES {
                    return Err(FreeError::TooManyRanges);
                }

                self.free_ranges
                    .copy_within(index..self.free_range_count, index + 1);
                self.free_ranges[index] = PageRange::from_aligned_bounds(page, page_end);
                self.free_range_count += 1;
                Ok(())
            }
        }
    }

    fn free_page_insert_index(&self, page: PhysicalAddress) -> usize {
        let mut index = 0usize;
        while index < self.free_range_count && self.free_ranges[index].start() < page {
            index += 1;
        }
        index
    }

    fn is_managed_page(&self, page: PhysicalAddress) -> bool {
        self.managed_ranges[..self.managed_range_count]
            .iter()
            .any(|range| range.contains(page))
    }
}

fn conventional_range(descriptor: EfiMemoryDescriptor) -> Result<Option<PageRange>, InitError> {
    let start = PhysicalAddress::new(descriptor.physical_start).align_up();
    let bytes = descriptor
        .page_count
        .checked_mul(PAGE_SIZE_U64)
        .ok_or(InitError::AddressOverflow)?;
    let end = PhysicalAddress::new(descriptor.physical_start)
        .checked_add(bytes)
        .ok_or(InitError::AddressOverflow)?
        .align_down();

    Ok(start.map(|start| PageRange::from_aligned_bounds(start, end)))
}

fn exclusion_ranges(boot_info: &BootInfo) -> Result<[PageRange; MAX_EXCLUSION_RANGES], InitError> {
    let mut exclusions = [PageRange::empty(); MAX_EXCLUSION_RANGES];
    let mut count = 0usize;

    push_exclusion_range(
        &mut exclusions,
        &mut count,
        reserved_range(boot_info.kernel_image_start, boot_info.kernel_image_len)?,
    )?;
    push_exclusion_range(
        &mut exclusions,
        &mut count,
        reserved_range(boot_info.memory_map_ptr as u64, boot_info.memory_map_len)?,
    )?;

    Ok(exclusions)
}

fn push_exclusion_range(
    exclusions: &mut [PageRange; MAX_EXCLUSION_RANGES],
    count: &mut usize,
    mut range: PageRange,
) -> Result<(), InitError> {
    if range.is_empty() {
        return Ok(());
    }

    let mut index = 0;
    while index < *count {
        if exclusions[index].can_merge(range) {
            range = exclusions[index].merge(range);
            *count -= 1;
            exclusions[index] = exclusions[*count];
            exclusions[*count] = PageRange::empty();
            index = 0;
        } else {
            index += 1;
        }
    }

    if *count == exclusions.len() {
        return Err(InitError::TooManyRanges);
    }

    exclusions[*count] = range;
    *count += 1;
    Ok(())
}

fn reserved_range(start: u64, len: usize) -> Result<PageRange, InitError> {
    if len == 0 {
        return Ok(PageRange::empty());
    }

    let len = u64::try_from(len).map_err(|_| InitError::AddressOverflow)?;
    let end = start.checked_add(len).ok_or(InitError::AddressOverflow)?;
    let start = PhysicalAddress::new(start).align_down();
    let end = PhysicalAddress::new(end)
        .align_up()
        .ok_or(InitError::AddressOverflow)?;

    Ok(PageRange::from_aligned_bounds(start, end))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct PaddedDescriptor {
        descriptor: EfiMemoryDescriptor,
        _padding: [u8; 16],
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
        PhysicalPageAllocator::from_boot_info(&boot_info).unwrap()
    }

    #[test]
    fn rejects_unsupported_descriptor_version() {
        let descriptors = [descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, 0x1000, 1)];
        let mut boot_info =
            boot_info_for_slice(&descriptors, core::mem::size_of::<EfiMemoryDescriptor>());
        boot_info.memory_map_desc_version = UEFI_MEMORY_DESCRIPTOR_VERSION + 1;

        assert_eq!(
            BootMemoryMap::from_boot_info(&boot_info).unwrap_err(),
            InitError::InvalidMemoryMap
        );
    }

    #[test]
    fn iterates_descriptors_using_firmware_stride() {
        let descriptors = [
            PaddedDescriptor {
                descriptor: descriptor(1, 0x1000, 1),
                _padding: [0xa5; 16],
            },
            PaddedDescriptor {
                descriptor: descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, 0x2000, 2),
                _padding: [0x5a; 16],
            },
        ];
        let boot_info = boot_info_for_slice(&descriptors, core::mem::size_of::<PaddedDescriptor>());
        let map = BootMemoryMap::from_boot_info(&boot_info).unwrap();
        let mut iter = map.descriptors();

        assert_eq!(iter.next().unwrap().unwrap().memory_type, 1);
        let second = iter.next().unwrap().unwrap();
        assert_eq!(second.memory_type, UEFI_MEMORY_TYPE_CONVENTIONAL);
        assert_eq!(second.physical_start, 0x2000);
        assert!(iter.next().is_none());
    }

    #[test]
    fn excludes_kernel_image_range() {
        let descriptors = [descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, 0x1000, 8)];
        let mut boot_info =
            boot_info_for_slice(&descriptors, core::mem::size_of::<EfiMemoryDescriptor>());
        boot_info.kernel_image_start = 0x3000;
        boot_info.kernel_image_len = PAGE_SIZE;

        let allocator = PhysicalPageAllocator::from_boot_info(&boot_info).unwrap();

        assert_eq!(allocator.range_count(), 2);
        assert_eq!(allocator.available_pages().unwrap(), 7);
        assert_eq!(allocator.free_ranges[0].start().as_u64(), 0x1000);
        assert_eq!(allocator.free_ranges[0].end().as_u64(), 0x3000);
        assert_eq!(allocator.free_ranges[1].start().as_u64(), 0x4000);
        assert_eq!(allocator.free_ranges[1].end().as_u64(), 0x9000);
    }

    #[test]
    fn excludes_memory_map_range() {
        let mut descriptors = [EfiMemoryDescriptor::default()];
        let map_page = PhysicalAddress::new(descriptors.as_ptr() as u64)
            .align_down()
            .as_u64();
        descriptors[0] = descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, map_page - PAGE_SIZE_U64, 3);
        let boot_info =
            boot_info_for_slice(&descriptors, core::mem::size_of::<EfiMemoryDescriptor>());

        let allocator = PhysicalPageAllocator::from_boot_info(&boot_info).unwrap();

        assert_eq!(allocator.range_count(), 2);
        assert_eq!(allocator.available_pages().unwrap(), 2);
        assert_eq!(
            allocator.free_ranges[0].start().as_u64(),
            map_page - PAGE_SIZE_U64
        );
        assert_eq!(allocator.free_ranges[0].end().as_u64(), map_page);
        assert_eq!(
            allocator.free_ranges[1].start().as_u64(),
            map_page + PAGE_SIZE_U64
        );
        assert_eq!(
            allocator.free_ranges[1].end().as_u64(),
            map_page + PAGE_SIZE_U64 * 2
        );
    }

    #[test]
    fn reserved_range_excludes_partially_covered_pages() {
        let range = reserved_range(0x1800, 0x1000).unwrap();

        assert_eq!(range.start().as_u64(), 0x1000);
        assert_eq!(range.end().as_u64(), 0x3000);
    }

    #[test]
    fn excludes_page_table_pages() {
        let descriptors = [descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, 0x1000, 8)];
        let page_table_pages = [0x3000_u64, 0x6000_u64];
        let mut boot_info =
            boot_info_for_slice(&descriptors, core::mem::size_of::<EfiMemoryDescriptor>());
        boot_info.page_table_root = page_table_pages[0];
        boot_info.page_table_pages_ptr = page_table_pages.as_ptr() as usize;
        boot_info.page_table_pages_len = page_table_pages.len();
        boot_info.page_table_page_size = PAGE_SIZE_U64;

        let mut allocator = PhysicalPageAllocator::from_boot_info(&boot_info).unwrap();

        assert_eq!(allocator.range_count(), 1);
        assert_eq!(allocator.available_pages().unwrap(), 6);
        assert_eq!(allocator.allocate_one().unwrap().unwrap().as_u64(), 0x1000);
        assert_eq!(allocator.allocate_one().unwrap().unwrap().as_u64(), 0x2000);
        assert_eq!(allocator.allocate_one().unwrap().unwrap().as_u64(), 0x4000);
        assert_eq!(allocator.allocate_one().unwrap().unwrap().as_u64(), 0x5000);
        assert_eq!(allocator.allocate_one().unwrap().unwrap().as_u64(), 0x7000);
        assert_eq!(allocator.allocate_one().unwrap().unwrap().as_u64(), 0x8000);
        assert!(allocator.allocate_one().unwrap().is_none());
    }

    #[test]
    fn rejects_free_of_page_table_page() {
        let descriptors = [descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, 0x1000, 4)];
        let page_table_pages = [0x3000_u64];
        let mut boot_info =
            boot_info_for_slice(&descriptors, core::mem::size_of::<EfiMemoryDescriptor>());
        boot_info.page_table_root = page_table_pages[0];
        boot_info.page_table_pages_ptr = page_table_pages.as_ptr() as usize;
        boot_info.page_table_pages_len = page_table_pages.len();
        boot_info.page_table_page_size = PAGE_SIZE_U64;

        let mut allocator = PhysicalPageAllocator::from_boot_info(&boot_info).unwrap();

        assert_eq!(
            allocator.free(PhysicalAddress::new(0x3000)).unwrap_err(),
            FreeError::NotOwned
        );
    }

    #[test]
    fn accepts_many_fragmented_page_table_pages() {
        let descriptors = [descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, 0x1000, 128)];
        let page_table_pages = [
            0x3000_u64,
            0x6000_u64,
            0x9000_u64,
            0xc000_u64,
            0xf000_u64,
            0x12000_u64,
            0x15000_u64,
            0x18000_u64,
            0x1b000_u64,
            0x1e000_u64,
            0x21000_u64,
            0x24000_u64,
            0x27000_u64,
            0x2a000_u64,
            0x2d000_u64,
            0x30000_u64,
            0x33000_u64,
            0x36000_u64,
            0x39000_u64,
            0x3c000_u64,
            0x3f000_u64,
            0x42000_u64,
            0x45000_u64,
            0x48000_u64,
            0x4b000_u64,
            0x4e000_u64,
            0x51000_u64,
            0x54000_u64,
            0x57000_u64,
            0x5a000_u64,
            0x5d000_u64,
            0x60000_u64,
            0x63000_u64,
        ];
        let mut boot_info =
            boot_info_for_slice(&descriptors, core::mem::size_of::<EfiMemoryDescriptor>());
        boot_info.page_table_root = page_table_pages[0];
        boot_info.page_table_pages_ptr = page_table_pages.as_ptr() as usize;
        boot_info.page_table_pages_len = page_table_pages.len();
        boot_info.page_table_page_size = PAGE_SIZE_U64;

        let allocator = PhysicalPageAllocator::from_boot_info(&boot_info).unwrap();

        assert_eq!(allocator.range_count(), 1);
        assert_eq!(allocator.available_pages().unwrap(), 95);
    }

    #[test]
    fn rejects_page_table_pages_with_unaligned_pointer() {
        let descriptors = [descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, 0x1000, 4)];
        let page_table_pages = [0x3000_u64];
        let mut boot_info =
            boot_info_for_slice(&descriptors, core::mem::size_of::<EfiMemoryDescriptor>());
        boot_info.page_table_root = page_table_pages[0];
        boot_info.page_table_pages_ptr = page_table_pages.as_ptr() as usize + 1;
        boot_info.page_table_pages_len = page_table_pages.len();
        boot_info.page_table_page_size = PAGE_SIZE_U64;

        assert_eq!(
            PhysicalPageAllocator::from_boot_info(&boot_info).unwrap_err(),
            InitError::InvalidMemoryMap
        );
    }

    #[test]
    fn rejects_duplicate_page_table_pages() {
        let descriptors = [descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, 0x1000, 4)];
        let page_table_pages = [0x3000_u64, 0x3000_u64];
        let mut boot_info =
            boot_info_for_slice(&descriptors, core::mem::size_of::<EfiMemoryDescriptor>());
        boot_info.page_table_root = page_table_pages[0];
        boot_info.page_table_pages_ptr = page_table_pages.as_ptr() as usize;
        boot_info.page_table_pages_len = page_table_pages.len();
        boot_info.page_table_page_size = PAGE_SIZE_U64;

        assert_eq!(
            PhysicalPageAllocator::from_boot_info(&boot_info).unwrap_err(),
            InitError::InvalidMemoryMap
        );
    }

    #[test]
    fn rejects_page_table_pages_with_wrong_page_size() {
        let descriptors = [descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, 0x1000, 4)];
        let page_table_pages = [0x3000_u64];
        let mut boot_info =
            boot_info_for_slice(&descriptors, core::mem::size_of::<EfiMemoryDescriptor>());
        boot_info.page_table_root = page_table_pages[0];
        boot_info.page_table_pages_ptr = page_table_pages.as_ptr() as usize;
        boot_info.page_table_pages_len = page_table_pages.len();
        boot_info.page_table_page_size = 0x2000;

        assert_eq!(
            PhysicalPageAllocator::from_boot_info(&boot_info).unwrap_err(),
            InitError::InvalidMemoryMap
        );
    }

    #[test]
    fn rejects_page_table_root_without_page_list() {
        let descriptors = [descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, 0x1000, 4)];
        let mut boot_info =
            boot_info_for_slice(&descriptors, core::mem::size_of::<EfiMemoryDescriptor>());
        boot_info.page_table_root = 0x3000;

        assert_eq!(
            PhysicalPageAllocator::from_boot_info(&boot_info).unwrap_err(),
            InitError::InvalidMemoryMap
        );
    }

    #[test]
    fn rejects_firmware_reserved_page_tables_without_page_list() {
        let descriptors = [descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, 0x1000, 4)];
        let mut boot_info =
            boot_info_for_slice(&descriptors, core::mem::size_of::<EfiMemoryDescriptor>());
        boot_info.page_table_ownership = PAGE_TABLE_OWNERSHIP_FIRMWARE_ACTIVE_RESERVED;

        assert_eq!(
            PhysicalPageAllocator::from_boot_info(&boot_info).unwrap_err(),
            InitError::InvalidMemoryMap
        );
    }

    #[test]
    fn rejects_page_table_list_missing_root() {
        let descriptors = [descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, 0x1000, 4)];
        let page_table_pages = [0x3000_u64];
        let mut boot_info =
            boot_info_for_slice(&descriptors, core::mem::size_of::<EfiMemoryDescriptor>());
        boot_info.page_table_root = 0x4000;
        boot_info.page_table_pages_ptr = page_table_pages.as_ptr() as usize;
        boot_info.page_table_pages_len = page_table_pages.len();
        boot_info.page_table_page_size = PAGE_SIZE_U64;

        assert_eq!(
            PhysicalPageAllocator::from_boot_info(&boot_info).unwrap_err(),
            InitError::InvalidMemoryMap
        );
    }

    #[test]
    fn rejects_unaligned_page_table_root() {
        let descriptors = [descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, 0x1000, 4)];
        let page_table_pages = [0x3000_u64];
        let mut boot_info =
            boot_info_for_slice(&descriptors, core::mem::size_of::<EfiMemoryDescriptor>());
        boot_info.page_table_root = 0x3001;
        boot_info.page_table_pages_ptr = page_table_pages.as_ptr() as usize;
        boot_info.page_table_pages_len = page_table_pages.len();
        boot_info.page_table_page_size = PAGE_SIZE_U64;

        assert_eq!(
            PhysicalPageAllocator::from_boot_info(&boot_info).unwrap_err(),
            InitError::InvalidMemoryMap
        );
    }

    #[test]
    fn rejects_page_table_pages_with_missing_pointer() {
        let descriptors = [descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, 0x1000, 4)];
        let mut boot_info =
            boot_info_for_slice(&descriptors, core::mem::size_of::<EfiMemoryDescriptor>());
        boot_info.page_table_pages_len = 1;
        boot_info.page_table_page_size = PAGE_SIZE_U64;

        assert_eq!(
            PhysicalPageAllocator::from_boot_info(&boot_info).unwrap_err(),
            InitError::InvalidMemoryMap
        );
    }

    #[test]
    fn rejects_page_table_pages_with_missing_length() {
        let descriptors = [descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, 0x1000, 4)];
        let page_table_pages = [0x3000_u64];
        let mut boot_info =
            boot_info_for_slice(&descriptors, core::mem::size_of::<EfiMemoryDescriptor>());
        boot_info.page_table_pages_ptr = page_table_pages.as_ptr() as usize;
        boot_info.page_table_page_size = PAGE_SIZE_U64;

        assert_eq!(
            PhysicalPageAllocator::from_boot_info(&boot_info).unwrap_err(),
            InitError::InvalidMemoryMap
        );
    }

    #[test]
    fn allocate_one_walks_split_ranges() {
        let descriptors = [descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, 0x1000, 4)];
        let mut boot_info =
            boot_info_for_slice(&descriptors, core::mem::size_of::<EfiMemoryDescriptor>());
        boot_info.kernel_image_start = 0x2000;
        boot_info.kernel_image_len = PAGE_SIZE;

        let mut allocator = PhysicalPageAllocator::from_boot_info(&boot_info).unwrap();

        assert_eq!(allocator.allocate_one().unwrap().unwrap().as_u64(), 0x1000);
        assert_eq!(allocator.allocate_one().unwrap().unwrap().as_u64(), 0x3000);
        assert_eq!(allocator.allocate_one().unwrap().unwrap().as_u64(), 0x4000);
        assert!(allocator.allocate_one().unwrap().is_none());
    }

    #[test]
    fn frees_allocated_page() {
        let mut allocator = conventional_allocator(0x1000, 2);
        let page = allocator.allocate_one().unwrap().unwrap();

        allocator.free(page).unwrap();

        assert_eq!(allocator.allocate_one().unwrap().unwrap(), page);
        assert_eq!(allocator.allocate_one().unwrap().unwrap().as_u64(), 0x2000);
        assert!(allocator.allocate_one().unwrap().is_none());
    }

    #[test]
    fn supports_out_of_order_frees() {
        let mut allocator = conventional_allocator(0x1000, 3);
        let first = allocator.allocate_one().unwrap().unwrap();
        let second = allocator.allocate_one().unwrap().unwrap();
        let third = allocator.allocate_one().unwrap().unwrap();

        allocator.free(third).unwrap();
        allocator.free(first).unwrap();
        allocator.free(second).unwrap();

        assert_eq!(allocator.allocate_one().unwrap().unwrap(), first);
        assert_eq!(allocator.allocate_one().unwrap().unwrap(), second);
        assert_eq!(allocator.allocate_one().unwrap().unwrap(), third);
        assert!(allocator.allocate_one().unwrap().is_none());
    }

    #[test]
    fn rejects_double_free() {
        let mut allocator = conventional_allocator(0x1000, 1);
        let page = allocator.allocate_one().unwrap().unwrap();

        allocator.free(page).unwrap();

        assert_eq!(allocator.free(page).unwrap_err(), FreeError::NotAllocated);
    }

    #[test]
    fn rejects_unaligned_free() {
        let mut allocator = conventional_allocator(0x1000, 1);

        assert_eq!(
            allocator.free(PhysicalAddress::new(0x1001)).unwrap_err(),
            FreeError::Unaligned
        );
    }

    #[test]
    fn rejects_free_of_reserved_or_non_owned_page() {
        let descriptors = [descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, 0x1000, 4)];
        let mut boot_info =
            boot_info_for_slice(&descriptors, core::mem::size_of::<EfiMemoryDescriptor>());
        boot_info.kernel_image_start = 0x2000;
        boot_info.kernel_image_len = PAGE_SIZE;
        let mut allocator = PhysicalPageAllocator::from_boot_info(&boot_info).unwrap();

        assert_eq!(
            allocator.free(PhysicalAddress::new(0x2000)).unwrap_err(),
            FreeError::NotOwned
        );
        assert_eq!(
            allocator.free(PhysicalAddress::new(0x9000)).unwrap_err(),
            FreeError::NotOwned
        );
    }

    #[test]
    fn coalesces_sorted_free_ranges() {
        let mut allocator = conventional_allocator(0x1000, 4);
        let first = allocator.allocate_one().unwrap().unwrap();
        let second = allocator.allocate_one().unwrap().unwrap();
        let third = allocator.allocate_one().unwrap().unwrap();

        allocator.free(first).unwrap();
        allocator.free(third).unwrap();
        allocator.free(second).unwrap();

        assert_eq!(allocator.range_count(), 1);
        assert_eq!(allocator.free_ranges[0].start().as_u64(), 0x1000);
        assert_eq!(allocator.free_ranges[0].end().as_u64(), 0x5000);
    }

    #[test]
    fn failed_free_keeps_allocation_tracked() {
        let page = PhysicalAddress::new(0x2000);
        let mut allocator = PhysicalPageAllocator {
            free_ranges: [PageRange::empty(); MAX_PAGE_RANGES],
            free_range_count: MAX_PAGE_RANGES,
            managed_ranges: [PageRange::empty(); MAX_PAGE_RANGES],
            managed_range_count: 1,
            allocated_pages: [PhysicalAddress::new(0); MAX_TRACKED_ALLOCATIONS],
            allocated_count: 1,
            page_table_pages: PageTablePages::empty(),
        };
        allocator.managed_ranges[0] = PageRange::from_aligned_bounds(
            PhysicalAddress::new(0x1000),
            PhysicalAddress::new(0x200000),
        );
        allocator.allocated_pages[0] = page;
        for index in 0..MAX_PAGE_RANGES {
            let start = 0x4000 + (index as u64 * PAGE_SIZE_U64 * 2);
            allocator.free_ranges[index] = PageRange::from_aligned_bounds(
                PhysicalAddress::new(start),
                PhysicalAddress::new(start + PAGE_SIZE_U64),
            );
        }

        assert_eq!(allocator.free(page).unwrap_err(), FreeError::TooManyRanges);
        assert_eq!(allocator.allocated_count, 1);
        assert_eq!(allocator.allocated_pages[0], page);
        assert_eq!(allocator.free(page).unwrap_err(), FreeError::TooManyRanges);
    }

    #[test]
    fn exhausted_allocator_reports_none_before_tracking_capacity() {
        let mut allocator = conventional_allocator(0x1000, MAX_TRACKED_ALLOCATIONS as u64);
        for _ in 0..MAX_TRACKED_ALLOCATIONS {
            assert!(allocator.allocate_one().unwrap().is_some());
        }

        assert_eq!(allocator.allocate_one().unwrap(), None);
    }

    #[test]
    fn allocation_capacity_checked_after_skipping_page_table_pages() {
        let descriptors = [descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, 0x1000, 2)];
        let page_table_pages = [0x1000_u64, 0x2000_u64];
        let mut boot_info =
            boot_info_for_slice(&descriptors, core::mem::size_of::<EfiMemoryDescriptor>());
        boot_info.page_table_root = page_table_pages[0];
        boot_info.page_table_pages_ptr = page_table_pages.as_ptr() as usize;
        boot_info.page_table_pages_len = page_table_pages.len();
        boot_info.page_table_page_size = PAGE_SIZE_U64;
        let mut allocator = PhysicalPageAllocator::from_boot_info(&boot_info).unwrap();
        allocator.allocated_count = MAX_TRACKED_ALLOCATIONS;

        assert_eq!(allocator.allocate_one().unwrap(), None);
    }
}
