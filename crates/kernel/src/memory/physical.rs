use core::mem;

use epitaph_boot::{
    BootInfo, EfiMemoryDescriptor, UEFI_MEMORY_DESCRIPTOR_VERSION, UEFI_MEMORY_TYPE_CONVENTIONAL,
};

pub const PAGE_SIZE: usize = 4096;
const PAGE_SIZE_U64: u64 = PAGE_SIZE as u64;
const MAX_PAGE_RANGES: usize = 128;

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
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitError {
    InvalidMemoryMap,
    AddressOverflow,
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
    ranges: [PageRange; MAX_PAGE_RANGES],
    range_count: usize,
}

impl PhysicalPageAllocator {
    pub fn from_boot_info(boot_info: &BootInfo) -> Result<Self, InitError> {
        let memory_map = BootMemoryMap::from_boot_info(boot_info)?;
        let exclusions = [
            reserved_range(boot_info.kernel_image_start, boot_info.kernel_image_len)?,
            reserved_range(boot_info.memory_map_ptr as u64, boot_info.memory_map_len)?,
        ];

        let mut allocator = Self {
            ranges: [PageRange::empty(); MAX_PAGE_RANGES],
            range_count: 0,
        };

        for descriptor in memory_map.descriptors() {
            let descriptor = descriptor?;
            if descriptor.memory_type != UEFI_MEMORY_TYPE_CONVENTIONAL {
                continue;
            }

            let Some(range) = conventional_range(descriptor)? else {
                continue;
            };
            allocator.push_split_range(range, exclusions)?;
        }

        Ok(allocator)
    }

    pub fn range_count(&self) -> usize {
        self.ranges[..self.range_count]
            .iter()
            .filter(|range| !range.is_empty())
            .count()
    }

    pub fn available_pages(&self) -> Result<usize, InitError> {
        self.ranges[..self.range_count]
            .iter()
            .try_fold(0usize, |pages, range| {
                let range_pages = range.page_count()?;
                pages
                    .checked_add(range_pages)
                    .ok_or(InitError::AddressOverflow)
            })
    }

    pub fn allocate_one(&mut self) -> Option<PhysicalAddress> {
        for range in &mut self.ranges[..self.range_count] {
            if range.is_empty() {
                continue;
            }

            let page = range.start;
            range.start = range.start.checked_add(PAGE_SIZE_U64)?;
            return Some(page);
        }

        None
    }

    fn push_split_range(
        &mut self,
        range: PageRange,
        exclusions: [PageRange; 2],
    ) -> Result<(), InitError> {
        let mut pending = [
            range,
            PageRange::empty(),
            PageRange::empty(),
            PageRange::empty(),
        ];
        let mut pending_count = 1usize;

        for exclusion in exclusions {
            let mut next = [
                PageRange::empty(),
                PageRange::empty(),
                PageRange::empty(),
                PageRange::empty(),
            ];
            let mut next_count = 0usize;

            for current in &pending[..pending_count] {
                for piece in current.split_excluding(exclusion) {
                    if piece.is_empty() {
                        continue;
                    }
                    next[next_count] = piece;
                    next_count += 1;
                }
            }

            pending = next;
            pending_count = next_count;
        }

        for piece in &pending[..pending_count] {
            self.push_range(*piece)?;
        }

        Ok(())
    }

    fn push_range(&mut self, range: PageRange) -> Result<(), InitError> {
        if range.is_empty() {
            return Ok(());
        }

        if self.range_count > 0 {
            let previous = &mut self.ranges[self.range_count - 1];
            if previous.end == range.start {
                previous.end = range.end;
                return Ok(());
            }
        }

        if self.range_count == MAX_PAGE_RANGES {
            return Err(InitError::TooManyRanges);
        }

        self.ranges[self.range_count] = range;
        self.range_count += 1;
        Ok(())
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
        assert_eq!(allocator.ranges[0].start().as_u64(), 0x1000);
        assert_eq!(allocator.ranges[0].end().as_u64(), 0x3000);
        assert_eq!(allocator.ranges[1].start().as_u64(), 0x4000);
        assert_eq!(allocator.ranges[1].end().as_u64(), 0x9000);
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
            allocator.ranges[0].start().as_u64(),
            map_page - PAGE_SIZE_U64
        );
        assert_eq!(allocator.ranges[0].end().as_u64(), map_page);
        assert_eq!(
            allocator.ranges[1].start().as_u64(),
            map_page + PAGE_SIZE_U64
        );
        assert_eq!(
            allocator.ranges[1].end().as_u64(),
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
    fn allocate_one_walks_split_ranges() {
        let descriptors = [descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, 0x1000, 4)];
        let mut boot_info =
            boot_info_for_slice(&descriptors, core::mem::size_of::<EfiMemoryDescriptor>());
        boot_info.kernel_image_start = 0x2000;
        boot_info.kernel_image_len = PAGE_SIZE;

        let mut allocator = PhysicalPageAllocator::from_boot_info(&boot_info).unwrap();

        assert_eq!(allocator.allocate_one().unwrap().as_u64(), 0x1000);
        assert_eq!(allocator.allocate_one().unwrap().as_u64(), 0x3000);
        assert_eq!(allocator.allocate_one().unwrap().as_u64(), 0x4000);
        assert!(allocator.allocate_one().is_none());
    }
}
