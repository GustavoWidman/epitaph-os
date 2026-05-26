use core::mem;

use epitaph_boot::{
    BootInfo, EfiMemoryDescriptor, UEFI_MEMORY_DESCRIPTOR_VERSION, UEFI_MEMORY_TYPE_CONVENTIONAL,
};

pub const PAGE_SIZE: usize = 4096;
const PAGE_SIZE_U64: u64 = PAGE_SIZE as u64;
const MAX_PAGE_RANGES: usize = 128;
const MAX_TRACKED_FRAMES: usize = 262_144;
const FRAME_STATE_WORD_COUNT: usize = MAX_TRACKED_FRAMES / u64::BITS as usize;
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

fn validate_reserved_frames(frames: &[u64]) -> Result<(), InitError> {
    for (index, frame) in frames.iter().enumerate() {
        if !PhysicalAddress::new(*frame).is_page_aligned() {
            return Err(InitError::InvalidMemoryMap);
        }
        if frames[index + 1..].contains(frame) {
            return Err(InitError::InvalidMemoryMap);
        }
    }
    Ok(())
}

fn reserved_frames_contains(frames: &[u64], page: PhysicalAddress) -> bool {
    frames.contains(&page.as_u64())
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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ManagedRange {
    range: PageRange,
    base_index: usize,
}

impl ManagedRange {
    const fn empty() -> Self {
        Self {
            range: PageRange::empty(),
            base_index: 0,
        }
    }
}

#[derive(Debug)]
struct FrameStates {
    allocated: [u64; FRAME_STATE_WORD_COUNT],
}

impl FrameStates {
    const fn new() -> Self {
        Self {
            allocated: [0; FRAME_STATE_WORD_COUNT],
        }
    }

    fn clear(&mut self) {
        self.allocated.fill(0);
    }

    fn mark_free(&mut self, index: usize) {
        self.set_allocated(index, false);
    }

    fn mark_allocated(&mut self, index: usize) {
        self.set_allocated(index, true);
    }

    fn is_allocated(&self, index: usize) -> bool {
        Self::bit(&self.allocated, index)
    }

    fn bit(words: &[u64; FRAME_STATE_WORD_COUNT], index: usize) -> bool {
        words[index / u64::BITS as usize] & (1u64 << (index % u64::BITS as usize)) != 0
    }

    fn set_allocated(&mut self, index: usize, value: bool) {
        Self::set_bit(&mut self.allocated, index, value);
    }

    fn set_bit(words: &mut [u64; FRAME_STATE_WORD_COUNT], index: usize, value: bool) {
        let mask = 1u64 << (index % u64::BITS as usize);
        let word = &mut words[index / u64::BITS as usize];
        if value {
            *word |= mask;
        } else {
            *word &= !mask;
        }
    }
}

#[derive(Debug)]
pub struct PhysicalPageAllocator {
    free_ranges: [PageRange; MAX_PAGE_RANGES],
    free_range_count: usize,
    managed_ranges: [ManagedRange; MAX_PAGE_RANGES],
    managed_range_count: usize,
    frame_states: FrameStates,
    reserved_frames: &'static [u64],
    tracked_frame_count: usize,
    available_page_count: usize,
}

impl PhysicalPageAllocator {
    pub const fn empty() -> Self {
        Self {
            free_ranges: [PageRange::empty(); MAX_PAGE_RANGES],
            free_range_count: 0,
            managed_ranges: [ManagedRange::empty(); MAX_PAGE_RANGES],
            managed_range_count: 0,
            frame_states: FrameStates::new(),
            reserved_frames: &[],
            tracked_frame_count: 0,
            available_page_count: 0,
        }
    }

    pub fn from_boot_info(
        boot_info: &BootInfo,
        reserved_frames: &'static [u64],
    ) -> Result<Self, InitError> {
        let mut allocator = Self::empty();
        allocator.init_from_boot_info(boot_info, reserved_frames)?;
        Ok(allocator)
    }

    pub fn init_from_boot_info(
        &mut self,
        boot_info: &BootInfo,
        reserved_frames: &'static [u64],
    ) -> Result<(), InitError> {
        self.reset(reserved_frames);
        let memory_map = BootMemoryMap::from_boot_info(boot_info)?;
        validate_reserved_frames(reserved_frames)?;
        let exclusions = exclusion_ranges(boot_info)?;

        for descriptor in memory_map.descriptors() {
            let descriptor = descriptor?;
            if descriptor.memory_type != UEFI_MEMORY_TYPE_CONVENTIONAL {
                continue;
            }

            let Some(range) = conventional_range(descriptor)? else {
                continue;
            };
            self.push_split_range(range, &exclusions, reserved_frames)?;
        }

        Ok(())
    }

    fn reset(&mut self, reserved_frames: &'static [u64]) {
        self.free_ranges = [PageRange::empty(); MAX_PAGE_RANGES];
        self.free_range_count = 0;
        self.managed_ranges = [ManagedRange::empty(); MAX_PAGE_RANGES];
        self.managed_range_count = 0;
        self.frame_states.clear();
        self.reserved_frames = reserved_frames;
        self.tracked_frame_count = 0;
        self.available_page_count = 0;
    }

    pub fn range_count(&self) -> usize {
        self.free_range_count
    }

    pub fn available_pages(&self) -> Result<usize, InitError> {
        Ok(self.available_page_count)
    }

    pub fn allocate_one(&mut self) -> Option<PhysicalAddress> {
        while self.free_range_count > 0 {
            let page = self.free_ranges[0].start;
            let next = page.checked_add(PAGE_SIZE_U64)?;
            self.free_ranges[0].start = next;
            let range_empty = self.free_ranges[0].is_empty();

            let Some(frame_index) = self.frame_index(page) else {
                debug_assert!(false, "free range contains unmanaged page");
                if range_empty {
                    self.remove_free_range(0);
                }
                continue;
            };

            if !self.frame_states.is_allocated(frame_index)
                && !reserved_frames_contains(self.reserved_frames, page)
            {
                self.frame_states.mark_allocated(frame_index);
                self.available_page_count -= 1;
                if range_empty {
                    self.remove_free_range(0);
                }
                return Some(page);
            }

            if range_empty {
                self.remove_free_range(0);
            }
        }

        None
    }

    pub fn free(&mut self, page: PhysicalAddress) -> Result<(), FreeError> {
        if !page.is_page_aligned() {
            return Err(FreeError::Unaligned);
        }

        let Some(frame_index) = self.frame_index(page) else {
            return Err(FreeError::NotOwned);
        };

        if !self.frame_states.is_allocated(frame_index) {
            if reserved_frames_contains(self.reserved_frames, page) {
                return Err(FreeError::NotOwned);
            }
            return Err(FreeError::NotAllocated);
        }

        self.preflight_insert_free_page(page)?;
        self.frame_states.mark_free(frame_index);
        self.available_page_count += 1;
        self.insert_free_page(page)
    }

    fn push_split_range(
        &mut self,
        range: PageRange,
        exclusions: &[PageRange],
        reserved_frames: &[u64],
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
            self.push_managed_range(*piece, reserved_frames)?;
            self.push_free_range(*piece)?;
        }

        Ok(())
    }

    fn push_managed_range(
        &mut self,
        range: PageRange,
        reserved_frames: &[u64],
    ) -> Result<(), InitError> {
        if range.is_empty() {
            return Ok(());
        }

        let page_count = range.page_count()?;
        let frame_range_end = self
            .tracked_frame_count
            .checked_add(page_count)
            .ok_or(InitError::AddressOverflow)?;
        if frame_range_end > MAX_TRACKED_FRAMES {
            return Err(InitError::TrackingCapacityExceeded);
        }

        if self.managed_range_count > 0 {
            let previous = &mut self.managed_ranges[self.managed_range_count - 1];
            if previous.range.end == range.start
                && previous.base_index + previous.range.page_count()? == self.tracked_frame_count
            {
                previous.range.end = range.end;
                for offset in 0..page_count {
                    let page = range
                        .start
                        .checked_add((offset as u64) * PAGE_SIZE_U64)
                        .ok_or(InitError::AddressOverflow)?;
                    let frame_index = self.tracked_frame_count + offset;
                    if reserved_frames_contains(reserved_frames, page) {
                        self.frame_states.mark_free(frame_index);
                    } else {
                        self.frame_states.mark_free(frame_index);
                        self.available_page_count += 1;
                    }
                }
                self.tracked_frame_count = frame_range_end;
                return Ok(());
            }
        }

        if self.managed_range_count == MAX_PAGE_RANGES {
            return Err(InitError::TooManyRanges);
        }

        self.managed_ranges[self.managed_range_count] = ManagedRange {
            range,
            base_index: self.tracked_frame_count,
        };
        self.managed_range_count += 1;

        for offset in 0..page_count {
            let page = range
                .start
                .checked_add((offset as u64) * PAGE_SIZE_U64)
                .ok_or(InitError::AddressOverflow)?;
            let frame_index = self.tracked_frame_count + offset;
            if reserved_frames_contains(reserved_frames, page) {
                self.frame_states.mark_free(frame_index);
            } else {
                self.frame_states.mark_free(frame_index);
                self.available_page_count += 1;
            }
        }
        self.tracked_frame_count = frame_range_end;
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

    fn frame_index(&self, page: PhysicalAddress) -> Option<usize> {
        self.managed_ranges[..self.managed_range_count]
            .iter()
            .find_map(|range| {
                if !range.range.contains(page) {
                    return None;
                }

                let offset = (page.as_u64() - range.range.start().as_u64()) / PAGE_SIZE_U64;
                Some(range.base_index + offset as usize)
            })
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
    use epitaph_boot::PAGE_TABLE_OWNERSHIP_FIRMWARE_ACTIVE_RESERVED;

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
        PhysicalPageAllocator::from_boot_info(&boot_info, &[]).unwrap()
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

        let allocator = PhysicalPageAllocator::from_boot_info(&boot_info, &[]).unwrap();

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

        let allocator = PhysicalPageAllocator::from_boot_info(&boot_info, &[]).unwrap();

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
        static PAGE_TABLE_PAGES: [u64; 2] = [0x3000_u64, 0x6000_u64];
        let mut boot_info =
            boot_info_for_slice(&descriptors, core::mem::size_of::<EfiMemoryDescriptor>());
        boot_info.page_table_root = PAGE_TABLE_PAGES[0];
        boot_info.page_table_pages_ptr = PAGE_TABLE_PAGES.as_ptr() as usize;
        boot_info.page_table_pages_len = PAGE_TABLE_PAGES.len();
        boot_info.page_table_page_size = PAGE_SIZE_U64;

        let mut allocator =
            PhysicalPageAllocator::from_boot_info(&boot_info, &PAGE_TABLE_PAGES).unwrap();
        assert_eq!(allocator.range_count(), 1);
        assert_eq!(allocator.available_pages().unwrap(), 6);
        assert_eq!(allocator.allocate_one().unwrap().as_u64(), 0x1000);
        assert_eq!(allocator.allocate_one().unwrap().as_u64(), 0x2000);
        assert_eq!(allocator.allocate_one().unwrap().as_u64(), 0x4000);
        assert_eq!(allocator.allocate_one().unwrap().as_u64(), 0x5000);
        assert_eq!(allocator.allocate_one().unwrap().as_u64(), 0x7000);
        assert_eq!(allocator.allocate_one().unwrap().as_u64(), 0x8000);
        assert!(allocator.allocate_one().is_none());
    }

    #[test]
    fn rejects_free_of_page_table_page() {
        let descriptors = [descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, 0x1000, 4)];
        static PAGE_TABLE_PAGES: [u64; 1] = [0x3000_u64];
        let mut boot_info =
            boot_info_for_slice(&descriptors, core::mem::size_of::<EfiMemoryDescriptor>());
        boot_info.page_table_root = PAGE_TABLE_PAGES[0];
        boot_info.page_table_pages_ptr = PAGE_TABLE_PAGES.as_ptr() as usize;
        boot_info.page_table_pages_len = PAGE_TABLE_PAGES.len();
        boot_info.page_table_page_size = PAGE_SIZE_U64;

        let mut allocator =
            PhysicalPageAllocator::from_boot_info(&boot_info, &PAGE_TABLE_PAGES).unwrap();
        assert_eq!(
            allocator.free(PhysicalAddress::new(0x3000)).unwrap_err(),
            FreeError::NotOwned
        );
    }

    #[test]
    fn accepts_many_fragmented_page_table_pages() {
        let descriptors = [descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, 0x1000, 128)];
        static PAGE_TABLE_PAGES: [u64; 33] = [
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
        boot_info.page_table_root = PAGE_TABLE_PAGES[0];
        boot_info.page_table_pages_ptr = PAGE_TABLE_PAGES.as_ptr() as usize;
        boot_info.page_table_pages_len = PAGE_TABLE_PAGES.len();
        boot_info.page_table_page_size = PAGE_SIZE_U64;

        let allocator =
            PhysicalPageAllocator::from_boot_info(&boot_info, &PAGE_TABLE_PAGES).unwrap();

        assert_eq!(allocator.range_count(), 1);
        assert_eq!(allocator.available_pages().unwrap(), 95);
    }

    #[test]
    fn ignores_page_table_pages_pointer_shape_when_reserved_frames_are_provided() {
        let descriptors = [descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, 0x1000, 4)];
        static PAGE_TABLE_PAGES: [u64; 1] = [0x3000_u64];
        let mut boot_info =
            boot_info_for_slice(&descriptors, core::mem::size_of::<EfiMemoryDescriptor>());
        boot_info.page_table_root = PAGE_TABLE_PAGES[0];
        boot_info.page_table_pages_ptr = PAGE_TABLE_PAGES.as_ptr() as usize + 1;
        boot_info.page_table_pages_len = PAGE_TABLE_PAGES.len();
        boot_info.page_table_page_size = PAGE_SIZE_U64;

        let allocator =
            PhysicalPageAllocator::from_boot_info(&boot_info, &PAGE_TABLE_PAGES).unwrap();

        assert_eq!(allocator.range_count(), 1);
        assert_eq!(allocator.available_pages().unwrap(), 3);
    }

    #[test]
    fn rejects_duplicate_page_table_pages() {
        let descriptors = [descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, 0x1000, 4)];
        static PAGE_TABLE_PAGES: [u64; 2] = [0x3000_u64, 0x3000_u64];
        let mut boot_info =
            boot_info_for_slice(&descriptors, core::mem::size_of::<EfiMemoryDescriptor>());
        boot_info.page_table_root = PAGE_TABLE_PAGES[0];
        boot_info.page_table_pages_ptr = PAGE_TABLE_PAGES.as_ptr() as usize;
        boot_info.page_table_pages_len = PAGE_TABLE_PAGES.len();
        boot_info.page_table_page_size = PAGE_SIZE_U64;

        assert_eq!(
            PhysicalPageAllocator::from_boot_info(&boot_info, &PAGE_TABLE_PAGES).unwrap_err(),
            InitError::InvalidMemoryMap
        );
    }

    #[test]
    fn ignores_page_table_page_size_when_reserved_frames_are_provided() {
        let descriptors = [descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, 0x1000, 4)];
        static PAGE_TABLE_PAGES: [u64; 1] = [0x3000_u64];
        let mut boot_info =
            boot_info_for_slice(&descriptors, core::mem::size_of::<EfiMemoryDescriptor>());
        boot_info.page_table_root = PAGE_TABLE_PAGES[0];
        boot_info.page_table_pages_ptr = PAGE_TABLE_PAGES.as_ptr() as usize;
        boot_info.page_table_pages_len = PAGE_TABLE_PAGES.len();
        boot_info.page_table_page_size = 0x2000;

        let allocator =
            PhysicalPageAllocator::from_boot_info(&boot_info, &PAGE_TABLE_PAGES).unwrap();

        assert_eq!(allocator.range_count(), 1);
        assert_eq!(allocator.available_pages().unwrap(), 3);
    }

    #[test]
    fn ignores_page_table_root_without_reserved_frames() {
        let descriptors = [descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, 0x1000, 4)];
        let mut boot_info =
            boot_info_for_slice(&descriptors, core::mem::size_of::<EfiMemoryDescriptor>());
        boot_info.page_table_root = 0x3000;

        let allocator = PhysicalPageAllocator::from_boot_info(&boot_info, &[]).unwrap();

        assert_eq!(allocator.range_count(), 1);
        assert_eq!(allocator.available_pages().unwrap(), 4);
    }

    #[test]
    fn ignores_firmware_reserved_page_tables_without_reserved_frames() {
        let descriptors = [descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, 0x1000, 4)];
        let mut boot_info =
            boot_info_for_slice(&descriptors, core::mem::size_of::<EfiMemoryDescriptor>());
        boot_info.page_table_ownership = PAGE_TABLE_OWNERSHIP_FIRMWARE_ACTIVE_RESERVED;

        let allocator = PhysicalPageAllocator::from_boot_info(&boot_info, &[]).unwrap();

        assert_eq!(allocator.range_count(), 1);
        assert_eq!(allocator.available_pages().unwrap(), 4);
    }

    #[test]
    fn ignores_page_table_root_mismatch_when_reserved_frames_are_provided() {
        let descriptors = [descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, 0x1000, 4)];
        static PAGE_TABLE_PAGES: [u64; 1] = [0x3000_u64];
        let mut boot_info =
            boot_info_for_slice(&descriptors, core::mem::size_of::<EfiMemoryDescriptor>());
        boot_info.page_table_root = 0x4000;
        boot_info.page_table_pages_ptr = PAGE_TABLE_PAGES.as_ptr() as usize;
        boot_info.page_table_pages_len = PAGE_TABLE_PAGES.len();
        boot_info.page_table_page_size = PAGE_SIZE_U64;

        let allocator =
            PhysicalPageAllocator::from_boot_info(&boot_info, &PAGE_TABLE_PAGES).unwrap();

        assert_eq!(allocator.range_count(), 1);
        assert_eq!(allocator.available_pages().unwrap(), 3);
    }

    #[test]
    fn ignores_unaligned_page_table_root_when_reserved_frames_are_provided() {
        let descriptors = [descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, 0x1000, 4)];
        static PAGE_TABLE_PAGES: [u64; 1] = [0x3000_u64];
        let mut boot_info =
            boot_info_for_slice(&descriptors, core::mem::size_of::<EfiMemoryDescriptor>());
        boot_info.page_table_root = 0x3001;
        boot_info.page_table_pages_ptr = PAGE_TABLE_PAGES.as_ptr() as usize;
        boot_info.page_table_pages_len = PAGE_TABLE_PAGES.len();
        boot_info.page_table_page_size = PAGE_SIZE_U64;

        let allocator =
            PhysicalPageAllocator::from_boot_info(&boot_info, &PAGE_TABLE_PAGES).unwrap();

        assert_eq!(allocator.range_count(), 1);
        assert_eq!(allocator.available_pages().unwrap(), 3);
    }

    #[test]
    fn ignores_page_table_pages_with_missing_pointer_without_reserved_frames() {
        let descriptors = [descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, 0x1000, 4)];
        let mut boot_info =
            boot_info_for_slice(&descriptors, core::mem::size_of::<EfiMemoryDescriptor>());
        boot_info.page_table_pages_len = 1;
        boot_info.page_table_page_size = PAGE_SIZE_U64;

        let allocator = PhysicalPageAllocator::from_boot_info(&boot_info, &[]).unwrap();

        assert_eq!(allocator.range_count(), 1);
        assert_eq!(allocator.available_pages().unwrap(), 4);
    }

    #[test]
    fn ignores_page_table_pages_with_missing_length_without_reserved_frames() {
        let descriptors = [descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, 0x1000, 4)];
        static PAGE_TABLE_PAGES: [u64; 1] = [0x3000_u64];
        let mut boot_info =
            boot_info_for_slice(&descriptors, core::mem::size_of::<EfiMemoryDescriptor>());
        boot_info.page_table_pages_ptr = PAGE_TABLE_PAGES.as_ptr() as usize;
        boot_info.page_table_page_size = PAGE_SIZE_U64;

        let allocator = PhysicalPageAllocator::from_boot_info(&boot_info, &[]).unwrap();

        assert_eq!(allocator.range_count(), 1);
        assert_eq!(allocator.available_pages().unwrap(), 4);
    }

    #[test]
    fn allocate_one_walks_split_ranges() {
        let descriptors = [descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, 0x1000, 4)];
        let mut boot_info =
            boot_info_for_slice(&descriptors, core::mem::size_of::<EfiMemoryDescriptor>());
        boot_info.kernel_image_start = 0x2000;
        boot_info.kernel_image_len = PAGE_SIZE;

        let mut allocator = PhysicalPageAllocator::from_boot_info(&boot_info, &[]).unwrap();

        assert_eq!(allocator.allocate_one().unwrap().as_u64(), 0x1000);
        assert_eq!(allocator.allocate_one().unwrap().as_u64(), 0x3000);
        assert_eq!(allocator.allocate_one().unwrap().as_u64(), 0x4000);
        assert!(allocator.allocate_one().is_none());
    }

    #[test]
    fn frees_allocated_page() {
        let mut allocator = conventional_allocator(0x1000, 2);
        let page = allocator.allocate_one().unwrap();

        allocator.free(page).unwrap();

        assert_eq!(allocator.allocate_one().unwrap(), page);
        assert_eq!(allocator.allocate_one().unwrap().as_u64(), 0x2000);
        assert!(allocator.allocate_one().is_none());
    }

    #[test]
    fn supports_out_of_order_frees() {
        let mut allocator = conventional_allocator(0x1000, 3);
        let first = allocator.allocate_one().unwrap();
        let second = allocator.allocate_one().unwrap();
        let third = allocator.allocate_one().unwrap();

        allocator.free(third).unwrap();
        allocator.free(first).unwrap();
        allocator.free(second).unwrap();

        assert_eq!(allocator.allocate_one().unwrap(), first);
        assert_eq!(allocator.allocate_one().unwrap(), second);
        assert_eq!(allocator.allocate_one().unwrap(), third);
        assert!(allocator.allocate_one().is_none());
    }

    #[test]
    fn rejects_double_free() {
        let mut allocator = conventional_allocator(0x1000, 1);
        let page = allocator.allocate_one().unwrap();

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
        let mut allocator = PhysicalPageAllocator::from_boot_info(&boot_info, &[]).unwrap();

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
        let first = allocator.allocate_one().unwrap();
        let second = allocator.allocate_one().unwrap();
        let third = allocator.allocate_one().unwrap();

        allocator.free(first).unwrap();
        allocator.free(third).unwrap();
        allocator.free(second).unwrap();

        assert_eq!(allocator.range_count(), 1);
        assert_eq!(allocator.free_ranges[0].start().as_u64(), 0x1000);
        assert_eq!(allocator.free_ranges[0].end().as_u64(), 0x5000);
    }

    #[test]
    fn failed_free_keeps_frame_allocated() {
        let page = PhysicalAddress::new(0x2000);
        let mut allocator = PhysicalPageAllocator {
            free_ranges: [PageRange::empty(); MAX_PAGE_RANGES],
            free_range_count: MAX_PAGE_RANGES,
            managed_ranges: [ManagedRange::default(); MAX_PAGE_RANGES],
            managed_range_count: 1,
            frame_states: FrameStates::new(),
            reserved_frames: &[],
            tracked_frame_count: 511,
            available_page_count: 0,
        };
        allocator.managed_ranges[0] = ManagedRange {
            range: PageRange::from_aligned_bounds(
                PhysicalAddress::new(0x1000),
                PhysicalAddress::new(0x200000),
            ),
            base_index: 0,
        };
        allocator.frame_states.mark_allocated(1);
        for index in 0..MAX_PAGE_RANGES {
            let start = 0x4000 + (index as u64 * PAGE_SIZE_U64 * 2);
            allocator.free_ranges[index] = PageRange::from_aligned_bounds(
                PhysicalAddress::new(start),
                PhysicalAddress::new(start + PAGE_SIZE_U64),
            );
        }

        assert_eq!(allocator.free(page).unwrap_err(), FreeError::TooManyRanges);
        assert!(allocator.frame_states.is_allocated(1));
        assert_eq!(allocator.free(page).unwrap_err(), FreeError::TooManyRanges);
    }

    #[test]
    fn supports_more_than_256_live_allocations() {
        let mut allocator = conventional_allocator(0x1000, 512);
        for expected in 0..300u64 {
            let page = allocator.allocate_one().unwrap();
            assert_eq!(page.as_u64(), 0x1000 + expected * PAGE_SIZE_U64);
        }
    }

    #[test]
    fn supports_at_least_1024_allocate_free_cycles() {
        let mut allocator = conventional_allocator(0x1000, 1);
        for _ in 0..1024 {
            let page = allocator.allocate_one().unwrap();
            assert_eq!(page.as_u64(), 0x1000);
            allocator.free(page).unwrap();
        }
    }

    #[test]
    fn maps_discontiguous_managed_ranges() {
        let descriptors = [
            descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, 0x1000, 2),
            descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, 0x9000, 2),
        ];
        let boot_info =
            boot_info_for_slice(&descriptors, core::mem::size_of::<EfiMemoryDescriptor>());
        let mut allocator = PhysicalPageAllocator::from_boot_info(&boot_info, &[]).unwrap();

        assert_eq!(allocator.allocate_one().unwrap().as_u64(), 0x1000);
        assert_eq!(allocator.allocate_one().unwrap().as_u64(), 0x2000);
        assert_eq!(allocator.allocate_one().unwrap().as_u64(), 0x9000);
        assert_eq!(allocator.allocate_one().unwrap().as_u64(), 0xa000);
        assert!(allocator.allocate_one().is_none());
        assert_eq!(allocator.free(PhysicalAddress::new(0x9000)), Ok(()));
        assert_eq!(allocator.allocate_one().unwrap().as_u64(), 0x9000);
    }

    #[test]
    fn allocates_high_physical_addresses() {
        let high_start = 0x1_0000_0000;
        let mut allocator = conventional_allocator(high_start, 2);

        assert_eq!(allocator.allocate_one().unwrap().as_u64(), high_start);
        assert_eq!(
            allocator.allocate_one().unwrap().as_u64(),
            high_start + PAGE_SIZE_U64
        );
    }

    #[test]
    fn reserved_frames_stay_unavailable() {
        static RESERVED: [u64; 2] = [0x2000, 0x4000];
        let descriptors = [descriptor(UEFI_MEMORY_TYPE_CONVENTIONAL, 0x1000, 4)];
        let boot_info =
            boot_info_for_slice(&descriptors, core::mem::size_of::<EfiMemoryDescriptor>());
        let mut allocator = PhysicalPageAllocator::from_boot_info(&boot_info, &RESERVED).unwrap();

        assert_eq!(allocator.available_pages().unwrap(), 2);
        assert_eq!(allocator.allocate_one().unwrap().as_u64(), 0x1000);
        assert_eq!(allocator.allocate_one().unwrap().as_u64(), 0x3000);
        assert!(allocator.allocate_one().is_none());
        assert_eq!(
            allocator.free(PhysicalAddress::new(0x2000)).unwrap_err(),
            FreeError::NotOwned
        );
    }

    #[test]
    fn rejects_free_of_untracked_frame() {
        let mut allocator = conventional_allocator(0x1000, 2);

        assert_eq!(
            allocator.free(PhysicalAddress::new(0x4000)).unwrap_err(),
            FreeError::NotOwned
        );
    }

    #[test]
    fn fails_initialization_when_tracking_capacity_overflows() {
        let page_count = (MAX_TRACKED_FRAMES as u64) + 1;
        let descriptors = [descriptor(
            UEFI_MEMORY_TYPE_CONVENTIONAL,
            0x1000,
            page_count,
        )];
        let boot_info =
            boot_info_for_slice(&descriptors, core::mem::size_of::<EfiMemoryDescriptor>());

        assert_eq!(
            PhysicalPageAllocator::from_boot_info(&boot_info, &[]).unwrap_err(),
            InitError::TrackingCapacityExceeded
        );
    }
}
