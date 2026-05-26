use core::{alloc::Layout, ptr::NonNull};

pub(super) const FREE_LIST_CAPACITY: usize = 32;
const SLAB_RUN_CAPACITY: usize = 16;
const MIN_LARGE_ALLOCATION_SIZE: usize = SLAB_CLASSES[SLAB_CLASSES.len() - 1] + 1;
const LARGE_ALLOCATION_CAPACITY: usize = super::HEAP_SIZE / MIN_LARGE_ALLOCATION_SIZE + 1;
pub(super) const SLAB_RUN_SIZE: usize = 4096;
const SLAB_CLASSES: [usize; 5] = [16, 32, 64, 128, 256];
const SLAB_BITMAP_WORDS: usize = (SLAB_RUN_SIZE / SLAB_CLASSES[0]).div_ceil(64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArenaBounds {
    pub start: usize,
    pub end: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FreeBlock {
    start: usize,
    end: usize,
}

impl FreeBlock {
    const EMPTY: Self = Self { start: 0, end: 0 };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SlabRun {
    start: usize,
    class_size: usize,
    allocated: [u64; SLAB_BITMAP_WORDS],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LargeAllocation {
    start: usize,
    size: usize,
    align: usize,
    user_owned: bool,
}

impl LargeAllocation {
    const EMPTY: Self = Self {
        start: 0,
        size: 0,
        align: 0,
        user_owned: false,
    };
}

impl SlabRun {
    const EMPTY: Self = Self {
        start: 0,
        class_size: 0,
        allocated: [0; SLAB_BITMAP_WORDS],
    };

    const fn object_count(self) -> usize {
        SLAB_RUN_SIZE / self.class_size
    }

    fn has_free_slot(self) -> bool {
        self.allocated_count() < self.object_count()
    }

    fn allocated_count(self) -> usize {
        let mut count = 0;
        let mut index = 0;
        while index < SLAB_BITMAP_WORDS {
            count += self.allocated[index].count_ones() as usize;
            index += 1;
        }
        count
    }

    fn contains(self, address: usize) -> bool {
        address >= self.start && address < self.start + SLAB_RUN_SIZE
    }

    fn allocate_slot(&mut self) -> Result<Allocation, AllocError> {
        let object_count = self.object_count();
        let mut slot = 0;
        while slot < object_count {
            let word_index = slot / 64;
            let bit = 1u64 << (slot % 64);
            if self.allocated[word_index] & bit == 0 {
                self.allocated[word_index] |= bit;
                let start = self
                    .start
                    .checked_add(slot * self.class_size)
                    .ok_or(AllocError::AddressOverflow)?;
                let ptr = NonNull::new(start as *mut u8).ok_or(AllocError::AddressOverflow)?;
                return Ok(Allocation {
                    ptr,
                    size: self.class_size,
                    align: self.class_size,
                });
            }
            slot += 1;
        }

        Err(AllocError::OutOfMemory)
    }

    fn deallocate_slot(&mut self, address: usize, layout: Layout) -> Result<(), AllocError> {
        if !self.contains(address) {
            return Err(AllocError::InvalidFree);
        }
        let class_size = slab_class_size(layout).ok_or(AllocError::InvalidFree)?;
        if class_size != self.class_size || !(address - self.start).is_multiple_of(self.class_size)
        {
            return Err(AllocError::InvalidFree);
        }

        let slot = (address - self.start) / self.class_size;
        let word_index = slot / 64;
        let bit = 1u64 << (slot % 64);
        if self.allocated[word_index] & bit == 0 {
            return Err(AllocError::InvalidFree);
        }
        self.allocated[word_index] &= !bit;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeapCore {
    reserved: ArenaBounds,
    mapped_end: usize,
    cursor: usize,
    free_list: [FreeBlock; FREE_LIST_CAPACITY],
    free_len: usize,
    slab_runs: [SlabRun; SLAB_RUN_CAPACITY],
    slab_run_len: usize,
    large_allocations: [LargeAllocation; LARGE_ALLOCATION_CAPACITY],
    large_allocation_len: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeapCoreStats {
    pub mapped_bytes: usize,
    pub free_blocks: usize,
    pub slab_runs: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Allocation {
    pub ptr: NonNull<u8>,
    pub size: usize,
    pub align: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AllocError {
    InvalidArena,
    InvalidMappedExtent,
    AddressOverflow,
    OutOfMemory,
    NeedsGrowth { required_end: usize },
    InvalidFree,
    OverlappingFree,
    FreeListFull,
}

impl HeapCore {
    pub const fn new(reserved: ArenaBounds, mapped_end: usize) -> Result<Self, AllocError> {
        if reserved.start >= reserved.end {
            return Err(AllocError::InvalidArena);
        }
        if mapped_end < reserved.start || mapped_end > reserved.end {
            return Err(AllocError::InvalidMappedExtent);
        }

        Ok(Self {
            reserved,
            mapped_end,
            cursor: reserved.start,
            free_list: [FreeBlock::EMPTY; FREE_LIST_CAPACITY],
            free_len: 0,
            slab_runs: [SlabRun::EMPTY; SLAB_RUN_CAPACITY],
            slab_run_len: 0,
            large_allocations: [LargeAllocation::EMPTY; LARGE_ALLOCATION_CAPACITY],
            large_allocation_len: 0,
        })
    }

    pub fn allocate(&mut self, layout: Layout) -> Result<Allocation, AllocError> {
        if let Some(class_size) = slab_class_size(layout) {
            return self.allocate_slab(class_size);
        }
        self.allocate_large(layout.align(), layout.size().max(1), true)
    }

    pub fn deallocate(&mut self, ptr: NonNull<u8>, layout: Layout) -> Result<(), AllocError> {
        let start = ptr.as_ptr() as usize;
        if let Some(index) = self.slab_run_index(start) {
            self.slab_runs[index].deallocate_slot(start, layout)?;
            if self.slab_runs[index].allocated_count() == 0 {
                let run_start = self.slab_runs[index].start;
                match self.deallocate_internal_large(run_start, SLAB_RUN_SIZE, SLAB_RUN_SIZE) {
                    Ok(()) => self.remove_slab_run(index),
                    Err(AllocError::FreeListFull) => return Ok(()),
                    Err(error) => return Err(error),
                }
            }
            return Ok(());
        }
        if slab_class_size(layout).is_some() {
            return Err(AllocError::InvalidFree);
        }
        let size = layout.size().max(1);
        self.deallocate_large(start, layout.align(), size)
    }

    pub fn validate_growth(&self, new_mapped_end: usize) -> Result<(), AllocError> {
        if new_mapped_end < self.mapped_end || new_mapped_end > self.reserved.end {
            return Err(AllocError::InvalidMappedExtent);
        }
        Ok(())
    }

    pub fn commit_growth(&mut self, new_mapped_end: usize) -> Result<(), AllocError> {
        self.validate_growth(new_mapped_end)?;
        self.mapped_end = new_mapped_end;
        Ok(())
    }

    pub const fn stats(&self) -> HeapCoreStats {
        HeapCoreStats {
            mapped_bytes: self.mapped_end - self.reserved.start,
            free_blocks: self.free_len,
            slab_runs: self.slab_run_len,
        }
    }

    fn allocate_slab(&mut self, class_size: usize) -> Result<Allocation, AllocError> {
        for index in 0..self.slab_run_len {
            if self.slab_runs[index].class_size == class_size
                && self.slab_runs[index].has_free_slot()
            {
                return self.slab_runs[index].allocate_slot();
            }
        }

        if self.slab_run_len == SLAB_RUN_CAPACITY {
            return Err(AllocError::OutOfMemory);
        }

        let page = self.allocate_large(SLAB_RUN_SIZE, SLAB_RUN_SIZE, false)?;
        let run_index = self.slab_run_len;
        self.slab_runs[run_index] = SlabRun {
            start: page.ptr.as_ptr() as usize,
            class_size,
            allocated: [0; SLAB_BITMAP_WORDS],
        };
        self.slab_run_len += 1;
        self.slab_runs[run_index].allocate_slot()
    }

    fn allocate_large(
        &mut self,
        align: usize,
        size: usize,
        user_owned: bool,
    ) -> Result<Allocation, AllocError> {
        if self.large_allocation_len == LARGE_ALLOCATION_CAPACITY {
            return Err(AllocError::OutOfMemory);
        }

        let allocation = if let Some(allocation) = self.allocate_from_free_list(align, size)? {
            allocation
        } else {
            let start = align_up(self.cursor, align).ok_or(AllocError::AddressOverflow)?;
            let end = start.checked_add(size).ok_or(AllocError::AddressOverflow)?;
            if end > self.reserved.end {
                return Err(AllocError::OutOfMemory);
            }
            if end > self.mapped_end {
                return Err(AllocError::NeedsGrowth { required_end: end });
            }

            let ptr = NonNull::new(start as *mut u8).ok_or(AllocError::AddressOverflow)?;
            self.cursor = end;
            Allocation { ptr, size, align }
        };
        self.record_large_allocation(allocation, user_owned);
        Ok(allocation)
    }

    fn allocate_from_free_list(
        &mut self,
        align: usize,
        size: usize,
    ) -> Result<Option<Allocation>, AllocError> {
        for index in 0..self.free_len {
            let block = self.free_list[index];
            let start = align_up(block.start, align).ok_or(AllocError::AddressOverflow)?;
            let end = start.checked_add(size).ok_or(AllocError::AddressOverflow)?;
            if end > block.end {
                continue;
            }

            let keep_head = start > block.start;
            let keep_tail = end < block.end;
            if keep_head && keep_tail && self.free_len == FREE_LIST_CAPACITY {
                continue;
            }

            let ptr = NonNull::new(start as *mut u8).ok_or(AllocError::AddressOverflow)?;
            match (keep_head, keep_tail) {
                (false, false) => self.remove_free_block(index),
                (true, false) => self.free_list[index].end = start,
                (false, true) => self.free_list[index].start = end,
                (true, true) => {
                    let tail = FreeBlock {
                        start: end,
                        end: block.end,
                    };
                    self.free_list[index].end = start;
                    self.insert_free_block(index + 1, tail);
                }
            }

            return Ok(Some(Allocation { ptr, size, align }));
        }

        Ok(None)
    }

    fn deallocate_large(
        &mut self,
        start: usize,
        align: usize,
        size: usize,
    ) -> Result<(), AllocError> {
        let index = self
            .user_large_allocation_index(start, align, size)
            .ok_or(AllocError::InvalidFree)?;
        self.release_large_range(start, size)?;
        self.remove_large_allocation(index);
        Ok(())
    }

    fn deallocate_internal_large(
        &mut self,
        start: usize,
        align: usize,
        size: usize,
    ) -> Result<(), AllocError> {
        let index = self
            .internal_large_allocation_index(start, align, size)
            .ok_or(AllocError::InvalidFree)?;
        self.release_large_range(start, size)?;
        self.remove_large_allocation(index);
        Ok(())
    }

    fn release_large_range(&mut self, start: usize, size: usize) -> Result<(), AllocError> {
        let end = start.checked_add(size).ok_or(AllocError::AddressOverflow)?;
        if start < self.reserved.start || start >= self.cursor || end > self.cursor || start >= end
        {
            return Err(AllocError::InvalidFree);
        }

        let insert_at = self.insertion_index(start);
        if insert_at > 0 && start < self.free_list[insert_at - 1].end {
            return Err(AllocError::OverlappingFree);
        }
        if insert_at < self.free_len && end > self.free_list[insert_at].start {
            return Err(AllocError::OverlappingFree);
        }

        let merge_prev = insert_at > 0 && self.free_list[insert_at - 1].end == start;
        let merge_next = insert_at < self.free_len && self.free_list[insert_at].start == end;
        if !merge_prev && !merge_next && self.free_len == FREE_LIST_CAPACITY {
            return Err(AllocError::FreeListFull);
        }

        if merge_prev && merge_next {
            let next_end = self.free_list[insert_at].end;
            self.free_list[insert_at - 1].end = next_end;
            self.remove_free_block(insert_at);
            return Ok(());
        }
        if merge_prev {
            self.free_list[insert_at - 1].end = end;
            return Ok(());
        }
        if merge_next {
            self.free_list[insert_at].start = start;
            return Ok(());
        }

        self.insert_free_block(insert_at, FreeBlock { start, end });
        Ok(())
    }

    #[cfg(test)]
    fn large_allocation_len(&self) -> usize {
        self.large_allocation_len
    }

    fn record_large_allocation(&mut self, allocation: Allocation, user_owned: bool) {
        self.large_allocations[self.large_allocation_len] = LargeAllocation {
            start: allocation.ptr.as_ptr() as usize,
            size: allocation.size,
            align: allocation.align,
            user_owned,
        };
        self.large_allocation_len += 1;
    }

    fn user_large_allocation_index(
        &self,
        start: usize,
        align: usize,
        size: usize,
    ) -> Option<usize> {
        self.large_allocation_index(start, align, size, true)
    }

    fn internal_large_allocation_index(
        &self,
        start: usize,
        align: usize,
        size: usize,
    ) -> Option<usize> {
        self.large_allocation_index(start, align, size, false)
    }

    fn large_allocation_index(
        &self,
        start: usize,
        align: usize,
        size: usize,
        user_owned: bool,
    ) -> Option<usize> {
        let mut index = 0;
        while index < self.large_allocation_len {
            let allocation = self.large_allocations[index];
            if allocation.start == start
                && allocation.size == size
                && allocation.align == align
                && allocation.user_owned == user_owned
            {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn remove_large_allocation(&mut self, index: usize) {
        let mut current = index;
        while current + 1 < self.large_allocation_len {
            self.large_allocations[current] = self.large_allocations[current + 1];
            current += 1;
        }
        self.large_allocation_len -= 1;
        self.large_allocations[self.large_allocation_len] = LargeAllocation::EMPTY;
    }

    fn slab_run_index(&self, address: usize) -> Option<usize> {
        let mut index = 0;
        while index < self.slab_run_len {
            if self.slab_runs[index].contains(address) {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn insertion_index(&self, start: usize) -> usize {
        let mut index = 0;
        while index < self.free_len && self.free_list[index].start < start {
            index += 1;
        }
        index
    }

    fn insert_free_block(&mut self, index: usize, block: FreeBlock) {
        debug_assert!(self.free_len < FREE_LIST_CAPACITY);
        let mut current = self.free_len;
        while current > index {
            self.free_list[current] = self.free_list[current - 1];
            current -= 1;
        }
        self.free_list[index] = block;
        self.free_len += 1;
    }

    fn remove_free_block(&mut self, index: usize) {
        let mut current = index;
        while current + 1 < self.free_len {
            self.free_list[current] = self.free_list[current + 1];
            current += 1;
        }
        self.free_len -= 1;
        self.free_list[self.free_len] = FreeBlock::EMPTY;
    }

    fn remove_slab_run(&mut self, index: usize) {
        let mut current = index;
        while current + 1 < self.slab_run_len {
            self.slab_runs[current] = self.slab_runs[current + 1];
            current += 1;
        }
        self.slab_run_len -= 1;
        self.slab_runs[self.slab_run_len] = SlabRun::EMPTY;
    }

    #[cfg(test)]
    fn contains(&self, ptr: NonNull<u8>) -> bool {
        let address = ptr.as_ptr() as usize;
        address >= self.reserved.start && address < self.reserved.end
    }

    #[cfg(test)]
    fn used_bytes(&self) -> usize {
        self.cursor - self.reserved.start
    }

    #[cfg(test)]
    fn free_blocks(&self) -> &[FreeBlock] {
        &self.free_list[..self.free_len]
    }

    #[cfg(test)]
    fn slab_run_len(&self) -> usize {
        self.slab_run_len
    }
}

fn slab_class_size(layout: Layout) -> Option<usize> {
    let size = layout.size().max(1);
    let mut index = 0;
    while index < SLAB_CLASSES.len() {
        let class_size = SLAB_CLASSES[index];
        if size <= class_size && layout.align() <= class_size {
            return Some(class_size);
        }
        index += 1;
    }
    None
}

fn align_up(value: usize, align: usize) -> Option<usize> {
    let mask = align.checked_sub(1)?;
    value.checked_add(mask).map(|value| value & !mask)
}

#[cfg(test)]
mod tests {
    use super::{
        AllocError, ArenaBounds, FreeBlock, HeapCore, FREE_LIST_CAPACITY, SLAB_RUN_CAPACITY,
        SLAB_RUN_SIZE,
    };
    use core::{alloc::Layout, ptr::NonNull};

    const START: usize = 0x1000;
    const END: usize = 0x2000;
    const MAPPED_END: usize = 0x1800;

    #[test]
    fn allocates_with_alignment_padding() {
        let mut heap = HeapCore::new(
            ArenaBounds {
                start: 0x1003,
                end: 0x2000,
            },
            0x2000,
        )
        .unwrap();

        let allocation = heap
            .allocate(Layout::from_size_align(16, 0x200).unwrap())
            .unwrap();

        assert_eq!(allocation.ptr.as_ptr() as usize, 0x1200);
        assert_eq!(allocation.size, 16);
        assert_eq!(allocation.align, 0x200);
        assert_eq!(heap.used_bytes(), 0x20d);
    }

    #[test]
    fn allocations_do_not_overlap() {
        let mut heap = HeapCore::new(
            ArenaBounds {
                start: START,
                end: END,
            },
            END,
        )
        .unwrap();

        let first = heap
            .allocate(Layout::from_size_align(24, 8).unwrap())
            .unwrap();
        let second = heap
            .allocate(Layout::from_size_align(32, 16).unwrap())
            .unwrap();

        let first_end = first.ptr.as_ptr() as usize + first.size;
        let second_start = second.ptr.as_ptr() as usize;
        assert!(first_end <= second_start);
    }

    #[test]
    fn zero_size_layout_allocates_one_byte() {
        let mut heap = HeapCore::new(
            ArenaBounds {
                start: START,
                end: END,
            },
            END,
        )
        .unwrap();

        let allocation = heap
            .allocate(Layout::from_size_align(0, 8).unwrap())
            .unwrap();

        assert_eq!(allocation.ptr.as_ptr() as usize, START);
        assert_eq!(allocation.size, 16);
        assert_eq!(heap.used_bytes(), SLAB_RUN_SIZE);
    }

    #[test]
    fn allocation_exhaustion_returns_out_of_memory() {
        let mut heap = HeapCore::new(
            ArenaBounds {
                start: START,
                end: START + 512,
            },
            START + 512,
        )
        .unwrap();

        let first = heap
            .allocate(Layout::from_size_align(512, 1).unwrap())
            .unwrap();
        let result = heap.allocate(Layout::from_size_align(512, 1).unwrap());

        assert_eq!(first.ptr.as_ptr() as usize, START);
        assert_eq!(result, Err(AllocError::OutOfMemory));
    }

    #[test]
    fn allocation_beyond_mapped_end_reports_growth_without_advancing_cursor() {
        let mut heap = HeapCore::new(
            ArenaBounds {
                start: START,
                end: END,
            },
            MAPPED_END,
        )
        .unwrap();
        let initial_used = heap.used_bytes();

        let result = heap.allocate(Layout::from_size_align(MAPPED_END - START + 1, 1).unwrap());

        assert_eq!(
            result,
            Err(AllocError::NeedsGrowth {
                required_end: MAPPED_END + 1,
            })
        );
        assert_eq!(heap.used_bytes(), initial_used);
    }

    #[test]
    fn allocation_succeeds_after_committing_growth() {
        let mut heap = HeapCore::new(
            ArenaBounds {
                start: START,
                end: END,
            },
            MAPPED_END,
        )
        .unwrap();
        let layout = Layout::from_size_align(MAPPED_END - START + 1, 1).unwrap();

        assert_eq!(
            heap.allocate(layout),
            Err(AllocError::NeedsGrowth {
                required_end: MAPPED_END + 1,
            })
        );

        heap.commit_growth(END).unwrap();
        let allocation = heap.allocate(layout).unwrap();

        assert_eq!(allocation.ptr.as_ptr() as usize, START);
        assert_eq!(allocation.size, MAPPED_END - START + 1);
        assert_eq!(heap.used_bytes(), MAPPED_END - START + 1);
    }

    #[test]
    fn constructor_rejects_invalid_bounds() {
        assert_eq!(
            HeapCore::new(
                ArenaBounds {
                    start: 0x2000,
                    end: 0x2000,
                },
                0x2000,
            ),
            Err(AllocError::InvalidArena)
        );
        assert_eq!(
            HeapCore::new(
                ArenaBounds {
                    start: 0x3000,
                    end: 0x2000,
                },
                0x3000,
            ),
            Err(AllocError::InvalidArena)
        );
    }

    #[test]
    fn constructor_rejects_invalid_mapped_extent() {
        assert_eq!(
            HeapCore::new(
                ArenaBounds {
                    start: START,
                    end: END,
                },
                START - 1,
            ),
            Err(AllocError::InvalidMappedExtent)
        );
        assert_eq!(
            HeapCore::new(
                ArenaBounds {
                    start: START,
                    end: END,
                },
                END + 1,
            ),
            Err(AllocError::InvalidMappedExtent)
        );
    }

    #[test]
    fn commit_growth_rejects_non_monotonic_and_out_of_bounds_growth() {
        let mut heap = HeapCore::new(
            ArenaBounds {
                start: START,
                end: END,
            },
            MAPPED_END,
        )
        .unwrap();

        assert_eq!(
            heap.commit_growth(MAPPED_END - 1),
            Err(AllocError::InvalidMappedExtent)
        );
        assert_eq!(
            heap.commit_growth(END + 1),
            Err(AllocError::InvalidMappedExtent)
        );
    }

    #[test]
    fn allocation_overflow_returns_error() {
        let mut heap = HeapCore::new(
            ArenaBounds {
                start: usize::MAX - 7,
                end: usize::MAX,
            },
            usize::MAX,
        )
        .unwrap();

        let result = heap.allocate(Layout::from_size_align(16, 8).unwrap());

        assert_eq!(result, Err(AllocError::AddressOverflow));
    }

    #[test]
    fn null_address_allocation_failure_does_not_advance_cursor() {
        let mut heap = HeapCore::new(
            ArenaBounds {
                start: 0,
                end: 0x1000,
            },
            0x1000,
        )
        .unwrap();

        let result = heap.allocate(Layout::from_size_align(512, 1).unwrap());

        assert_eq!(result, Err(AllocError::AddressOverflow));
        assert_eq!(heap.used_bytes(), 0);
    }

    #[test]
    fn contains_reports_membership() {
        let mut heap = HeapCore::new(
            ArenaBounds {
                start: START,
                end: END,
            },
            END,
        )
        .unwrap();
        let allocation = heap
            .allocate(Layout::from_size_align(16, 8).unwrap())
            .unwrap();
        let outside = NonNull::new(END as *mut u8).unwrap();

        assert!(heap.contains(allocation.ptr));
        assert!(!heap.contains(outside));
    }

    #[test]
    fn used_bytes_tracks_padding_and_size() {
        let mut heap = HeapCore::new(
            ArenaBounds {
                start: 0x1001,
                end: 0x2000,
            },
            0x2000,
        )
        .unwrap();

        heap.allocate(Layout::from_size_align(512, 4).unwrap())
            .unwrap();
        heap.allocate(Layout::from_size_align(512, 8).unwrap())
            .unwrap();

        assert_eq!(heap.used_bytes(), 1031);
    }

    #[test]
    fn deallocate_reuses_same_layout_at_same_pointer() {
        let mut heap = HeapCore::new(
            ArenaBounds {
                start: START,
                end: END,
            },
            END,
        )
        .unwrap();
        let layout = Layout::from_size_align(32, 8).unwrap();
        let first = heap.allocate(layout).unwrap();

        heap.deallocate(first.ptr, layout).unwrap();
        let second = heap.allocate(layout).unwrap();

        assert_eq!(second.ptr, first.ptr);
        assert!(heap.free_blocks().is_empty());
    }

    #[test]
    fn free_block_split_leaves_reusable_tail() {
        let mut heap = HeapCore::new(
            ArenaBounds {
                start: START,
                end: END,
            },
            END,
        )
        .unwrap();
        let large = Layout::from_size_align(1024, 8).unwrap();
        let small = Layout::from_size_align(512, 512).unwrap();
        let first = heap.allocate(large).unwrap();

        heap.deallocate(first.ptr, large).unwrap();
        let reused = heap.allocate(small).unwrap();
        let tail = heap
            .allocate(Layout::from_size_align(512, 512).unwrap())
            .unwrap();

        assert_eq!(reused.ptr, first.ptr);
        assert_eq!(
            tail.ptr.as_ptr() as usize,
            first.ptr.as_ptr() as usize + 512
        );
        assert!(heap.free_blocks().is_empty());
    }

    #[test]
    fn aligned_middle_split_preserves_ordered_reusable_fragments() {
        let mut heap = HeapCore::new(
            ArenaBounds {
                start: START,
                end: END,
            },
            END,
        )
        .unwrap();
        let padding = Layout::from_size_align(512, 8).unwrap();
        let large = Layout::from_size_align(1024, 8).unwrap();
        let aligned_middle = Layout::from_size_align(256, 512).unwrap();
        heap.allocate(padding).unwrap();
        let first = heap.allocate(large).unwrap();

        heap.deallocate(first.ptr, large).unwrap();
        let middle = heap.allocate(aligned_middle).unwrap();

        assert_eq!(middle.ptr.as_ptr() as usize, START + 512);
        assert_eq!(
            heap.free_blocks(),
            &[FreeBlock {
                start: START + 768,
                end: START + 1536,
            },]
        );

        let tail = heap
            .allocate(Layout::from_size_align(768, 8).unwrap())
            .unwrap();

        assert_eq!(tail.ptr.as_ptr() as usize, START + 768);
        assert!(heap.free_blocks().is_empty());
    }

    #[test]
    fn adjacent_frees_coalesce_for_larger_allocation() {
        let mut heap = HeapCore::new(
            ArenaBounds {
                start: START,
                end: END,
            },
            END,
        )
        .unwrap();
        let layout = Layout::from_size_align(512, 8).unwrap();
        let first = heap.allocate(layout).unwrap();
        let second = heap.allocate(layout).unwrap();

        heap.deallocate(first.ptr, layout).unwrap();
        heap.deallocate(second.ptr, layout).unwrap();
        let merged = heap
            .allocate(Layout::from_size_align(1024, 8).unwrap())
            .unwrap();

        assert_eq!(merged.ptr, first.ptr);
        assert!(heap.free_blocks().is_empty());
    }

    #[test]
    fn deallocate_rejects_pointer_outside_reserved_arena() {
        let mut heap = HeapCore::new(
            ArenaBounds {
                start: START,
                end: END,
            },
            END,
        )
        .unwrap();
        let ptr = NonNull::new((START - 8) as *mut u8).unwrap();

        assert_eq!(
            heap.deallocate(ptr, Layout::from_size_align(8, 8).unwrap()),
            Err(AllocError::InvalidFree)
        );
        assert!(heap.free_blocks().is_empty());
    }

    #[test]
    fn deallocate_rejects_double_free_and_overlap() {
        let mut heap = HeapCore::new(
            ArenaBounds {
                start: START,
                end: END,
            },
            END,
        )
        .unwrap();
        let layout = Layout::from_size_align(512, 8).unwrap();
        let allocation = heap.allocate(layout).unwrap();

        heap.deallocate(allocation.ptr, layout).unwrap();
        assert_eq!(
            heap.deallocate(allocation.ptr, layout),
            Err(AllocError::InvalidFree)
        );
        let overlap = NonNull::new((allocation.ptr.as_ptr() as usize + 16) as *mut u8).unwrap();
        assert_eq!(
            heap.deallocate(overlap, Layout::from_size_align(512, 8).unwrap()),
            Err(AllocError::InvalidFree)
        );
        assert_eq!(
            heap.free_blocks(),
            &[FreeBlock {
                start: allocation.ptr.as_ptr() as usize,
                end: allocation.ptr.as_ptr() as usize + 512,
            }]
        );
    }

    #[test]
    fn deallocate_rejects_interior_pointer_and_wrong_layout_for_large_allocations() {
        let mut heap = HeapCore::new(
            ArenaBounds {
                start: START,
                end: START + SLAB_RUN_SIZE * 2,
            },
            START + SLAB_RUN_SIZE * 2,
        )
        .unwrap();
        let layout = Layout::from_size_align(512, 512).unwrap();
        let allocation = heap.allocate(layout).unwrap();
        let interior = NonNull::new((allocation.ptr.as_ptr() as usize + 16) as *mut u8).unwrap();

        assert_eq!(
            heap.deallocate(interior, layout),
            Err(AllocError::InvalidFree)
        );
        assert_eq!(
            heap.deallocate(allocation.ptr, Layout::from_size_align(256, 256).unwrap()),
            Err(AllocError::InvalidFree)
        );
        assert_eq!(heap.large_allocation_len(), 1);
    }

    #[test]
    fn deallocate_rejects_unallocated_tail_past_cursor() {
        let mut heap = HeapCore::new(
            ArenaBounds {
                start: START,
                end: END,
            },
            END,
        )
        .unwrap();
        let ptr = NonNull::new(START as *mut u8).unwrap();

        assert_eq!(
            heap.deallocate(ptr, Layout::from_size_align(8, 8).unwrap()),
            Err(AllocError::InvalidFree)
        );
    }

    #[test]
    fn small_allocations_use_size_classes_and_one_page_runs() {
        let mut heap = HeapCore::new(
            ArenaBounds {
                start: START,
                end: START + SLAB_RUN_SIZE * 2,
            },
            START + SLAB_RUN_SIZE * 2,
        )
        .unwrap();
        let first = heap
            .allocate(Layout::from_size_align(1, 1).unwrap())
            .unwrap();
        let second = heap
            .allocate(Layout::from_size_align(17, 8).unwrap())
            .unwrap();

        assert_eq!(first.size, 16);
        assert_eq!(first.align, 16);
        assert_eq!(second.size, 32);
        assert_eq!(second.align, 32);
        assert_eq!(first.ptr.as_ptr() as usize, START);
        assert_eq!(second.ptr.as_ptr() as usize, START + SLAB_RUN_SIZE);
        assert_eq!(heap.slab_run_len(), 2);
    }

    #[test]
    fn many_small_allocations_come_from_one_slab_page() {
        let mut heap = HeapCore::new(
            ArenaBounds {
                start: START,
                end: START + SLAB_RUN_SIZE * 2,
            },
            START + SLAB_RUN_SIZE * 2,
        )
        .unwrap();
        let layout = Layout::from_size_align(16, 8).unwrap();
        let mut allocations = [0usize; SLAB_RUN_SIZE / 16];

        for address in &mut allocations {
            *address = heap.allocate(layout).unwrap().ptr.as_ptr() as usize;
        }

        assert_eq!(heap.slab_run_len(), 1);
        assert!(allocations.iter().all(|address| *address >= START));
        assert!(allocations
            .iter()
            .all(|address| *address < START + SLAB_RUN_SIZE));
        let next = heap.allocate(layout).unwrap();
        assert_eq!(next.ptr.as_ptr() as usize, START + SLAB_RUN_SIZE);
        assert_eq!(heap.slab_run_len(), 2);
    }

    #[test]
    fn slab_deallocation_reuses_same_slot() {
        let mut heap = HeapCore::new(
            ArenaBounds {
                start: START,
                end: START + SLAB_RUN_SIZE,
            },
            START + SLAB_RUN_SIZE,
        )
        .unwrap();
        let layout = Layout::from_size_align(24, 8).unwrap();
        let first = heap.allocate(layout).unwrap();
        let second = heap.allocate(layout).unwrap();

        heap.deallocate(first.ptr, layout).unwrap();
        let reused = heap.allocate(layout).unwrap();

        assert_eq!(reused.ptr, first.ptr);
        assert_ne!(reused.ptr, second.ptr);
    }

    #[test]
    fn empty_slab_runs_are_reclaimed_for_other_classes() {
        let arena_end = START + SLAB_RUN_SIZE * SLAB_RUN_CAPACITY;
        let mut heap = HeapCore::new(
            ArenaBounds {
                start: START,
                end: arena_end,
            },
            arena_end,
        )
        .unwrap();
        let small = Layout::from_size_align(16, 8).unwrap();
        let larger = Layout::from_size_align(32, 8).unwrap();
        let mut allocations = [0usize; SLAB_RUN_CAPACITY * (SLAB_RUN_SIZE / 16)];

        for address in &mut allocations {
            *address = heap.allocate(small).unwrap().ptr.as_ptr() as usize;
        }
        assert_eq!(heap.slab_run_len(), SLAB_RUN_CAPACITY);

        for address in allocations {
            let ptr = NonNull::new(address as *mut u8).unwrap();
            heap.deallocate(ptr, small).unwrap();
        }
        assert_eq!(heap.slab_run_len(), 0);

        let allocation = heap.allocate(larger).unwrap();
        assert_eq!(allocation.size, 32);
        assert_eq!(allocation.align, 32);
    }

    #[test]
    fn reclaimed_slab_page_can_back_following_large_allocation() {
        let arena_end = START + SLAB_RUN_SIZE * 3;
        let mut heap = HeapCore::new(
            ArenaBounds {
                start: START,
                end: arena_end,
            },
            arena_end,
        )
        .unwrap();
        let slab_layout = Layout::from_size_align(16, 8).unwrap();
        let large_layout = Layout::from_size_align(SLAB_RUN_SIZE, SLAB_RUN_SIZE).unwrap();
        let first = heap.allocate(slab_layout).unwrap();

        heap.deallocate(first.ptr, slab_layout).unwrap();
        assert_eq!(heap.slab_run_len(), 0);

        let large = heap.allocate(large_layout).unwrap();
        assert_eq!(large.ptr.as_ptr() as usize, START);
        assert_eq!(large.size, SLAB_RUN_SIZE);
        assert_eq!(heap.large_allocation_len(), 1);
    }

    #[test]
    fn high_alignment_small_allocation_uses_large_path() {
        let mut heap = HeapCore::new(
            ArenaBounds {
                start: START,
                end: START + SLAB_RUN_SIZE,
            },
            START + SLAB_RUN_SIZE,
        )
        .unwrap();
        let allocation = heap
            .allocate(Layout::from_size_align(16, 512).unwrap())
            .unwrap();

        assert_eq!(allocation.ptr.as_ptr() as usize, START);
        assert_eq!(allocation.size, 16);
        assert_eq!(allocation.align, 512);
        assert_eq!(heap.slab_run_len(), 0);
        assert_eq!(heap.used_bytes(), 16);
    }

    #[test]
    fn slab_deallocate_rejects_double_free_and_wrong_layout() {
        let mut heap = HeapCore::new(
            ArenaBounds {
                start: START,
                end: START + SLAB_RUN_SIZE,
            },
            START + SLAB_RUN_SIZE,
        )
        .unwrap();
        let layout = Layout::from_size_align(24, 8).unwrap();
        let allocation = heap.allocate(layout).unwrap();

        assert_eq!(
            heap.deallocate(allocation.ptr, Layout::from_size_align(64, 8).unwrap()),
            Err(AllocError::InvalidFree)
        );
        heap.deallocate(allocation.ptr, layout).unwrap();
        assert_eq!(
            heap.deallocate(allocation.ptr, layout),
            Err(AllocError::InvalidFree)
        );
    }

    #[test]
    fn slab_metadata_exhaustion_is_deterministic() {
        let mut heap = HeapCore::new(
            ArenaBounds {
                start: START,
                end: START + SLAB_RUN_SIZE * (SLAB_RUN_CAPACITY + 1),
            },
            START + SLAB_RUN_SIZE * (SLAB_RUN_CAPACITY + 1),
        )
        .unwrap();
        let layout = Layout::from_size_align(16, 8).unwrap();

        for _ in 0..(SLAB_RUN_CAPACITY * (SLAB_RUN_SIZE / 16)) {
            heap.allocate(layout).unwrap();
        }

        assert_eq!(heap.slab_run_len(), SLAB_RUN_CAPACITY);
        assert_eq!(heap.allocate(layout), Err(AllocError::OutOfMemory));
        assert_eq!(heap.used_bytes(), SLAB_RUN_SIZE * SLAB_RUN_CAPACITY);
    }

    #[test]
    fn slab_growth_need_does_not_register_run_or_advance_cursor() {
        let mut heap = HeapCore::new(
            ArenaBounds {
                start: START,
                end: START + SLAB_RUN_SIZE * 2,
            },
            START,
        )
        .unwrap();
        let layout = Layout::from_size_align(16, 8).unwrap();

        assert_eq!(
            heap.allocate(layout),
            Err(AllocError::NeedsGrowth {
                required_end: START + SLAB_RUN_SIZE,
            })
        );
        assert_eq!(heap.slab_run_len(), 0);
        assert_eq!(heap.used_bytes(), 0);

        heap.commit_growth(START + SLAB_RUN_SIZE).unwrap();
        let allocation = heap.allocate(layout).unwrap();
        assert_eq!(allocation.ptr.as_ptr() as usize, START);
        assert_eq!(heap.slab_run_len(), 1);
    }

    #[test]
    fn free_list_full_is_deterministic_and_keeps_existing_entries() {
        let arena_end = START + ((FREE_LIST_CAPACITY * 2) + 1) * 512;
        let mut heap = HeapCore::new(
            ArenaBounds {
                start: START,
                end: arena_end,
            },
            arena_end,
        )
        .unwrap();
        let layout = Layout::from_size_align(1, 512).unwrap();
        let mut allocations = [0usize; FREE_LIST_CAPACITY * 2 + 1];

        for slot in &mut allocations {
            *slot = heap.allocate(layout).unwrap().ptr.as_ptr() as usize;
        }

        for address in allocations.iter().step_by(2).take(FREE_LIST_CAPACITY) {
            let ptr = NonNull::new(*address as *mut u8).unwrap();
            heap.deallocate(ptr, layout).unwrap();
        }

        let full_before = heap.free_blocks().to_vec();
        let final_ptr = NonNull::new(allocations[FREE_LIST_CAPACITY * 2] as *mut u8).unwrap();
        assert_eq!(
            heap.deallocate(final_ptr, layout),
            Err(AllocError::FreeListFull)
        );
        assert_eq!(heap.free_blocks(), full_before.as_slice());

        for expected in allocations.iter().step_by(2).take(FREE_LIST_CAPACITY) {
            let allocation = heap.allocate(layout).unwrap();
            assert_eq!(allocation.ptr.as_ptr() as usize, *expected);
        }
        assert_eq!(heap.allocate(layout), Err(AllocError::OutOfMemory));
    }

    #[test]
    fn empty_slab_reclaim_keeps_slot_when_free_list_is_full() {
        let large_layout = Layout::from_size_align(512, 512).unwrap();
        let slab_layout = Layout::from_size_align(16, 8).unwrap();
        let large_count = FREE_LIST_CAPACITY * 2;
        let arena_end = START + large_count * 512 + SLAB_RUN_SIZE;
        let mut heap = HeapCore::new(
            ArenaBounds {
                start: START,
                end: arena_end,
            },
            arena_end,
        )
        .unwrap();
        let mut large_allocations = [0usize; FREE_LIST_CAPACITY * 2];

        for slot in &mut large_allocations {
            *slot = heap.allocate(large_layout).unwrap().ptr.as_ptr() as usize;
        }
        for address in large_allocations.iter().step_by(2).take(FREE_LIST_CAPACITY) {
            let ptr = NonNull::new(*address as *mut u8).unwrap();
            heap.deallocate(ptr, large_layout).unwrap();
        }

        let slab = heap.allocate(slab_layout).unwrap();
        assert_eq!(slab.ptr.as_ptr() as usize, START + large_count * 512);
        assert_eq!(heap.slab_run_len(), 1);
        let full_before = heap.free_blocks().to_vec();

        assert_eq!(heap.deallocate(slab.ptr, slab_layout), Ok(()));
        assert_eq!(heap.free_blocks(), full_before.as_slice());
        assert_eq!(heap.slab_run_len(), 1);

        let reused = heap.allocate(slab_layout).unwrap();
        assert_eq!(reused.ptr, slab.ptr);
        assert_eq!(heap.slab_run_len(), 1);
    }
}
