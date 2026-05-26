use core::{alloc::Layout, ptr::NonNull};

pub(super) const FREE_LIST_CAPACITY: usize = 32;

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
pub struct HeapCore {
    reserved: ArenaBounds,
    mapped_end: usize,
    cursor: usize,
    free_list: [FreeBlock; FREE_LIST_CAPACITY],
    free_len: usize,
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
        })
    }

    pub fn allocate(&mut self, layout: Layout) -> Result<Allocation, AllocError> {
        let size = layout.size().max(1);
        if let Some(allocation) = self.allocate_from_free_list(layout.align(), size)? {
            return Ok(allocation);
        }

        let start = align_up(self.cursor, layout.align()).ok_or(AllocError::AddressOverflow)?;
        let end = start.checked_add(size).ok_or(AllocError::AddressOverflow)?;
        if end > self.reserved.end {
            return Err(AllocError::OutOfMemory);
        }
        if end > self.mapped_end {
            return Err(AllocError::NeedsGrowth { required_end: end });
        }

        let ptr = NonNull::new(start as *mut u8).ok_or(AllocError::AddressOverflow)?;
        self.cursor = end;
        Ok(Allocation {
            ptr,
            size,
            align: layout.align(),
        })
    }

    pub fn deallocate(&mut self, ptr: NonNull<u8>, layout: Layout) -> Result<(), AllocError> {
        let start = ptr.as_ptr() as usize;
        let size = layout.size().max(1);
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

    pub fn commit_growth(&mut self, new_mapped_end: usize) -> Result<(), AllocError> {
        if new_mapped_end < self.mapped_end || new_mapped_end > self.reserved.end {
            return Err(AllocError::InvalidMappedExtent);
        }
        self.mapped_end = new_mapped_end;
        Ok(())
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
}

fn align_up(value: usize, align: usize) -> Option<usize> {
    let mask = align.checked_sub(1)?;
    value.checked_add(mask).map(|value| value & !mask)
}

#[cfg(test)]
mod tests {
    use super::{AllocError, ArenaBounds, FreeBlock, HeapCore, FREE_LIST_CAPACITY};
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
            .allocate(Layout::from_size_align(16, 0x100).unwrap())
            .unwrap();

        assert_eq!(allocation.ptr.as_ptr() as usize, 0x1100);
        assert_eq!(allocation.size, 16);
        assert_eq!(allocation.align, 0x100);
        assert_eq!(heap.used_bytes(), 0x10d);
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
        assert_eq!(allocation.size, 1);
        assert_eq!(heap.used_bytes(), 1);
    }

    #[test]
    fn allocation_exhaustion_returns_out_of_memory() {
        let mut heap = HeapCore::new(
            ArenaBounds {
                start: START,
                end: START + 8,
            },
            START + 8,
        )
        .unwrap();

        let first = heap
            .allocate(Layout::from_size_align(8, 1).unwrap())
            .unwrap();
        let result = heap.allocate(Layout::from_size_align(1, 1).unwrap());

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

        let result = heap.allocate(Layout::from_size_align(8, 1).unwrap());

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

        heap.allocate(Layout::from_size_align(4, 4).unwrap())
            .unwrap();
        heap.allocate(Layout::from_size_align(8, 8).unwrap())
            .unwrap();

        assert_eq!(heap.used_bytes(), 15);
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
        let large = Layout::from_size_align(64, 8).unwrap();
        let small = Layout::from_size_align(16, 8).unwrap();
        let first = heap.allocate(large).unwrap();

        heap.deallocate(first.ptr, large).unwrap();
        let reused = heap.allocate(small).unwrap();
        let tail = heap
            .allocate(Layout::from_size_align(48, 8).unwrap())
            .unwrap();

        assert_eq!(reused.ptr, first.ptr);
        assert_eq!(tail.ptr.as_ptr() as usize, first.ptr.as_ptr() as usize + 16);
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
        let padding = Layout::from_size_align(8, 8).unwrap();
        let large = Layout::from_size_align(96, 8).unwrap();
        let aligned_middle = Layout::from_size_align(16, 32).unwrap();
        heap.allocate(padding).unwrap();
        let first = heap.allocate(large).unwrap();

        heap.deallocate(first.ptr, large).unwrap();
        let middle = heap.allocate(aligned_middle).unwrap();

        assert_eq!(middle.ptr.as_ptr() as usize, START + 32);
        assert_eq!(
            heap.free_blocks(),
            &[
                FreeBlock {
                    start: START + 8,
                    end: START + 32,
                },
                FreeBlock {
                    start: START + 48,
                    end: START + 104,
                },
            ]
        );

        let head = heap
            .allocate(Layout::from_size_align(24, 8).unwrap())
            .unwrap();
        let tail = heap
            .allocate(Layout::from_size_align(56, 8).unwrap())
            .unwrap();

        assert_eq!(head.ptr, first.ptr);
        assert_eq!(tail.ptr.as_ptr() as usize, START + 48);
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
        let layout = Layout::from_size_align(32, 8).unwrap();
        let first = heap.allocate(layout).unwrap();
        let second = heap.allocate(layout).unwrap();

        heap.deallocate(first.ptr, layout).unwrap();
        heap.deallocate(second.ptr, layout).unwrap();
        let merged = heap
            .allocate(Layout::from_size_align(64, 8).unwrap())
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
        let layout = Layout::from_size_align(32, 8).unwrap();
        let allocation = heap.allocate(layout).unwrap();

        heap.deallocate(allocation.ptr, layout).unwrap();
        assert_eq!(
            heap.deallocate(allocation.ptr, layout),
            Err(AllocError::OverlappingFree)
        );
        let overlap = NonNull::new((allocation.ptr.as_ptr() as usize + 16) as *mut u8).unwrap();
        assert_eq!(
            heap.deallocate(overlap, Layout::from_size_align(8, 8).unwrap()),
            Err(AllocError::OverlappingFree)
        );
        assert_eq!(
            heap.free_blocks(),
            &[FreeBlock {
                start: allocation.ptr.as_ptr() as usize,
                end: allocation.ptr.as_ptr() as usize + 32,
            }]
        );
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
    fn free_list_full_is_deterministic_and_keeps_existing_entries() {
        let arena_end = START + (FREE_LIST_CAPACITY * 2) + 1;
        let mut heap = HeapCore::new(
            ArenaBounds {
                start: START,
                end: arena_end,
            },
            arena_end,
        )
        .unwrap();
        let layout = Layout::from_size_align(1, 1).unwrap();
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
}
