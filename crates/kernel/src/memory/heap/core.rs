use core::{alloc::Layout, ptr::NonNull};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArenaBounds {
    pub start: usize,
    pub end: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeapCore {
    reserved: ArenaBounds,
    mapped_end: usize,
    cursor: usize,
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
        })
    }

    pub fn allocate(&mut self, layout: Layout) -> Result<Allocation, AllocError> {
        let size = layout.size().max(1);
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

    pub fn commit_growth(&mut self, new_mapped_end: usize) -> Result<(), AllocError> {
        if new_mapped_end < self.mapped_end || new_mapped_end > self.reserved.end {
            return Err(AllocError::InvalidMappedExtent);
        }
        self.mapped_end = new_mapped_end;
        Ok(())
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
}

fn align_up(value: usize, align: usize) -> Option<usize> {
    let mask = align.checked_sub(1)?;
    value.checked_add(mask).map(|value| value & !mask)
}

#[cfg(test)]
mod tests {
    use super::{AllocError, ArenaBounds, HeapCore};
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
}
